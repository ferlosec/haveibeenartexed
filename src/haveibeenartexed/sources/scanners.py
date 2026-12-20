"""Internet scanners' records: what Shodan and Censys already saw on the host.

This is where ARTEX can be identified rather than suspected: the console's page title, favicon
hash and certificate, and the Sub2API gateway on a second port, are fingerprints of the software
itself. A port number alone is not.
"""

from __future__ import annotations

from datetime import date
from typing import Any

from .. import config, fingerprints, net
from ..models import Signal
from ..rules import Rules
from .base import NoKey, Source

# What an open port means. The number itself is evidence, never the finding: it goes in the
# signal's evidence, which only -v output and JSON show.
PORTS = {
    8787: ("ARTEX management console port open", "the ARTEX management console's default port; other software "
           "uses it too"),
    8788: ("ARTEX traffic proxy port open", "the default port of ARTEX's recording traffic proxy"),
    8790: ("Sub2API AI gateway port open", "the port ARTEX hosts commonly run the Sub2API AI gateway on"),
}  # fmt: skip


def _ports(rules: Rules) -> set[int]:
    listed = {int(i.value) for i in rules.index.values("port") if i.value.isdigit()}
    return set(rules.console.get("ports", [])) | listed


def port_label(port: int) -> str:
    return PORTS.get(port, ("ARTEX-related port open", ""))[0]


LABELS = {"title": "ARTEX console page title", "html": "ARTEX console page", "favicon": "ARTEX console favicon",
          "realm": "ARTEX console auth realm", "header": "ARTEX console auth header",
          "cert": "ARTEX console certificate"}  # fmt: skip
SCAN_DAYS = 30  # a strong console marker on a scan older than this is medium: hosting IPs get reassigned


def _age(seen: str, today: str) -> int | None:
    try:
        return (date.fromisoformat(today) - date.fromisoformat(seen[:10])).days
    except ValueError:
        return None


def _source_name(source_id: str) -> str:
    from .. import registry

    try:
        return registry.get(source_id).name
    except KeyError:
        return source_id


def marker_signals(service: dict[str, Any], markers, source: str, url: str, today: str) -> list[Signal]:  # noqa: ANN001
    """One signal per kind of console marker the service matches: the strongest marker of that kind."""
    best: dict[str, Any] = {}
    for fp in markers:
        if fingerprints.matches(fp, service) and (fp.kind not in best or (fp.strong and not best[fp.kind].strong)):
            best[fp.kind] = fp
    port, seen = service.get("port"), str(service.get("seen") or "")[:10]
    age = _age(seen, today) if seen else None
    out = []
    for kind, fp in best.items():
        weight = "strong" if fp.strong else "medium"
        when = f", scanned {seen}" if seen else ""
        if weight == "strong" and age is not None and age > SCAN_DAYS:
            weight, when = "medium", f", scanned {seen} ({age} days ago: hosting IPs get reassigned)"
        label = LABELS[kind] + ("" if weight == "strong" else " (probable)" if fp.probable or kind in
                                ("realm", "header", "cert") else "")  # fmt: skip
        origin = _source_name(fp.source)
        detail = f"port {port} matches the console marker '{fp.text}' ({fp.matched_on}, from {origin}){when}"
        out.append(Signal(label, weight, "infrastructure", detail, source, url,
                          f"{label} on port {port}{when}: '{fp.text}' ({origin})",
                          evidence={"port": port, "scanned": seen, "marker": fp.text, "marker_type": kind,
                                    "marker_label": fp.matched_on, "marker_source": origin}))  # fmt: skip
    return out


def console_signals(services: list[dict[str, Any]], rules: Rules, source: str, url: str) -> list[Signal]:
    """Match recorded services against the console markers built from the sources, plus the Sub2API
    gateway title, listed favicons, the reused certificate fingerprint and the console API routes.

    Each service is {port, title, html, favicon, headers, cert, cert_cn, seen} with whatever the
    scanner recorded.
    """
    c = rules.console
    index = rules.index
    markers = fingerprints.load(rules)
    out: list[Signal] = []
    console_hit = False
    for s in services:
        port, title = s.get("port"), (s.get("title") or "").strip()
        where = {"port": port}
        found = marker_signals(s, markers, source, url, index.today)
        console_hit = console_hit or any(x.weight == "strong" for x in found)
        out += found
        if c.get("second_port_title") and title and c["second_port_title"].lower() in title.lower():
            out.append(Signal("Sub2API gateway", "strong", "infrastructure",
                              f"serves '{title}', the AI API gateway ARTEX hosts run", source, url,
                              "Sub2API AI gateway on a second port", evidence=where))  # fmt: skip
        favicon = str(s.get("favicon")) if s.get("favicon") is not None else ""
        listed = index.get("favicon_mmh3", favicon) if favicon else None
        if listed and not any(x.evidence.get("marker_type") == "favicon" for x in found):
            sig = listed.signal("ARTEX console favicon", "infrastructure", "ARTEX console favicon", index.today,
                                **where, seen_by=source)  # fmt: skip
            sig.url = url
            out.append(sig)
        routes = [p for p in c.get("api_paths", []) if p in (s.get("html") or "")]
        if len(routes) >= 2:
            out.append(Signal("ARTEX console API routes", "strong", "infrastructure",
                              f"the page the scanner recorded calls the ARTEX console API ({', '.join(routes[:4])})",
                              source, url, "ARTEX console API routes in the page",
                              evidence={**where, "routes": routes}))  # fmt: skip
        if c.get("certificate") and (s.get("cert") or "").lower() == c["certificate"].lower():
            out.append(Signal("ARTEX operator certificate", "strong", "infrastructure",
                              "presents the self-signed certificate reused across ARTEX hosts",
                              source, url, "ARTEX operator TLS cert reused", evidence=where))  # fmt: skip
    if not console_hit:
        watched = _ports(rules)
        for port in sorted({s["port"] for s in services if s.get("port") in watched}):
            label, meaning = PORTS.get(port, ("ARTEX-related port open", "a port listed for ARTEX"))
            pages = [s for s in services if s.get("port") == port and (s.get("title") or s.get("html"))]
            if pages and not any(x.evidence.get("port") == port for x in out):
                seen = str(pages[0].get("title") or "a page")[:80]
                out.append(Signal("ARTEX port open, other software", "context", "exposure",
                                  f"port {port} is open, but the scanner recorded '{seen}' there, not the ARTEX "
                                  "console", source, url, f"port {port} open, not the ARTEX console ({seen})",
                                  evidence={"port": port}))  # fmt: skip
                continue
            out.append(Signal("ARTEX port open", "weak", "exposure", f"{meaning}. Weak on its own", source, url,
                              label, evidence={"port": port}))  # fmt: skip
    return out


def shodan_services(data: dict) -> list[dict[str, Any]]:
    """Shodan host or search records, in the service shape console_signals reads."""
    services = []
    for item in data.get("data", []) if "data" in data else [data]:
        http = item.get("http") or {}
        cert = (item.get("ssl") or {}).get("cert") or {}
        services.append({"port": item.get("port"), "title": http.get("title"), "html": http.get("html") or "",
                         "favicon": (http.get("favicon") or {}).get("hash"), "headers": item.get("data") or "",
                         "cert": (cert.get("fingerprint") or {}).get("sha256"),
                         "cert_cn": (cert.get("subject") or {}).get("CN"),
                         "seen": str(item.get("timestamp") or "")[:10]})  # fmt: skip
    return services


def _headers(headers: Any) -> str:
    """Censys headers ({name: [values]} or [{key, value}]) as raw 'Name: value' lines."""
    if isinstance(headers, dict):
        return "\n".join(f"{k}: {', '.join(v) if isinstance(v, list) else v}" for k, v in headers.items())
    if isinstance(headers, list):
        return "\n".join(f"{h.get('key', '')}: {h.get('value', '')}" for h in headers if isinstance(h, dict))
    return ""


class InternetDB(Source):
    name, title, site = "internetdb", "Shodan InternetDB", "https://internetdb.shodan.io"
    kinds = ("ip",)

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        response = net.get(f"https://internetdb.shodan.io/{value}", ok=(200, 404))
        if response.status_code == 404:
            return []
        data = response.json()
        url = f"https://www.shodan.io/host/{value}"
        out = console_signals([{"port": p} for p in data.get("ports", [])], rules, "shodan", url)
        if rules.raw.get("meta", {}).get("cve") in data.get("vulns", []):
            out.append(Signal("NemesIIS CVE matched", "context", "exposure",
                              "Shodan matched the NemesIIS CVE to this host's banner", "shodan", url,
                              "NemesIIS CVE matched to banner"))  # fmt: skip
        tags = [t for t in data.get("tags", []) if t in ("c2", "malware", "compromised", "scanner", "honeypot")]
        if tags:
            out.append(Signal("Shodan tags", "context", "reputation", ", ".join(tags), "shodan", url,
                              "tagged " + ", ".join(tags)))  # fmt: skip
        return out


class Shodan(Source):
    name, title, site = "shodan", "Shodan", "https://www.shodan.io"
    kinds = ("ip",)
    key_name, needs_key = "shodan", True
    signup = "https://account.shodan.io/register"

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        response = net.get(f"https://api.shodan.io/shodan/host/{value}", params={"key": self.key()}, ok=(200, 404))
        if response.status_code == 404:
            return []
        data = response.json()
        self._facts = {k: str(v) for k, v in (("asn", data.get("asn")), ("org", data.get("org"))) if v}
        return console_signals(shodan_services(data), rules, "shodan", f"https://www.shodan.io/host/{value}")


class Censys(Source):
    name, title, site = "censys", "Censys", "https://platform.censys.io"
    kinds = ("ip",)
    key_name, needs_key = "censys", True
    signup = "https://accounts.censys.io/register"

    def key(self) -> str | None:
        found = config.key("censys") or (config.key("censys_id") and config.key("censys_secret") and "id+secret")
        if not found:
            raise NoKey(self.name)
        return found

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        """CENSYS_API_ID and CENSYS_API_SECRET: the Search API v2. CENSYS_API_TOKEN: the Platform API."""
        if self.key() == "id+secret":
            return self._v2(value, rules)
        response = net.get(f"https://api.platform.censys.io/v3/global/asset/host/{value}",
                           headers={"Authorization": f"Bearer {self.key()}", "Accept": "application/json"},
                           ok=(200, 404))  # fmt: skip
        if response.status_code == 404:
            return []
        host = (response.json().get("result") or {}).get("resource") or {}
        system = host.get("autonomous_system") or {}
        if system.get("asn"):
            self._facts = {"asn": f"AS{system['asn']}", "org": system.get("name", "")}
        url = f"https://platform.censys.io/hosts/{value}"
        services = []
        for s in host.get("services", []):
            cert = s.get("cert") or {}
            http = (s.get("endpoints") or [{}])[0].get("http") or {}
            services.append({"port": s.get("port"), "title": http.get("html_title"), "html": http.get("body") or "",
                             "headers": _headers(http.get("headers")), "cert": cert.get("fingerprint_sha256"),
                             "cert_cn": ((cert.get("parsed") or {}).get("subject") or {}).get("common_name"),
                             "seen": str(s.get("scan_time") or "")[:10]})  # fmt: skip
        return self._signals(host, services, rules, url)

    def _v2(self, value: str, rules: Rules) -> list[Signal]:
        response = net.get(f"https://search.censys.io/api/v2/hosts/{value}",
                           auth=(config.key("censys_id"), config.key("censys_secret")),
                           headers={"Accept": "application/json"}, ok=(200, 404))  # fmt: skip
        if response.status_code == 404:
            return []
        host = response.json().get("result") or {}
        system = host.get("autonomous_system") or {}
        if system.get("asn"):
            self._facts = {"asn": f"AS{system['asn']}", "org": system.get("name", "")}
        services = []
        for s in host.get("services", []):
            http = (s.get("http") or {}).get("response") or {}
            leaf = ((s.get("tls") or {}).get("certificates") or {}).get("leaf_data") or {}
            services.append({"port": s.get("port"), "title": http.get("html_title"), "html": http.get("body") or "",
                             "headers": _headers(http.get("headers")), "cert": s.get("certificate"),
                             "cert_cn": (leaf.get("subject") or {}).get("common_name"),
                             "seen": str(s.get("observed_at") or host.get("last_updated_at") or "")[:10]})  # fmt: skip
        return self._signals(host, services, rules, f"https://search.censys.io/hosts/{value}")

    def _signals(self, host: dict, services: list[dict], rules: Rules, url: str) -> list[Signal]:
        out = console_signals(services, rules, "censys", url)
        labels = [str(x.get("value", x)) if isinstance(x, dict) else str(x)
                  for x in host.get("labels", []) + host.get("threats", [])]  # fmt: skip
        hit = [x for x in labels if any(w.lower() in x.lower() for w in rules.console.get("censys_labels", []))]
        if hit:
            out.append(Signal("Censys threat label", "strong", "infrastructure",
                              f"Censys labels this host {', '.join(hit)}", "censys", url,
                              f"Censys label: {', '.join(hit)}"))  # fmt: skip
        return out


class ScanEngine(Source):
    """FOFA, ZoomEye, Hunter.how, Netlas, ONYPHE or Criminal IP asked what it recorded on one address,
    matched against the console markers. Each costs that engine's credits; answers are cached a day."""

    kinds = ("ip",)
    needs_key = True
    engine = ""

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        from .. import scans

        services = scans.host_services(self.engine, self.key() or "", value)
        return console_signals(services, rules, self.name, self.site)


def _engine(engine: str, title: str, site: str, signup: str) -> type[ScanEngine]:
    return type(
        f"ScanEngine_{engine}",
        (ScanEngine,),
        {"name": engine, "title": title, "site": site, "key_name": engine, "signup": signup, "engine": engine},
    )


FOFA = _engine("fofa", "FOFA", "https://en.fofa.info", "https://en.fofa.info")
ZoomEye = _engine("zoomeye", "ZoomEye", "https://www.zoomeye.ai", "https://www.zoomeye.ai")
HunterHow = _engine("hunter_how", "Hunter.how", "https://hunter.how", "https://hunter.how")
Netlas = _engine("netlas", "Netlas", "https://app.netlas.io", "https://app.netlas.io/registration/")
Onyphe = _engine("onyphe", "ONYPHE", "https://www.onyphe.io", "https://www.onyphe.io/signup")
CriminalIP = _engine("criminalip", "Criminal IP", "https://www.criminalip.io", "https://www.criminalip.io/register")
