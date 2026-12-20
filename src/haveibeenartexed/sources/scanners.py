"""Internet scanners' records: what Shodan and Censys already saw on the host.

This is where ARTEX can be identified rather than suspected: the console's page title, favicon
hash and certificate, and the Sub2API gateway on a second port, are fingerprints of the software
itself. A port number alone is not.
"""

from __future__ import annotations

from typing import Any

from .. import config, net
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


def console_signals(services: list[dict[str, Any]], rules: Rules, source: str, url: str) -> list[Signal]:
    """Match recorded services against the console fingerprints in the rules and the feed.

    Each service is {port, title, favicon, cert} with whatever the scanner recorded.
    """
    c = rules.console
    index = rules.index
    out: list[Signal] = []
    title_hit = False
    for s in services:
        port, title = s.get("port"), (s.get("title") or "").strip()
        where = {"port": port}
        if c.get("page_title") and title and c["page_title"].lower() in title.lower():
            title_hit = True
            out.append(Signal("ARTEX console page", "strong", "infrastructure",
                              f"serves the console page title '{title}'", source, url, "ARTEX console page title",
                              evidence=where))  # fmt: skip
        if c.get("second_port_title") and c["second_port_title"].lower() in title.lower():
            out.append(Signal("Sub2API gateway", "strong", "infrastructure",
                              f"serves '{title}', the AI API gateway ARTEX hosts run", source, url,
                              "Sub2API AI gateway on a second port", evidence=where))  # fmt: skip
        favicon = str(s.get("favicon")) if s.get("favicon") is not None else ""
        listed = index.get("favicon_mmh3", favicon) if favicon else None
        if listed:
            sig = listed.signal("ARTEX console favicon", "infrastructure", "ARTEX console favicon", index.today,
                                **where, seen_by=source)  # fmt: skip
            sig.url = url
            out.append(sig)
        elif favicon and c.get("favicon") and favicon == str(c["favicon"]):
            out.append(Signal("ARTEX console favicon", "strong", "infrastructure", f"favicon {favicon}", source,
                              url, "ARTEX console favicon", evidence=where))  # fmt: skip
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
    if not title_hit:
        watched = _ports(rules)
        for port in sorted({s["port"] for s in services if s.get("port") in watched}):
            label, meaning = PORTS.get(port, ("ARTEX-related port open", "a port listed for ARTEX"))
            out.append(Signal("ARTEX port open", "weak", "exposure", f"{meaning}. Weak on its own", source, url,
                              label, evidence={"port": port}))  # fmt: skip
    return out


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
        services = []
        for item in data.get("data", []):
            http = item.get("http") or {}
            cert = ((item.get("ssl") or {}).get("cert") or {}).get("fingerprint", {}).get("sha256")
            services.append({"port": item.get("port"), "title": http.get("title"),
                             "favicon": (http.get("favicon") or {}).get("hash"), "cert": cert,
                             "html": http.get("html") or ""})  # fmt: skip
        return console_signals(services, rules, "shodan", f"https://www.shodan.io/host/{value}")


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
            cert = (s.get("cert") or {}).get("fingerprint_sha256")
            title = ((s.get("endpoints") or [{}])[0].get("http") or {}).get("html_title")
            services.append({"port": s.get("port"), "title": title, "cert": cert})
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
            services.append({"port": s.get("port"), "title": http.get("html_title"),
                             "cert": s.get("certificate")})  # fmt: skip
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
