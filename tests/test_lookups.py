"""Part 4: what option 1, the command line, the exports, the log triage and the server check do with
the merged index. Synthetic fixtures only."""

import csv
import hashlib
import io
import json

from rich.console import Console

from haveibeenartexed import cli, feed, render, report
from haveibeenartexed.engine import Engine
from haveibeenartexed.inside import check as server_check
from haveibeenartexed.logs import analyse
from haveibeenartexed.rules import load
from haveibeenartexed.targets import classify

TD_HEADER = "type,value,confidence,context,actor,source,source_url,reported,review_by,framework\n"


def run(capsys, *args):
    code = cli.main(["--offline", "--plain", *args])
    return code, capsys.readouterr().out


# ---------------------------------------------------------------- the command line


def test_every_indicator_type_is_accepted_defanged_too(every_source, capsys):
    for value, kind in (("192[.]0[.]2[.]210", "ip"), ("flash-panel[.]example[.]net", "domain"),
                        ("hxxps://loader[.]example[.]org/stage2.bin", "url"), ("D" * 64, "hash"),
                        ("ffffffffffffffffffffffffffffffff", "hash")):  # fmt: skip
        assert classify(value).kind == kind
        code, out = run(capsys, value)
        assert code in (0, 1) and ("LIKELY ARTEX" in out or "POSSIBLE ARTEX" in out), (value, out)


def test_results_end_without_trailing_notes(every_source, capsys):
    for value in ("d" * 64, "flash-panel.example.net", "203.0.113.90"):
        _, out = run(capsys, value)
        assert "malware answer" not in out and "Passive lookups only" not in out and "never connects" not in out


def test_json_answer_has_verdict_type_reporters_confidence_and_sources(every_source, capsys):
    _, out = run(capsys, "--json", "flash-panel.example.net")
    first = json.loads(out)["results"][0]
    assert first["verdict"] == "likely artex" and first["type"] == "domain"
    assert first["confidence"] == "high"
    assert first["reporters"] == ["FBI FLASH-20261113-001"]
    assert first["sources"] == ["FBI FLASH-20261113-001"]
    assert "detail" in first and first["shared_service"] is None


def test_json_for_a_shared_service(every_source, capsys):
    _, out = run(capsys, "--json", "oast.example.com")
    first = json.loads(out)["results"][0]
    assert first["verdict"] == "no artex signal"
    assert first["shared_service"].startswith("service ARTEX agents are reported to use (legitimate per")


def test_dump_iocs_csv_leaves_shared_services_out(every_source, capsys, tmp_path):
    target = tmp_path / "artex.csv"
    code, out = run(capsys, "--dump-iocs", str(target))
    assert code == 0
    assert str(target.resolve()) in out.replace("\n", "")  # the full path
    rows = list(csv.DictReader(target.open(encoding="utf-8")))
    values = {r["value"] for r in rows}
    assert {"192.0.2.210", "flash-panel.example.net", "https://loader.example.org/stage2.bin"} <= values
    assert not values & {"oast.example.com", "api.example.com", "*.oast.example.com"}
    assert all(r["confidence"] in ("high", "medium", "low") and r["type"] for r in rows)
    assert "shared services left out" in out

    code, _ = run(capsys, "--dump-iocs", str(target), "--include-context")
    rows = list(csv.DictReader(target.open(encoding="utf-8")))
    shared = {r["value"]: r["shared_service"] for r in rows}
    assert "oast.example.com" in shared and shared["oast.example.com"].startswith("service ARTEX agents")


def test_dump_iocs_stix(every_source, capsys, tmp_path):
    target = tmp_path / "artex.stix.json"
    run(capsys, "--dump-iocs", str(target))
    bundle = json.loads(target.read_text(encoding="utf-8"))
    patterns = [o["pattern"] for o in bundle["objects"]]
    assert "[domain-name:value = 'flash-panel.example.net']" in patterns
    assert "[url:value = 'https://loader.example.org/stage2.bin']" in patterns
    assert any(p.startswith("[file:hashes.'SHA-256'") for p in patterns)


def test_include_context_needs_dump_iocs(capsys):
    try:
        cli.main(["--include-context", "192.0.2.1"])
    except SystemExit as exit_:
        assert exit_.code == 3  # every usage error
    assert "--include-context works with --dump-iocs" in capsys.readouterr().err


# ---------------------------------------------------------------- option 6 and option 7


def test_sources_view_lists_every_registry_entry(every_source, rules_file):
    out = io.StringIO()
    render.sources(Console(file=out, width=200, color_system=None), load(rules_file))
    text = out.getvalue()
    from haveibeenartexed import registry

    for source in registry.load():
        assert source.name in text
    assert "needs a key" in text and "ABUSECH_AUTH_KEY" in text
    assert "IP 3 · dom 1" in text  # FBI: unique values in the merged index (one domain is a shared service)


def test_update_lines_render_per_source():
    from haveibeenartexed import registry

    result = feed.Result([feed.Line(registry.get("reversinglabs"), "ReversingLabs ARTEX IOCs +4 IPs", changed=True),
                          feed.Line(registry.get("eset"), "ESET malware-ioc: no ARTEX files yet"),
                          feed.Line(registry.get("fbi"), "FBI FLASH-20261113-001: failed (HTTP 503)", ok=False)])  # fmt: skip
    out = io.StringIO()
    render.update_result(Console(file=out, width=200, color_system=None), result)
    text = out.getvalue()
    assert "[+] ReversingLabs ARTEX IOCs +4 IPs" in text and "[!] FBI FLASH-20261113-001: failed" in text
    assert "skipped, no key: " in text and "ThreatFox" in text


# ---------------------------------------------------------------- option 3: logs


HEAD = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs-host sc-status\n"


def test_log_client_on_the_ip_index(every_source, rules_file):
    rules = load(rules_file)
    rows = "2026-12-10 10:00:00 10.0.0.1 GET / - 443 - 192.0.2.210 Mozilla/5.0 www.example.org 200\n"
    found = {f.target.value: f for f in analyse(HEAD + rows, rules).addresses}
    assert found["192.0.2.210"].verdict == "likely artex"
    assert any(s.name == "listed ARTEX address" for s in found["192.0.2.210"].signals)


def test_log_request_url_on_the_url_index(every_source, rules_file):
    rules = load(rules_file)
    rows = "2026-12-10 10:00:00 10.0.0.1 GET /stage2.bin - 443 - 10.9.9.9 curl/8.0 loader.example.org 200\n"
    result = analyse(HEAD + rows, rules)
    signals = [s for f in result.addresses for s in f.signals]
    assert any(s.name == "listed ARTEX URL" for s in signals)
    other = "2026-12-10 10:00:00 10.0.0.1 GET /index.html - 443 - 10.9.9.9 curl/8.0 loader.example.org 200\n"
    assert not any(s.name == "listed ARTEX URL" for f in analyse(HEAD + other, rules).addresses for s in f.signals)


# ---------------------------------------------------------------- option 4: this server


def test_server_check_hashes_web_scripts_against_the_hash_index(rules_file, tmp_path):
    body = b'<%@ Page Language="C#" %><!-- synthetic test shell -->'
    digest = hashlib.sha256(body).hexdigest()
    extra = feed.cache() / "extra"
    extra.mkdir(parents=True)
    (extra / "test.csv").write_text(TD_HEADER + f"sha256,{digest},high,test web shell,,Example Labs,"
                                    "https://example.com/r,2026-12-01,2099-01-01,artex\n", encoding="utf-8")  # fmt: skip
    root = tmp_path / "image"
    (root / "inetpub" / "wwwroot").mkdir(parents=True)
    (root / "inetpub" / "wwwroot" / "help.aspx").write_bytes(body)
    (root / "inetpub" / "wwwroot" / "default.aspx").write_text("hello")
    before = sorted(p for p in root.rglob("*"))
    result = server_check(str(root), load(rules_file))
    assert result.hashed == 2
    hit = [h for h in result.files if h.path.endswith("help.aspx")]
    assert hit and hit[0].meaning.startswith("listed ARTEX file hash")
    assert result.verdict != "not artexed"
    assert sorted(p for p in root.rglob("*")) == before  # read-only


def test_big_files_are_not_hashed(tmp_path, monkeypatch):
    from haveibeenartexed import inside

    monkeypatch.setattr(inside, "MAX_HASH", 10)
    path = tmp_path / "big.aspx"
    path.write_bytes(b"x" * 11)
    assert inside.digests(path) == {}


# ---------------------------------------------------------------- the web console


def test_web_form_label():
    from haveibeenartexed.web import page

    assert "Check an IP, domain, URL or hash" in page.form()


def test_engine_checks_hosts_of_urls(every_source, rules_file):
    f = Engine(load(rules_file), offline=True).check(classify("https://flash-panel.example.net/any/path"))
    assert any(s.short.startswith("host flash-panel.example.net") for s in f.signals)
    assert report.summary(f)["type"] == "url"


# ---------------------------------------------------------------- online lookups (faked)


class _Reply:
    def __init__(self, data, status=200):
        self._data, self.status_code, self.headers = data, status, {}

    def json(self):
        return self._data


def test_otx_lookup_alone_is_weak_at_most(rules, monkeypatch, documentation_is_public):
    from haveibeenartexed import net

    pulse = {"pulse_info": {"pulses": [{"id": f"p{n}", "name": f"ARTEX agentic intrusions {n}", "tags": ["artex"],
                                        "created": "2026-12-01T00:00:00"} for n in range(3)]}}  # fmt: skip
    monkeypatch.setattr(net, "get", lambda url, **k: _Reply(pulse) if "otx.alienvault.com" in url else _Reply({}, 404))
    monkeypatch.setattr(net, "post", lambda *a, **k: _Reply({}, 404))
    f = Engine(rules).check(classify("203.0.113.90"))
    otx = [s for s in f.signals if s.source == "otx"]
    assert otx and all(s.weight in ("weak", "context") for s in otx)
    assert len([s for s in otx if s.weight == "weak"]) == 1  # one reporter, however many pulses
    assert f.verdict == "no artex signal"  # OTX alone needs a second source


def test_threatfox_lookup_grades_by_confidence(rules, monkeypatch, documentation_is_public):
    from haveibeenartexed import net
    from haveibeenartexed.sources.intel import ThreatFox

    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k")
    rows = [
        {"id": 1, "malware_printable": "ARTEX", "threat_type": "botnet_cc", "tags": ["ARTEX"], "confidence_level": 60}
    ]
    monkeypatch.setattr(net, "post", lambda *a, **k: _Reply({"query_status": "ok", "data": rows}))
    found = ThreatFox().lookup("domain", "c2.example.net", rules)
    assert [(s.weight, s.short) for s in found] == [("medium", "ThreatFox IOC about ARTEX (medium confidence)")]
    other = [{"id": 2, "malware_printable": "SomeRAT", "threat_type": "botnet_cc", "tags": [], "confidence_level": 100}]
    monkeypatch.setattr(net, "post", lambda *a, **k: _Reply({"query_status": "ok", "data": other}))
    assert [s.weight for s in ThreatFox().lookup("ip", "203.0.113.9", rules)] == ["context"]


def test_censys_id_and_secret_use_basic_auth(rules, monkeypatch):
    from haveibeenartexed import net
    from haveibeenartexed.sources.scanners import Censys

    monkeypatch.setenv("CENSYS_API_ID", "id-1")
    monkeypatch.setenv("CENSYS_API_SECRET", "secret-1")
    seen = {}

    def get(url, **kwargs):
        seen.update(url=url, auth=kwargs.get("auth"))
        return _Reply(
            {
                "result": {
                    "autonomous_system": {"asn": 64500, "name": "Example"},
                    "services": [{"port": 443, "http": {"response": {"html_title": "Example"}}}],
                }
            }
        )

    monkeypatch.setattr(net, "get", get)
    source = Censys()
    source.lookup("ip", "203.0.113.5", rules)
    assert seen == {"url": "https://search.censys.io/api/v2/hosts/203.0.113.5", "auth": ("id-1", "secret-1")}
    assert source.facts()["asn"] == "AS64500"


def test_config_file_takes_short_names_and_variable_names(monkeypatch):
    from haveibeenartexed import config

    monkeypatch.setattr(config, "_file", lambda: {"keys": {"ABUSECH_AUTH_KEY": "a", "shodan": "s"}})
    assert config.key("ABUSECH_AUTH_KEY") == "a" and config.key("threatfox") == "a"
    assert config.key("SHODAN_API_KEY") == "s"
    monkeypatch.setenv("SHODAN_API_KEY", "env")
    assert config.key("shodan") == "env"  # the environment wins
