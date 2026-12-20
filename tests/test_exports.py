import csv
import io
import json

from haveibeenartexed import report
from haveibeenartexed.logs import analyse


def test_timeline_csv(attack_log, rules):
    rows = list(csv.reader(io.StringIO(report.to_csv([analyse(attack_log, rules)]))))
    assert rows[0] == ["time_utc", "ip", "event", "tag", "status", "weight"]
    assert any(r[3] == "agent speed" for r in rows[1:])


def test_csv_neutralises_formulas(rules):
    from haveibeenartexed.logs import Event, LogReport

    log = LogReport("x", timeline=[Event("2026-12-10 00:00:00", "192.0.2.1", "=HYPERLINK(1)", "strong")])
    assert "'=HYPERLINK" in report.to_csv([log])


def test_stix_bundle(attack_log, rules):
    bundle = json.loads(report.to_stix([analyse(attack_log, rules)]))
    patterns = [o["pattern"] for o in bundle["objects"]]
    assert bundle["type"] == "bundle"
    assert "[ipv4-addr:value = '198.51.100.23']" in patterns
    assert "[file:name = 'w3f9a21c7.aspx']" in patterns
    assert all(o["spec_version"] == "2.1" for o in bundle["objects"])


def test_write_picks_format(tmp_path, attack_log, rules):
    items = [analyse(attack_log, rules)]
    for name in report.DEFAULT_NAMES + ("report.json",):
        path = report.write(str(tmp_path / name), items, rules.updated)
        assert path.stat().st_size > 0
    assert (tmp_path / "report.html").read_text(encoding="utf-8").startswith("<!doctype html>")
