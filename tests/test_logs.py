from haveibeenartexed.logs import analyse, parse


def by_ip(report):
    return {f.target.value: f for f in report.addresses}


def test_attack_log(attack_log, rules):
    report = analyse(attack_log, rules)
    assert report.server == "artexed"
    assert report.story == "ARTEX got in: recon, exploit, then a webshell"
    attacker = by_ip(report)["198.51.100.23"]
    assert attacker.verdict == "likely artex"  # no console fingerprint: an operator needs one
    found = {s.name for s in attacker.signals}
    assert {"NemesIIS exploit marker", "web shell used", "agent rhythm", "instant follow-up"} <= found
    assert report.actions[1].startswith("remove webshell w3f9a21c7.aspx")


def test_timeline_tells_the_attack(attack_log, rules):
    report = analyse(attack_log, rules)
    assert {e.ip for e in report.timeline} == {"198.51.100.23"}
    assert [e.tag for e in report.timeline if e.tag] == ["recon sweep", "agent speed"]
    assert report.timeline[0].what.startswith("user agent names")


def test_person_browsing_is_quiet(attack_log, rules):
    assert "192.0.2.10" not in by_ip(analyse(attack_log, rules))


def test_scanner_is_background(attack_log, rules):
    scanner = by_ip(analyse(attack_log, rules))["203.0.113.77"]
    assert scanner.verdict == "possible artex" and scanner.facts["role"] == "scanner"


def test_follow_one_address(attack_log, rules):
    report = analyse(attack_log, rules, ip="203.0.113.77")
    assert [f.target.value for f in report.addresses] == ["203.0.113.77"]


def test_marker_without_success_is_a_knock(rules):
    log = (
        "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent)\n"
        "2026-12-10 10:00:00 192.0.2.9 POST /x.aspx q=NMSXMARK 500 curl/8.0\n"
    )
    assert analyse(log, rules).server == "artex knocked"


def test_marker_that_answered_is_probably(rules):
    log = (
        "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent)\n"
        "2026-12-10 10:00:00 192.0.2.9 POST /x.aspx q=NMSXMARK 200 curl/8.0\n"
    )
    assert analyse(log, rules).server == "probably artexed"


def test_loader_header_when_logged(rules):
    log = (
        "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent) cs(X-P)\n"
        "2026-12-10 10:00:00 192.0.2.9 POST /x.aspx - 500 - TVqQAAMAAAAEAAAA\n"
    )
    assert any(s.name == "loader header" for f in analyse(log, rules).addresses for s in f.signals)


def test_nginx_combined(rules):
    line = (
        '192.0.2.50 - - [10/Dec/2026:03:14:07 +0100] "POST /upload.aspx?x=NEMESIIS_OK HTTP/1.1" 500 12 '
        '"-" "Mozilla/5.0 (compatible; HexStrike/1.0)"'
    )
    requests, _, kind = parse(line)
    assert kind == "nginx/Apache" and requests[0].when.hour == 2  # converted to UTC
    report = analyse(line, rules)
    assert report.server == "artex knocked"


def test_empty_log(rules):
    assert analyse("nothing here", rules).notes[0].startswith("no web server log lines")
