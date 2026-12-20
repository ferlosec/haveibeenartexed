from haveibeenartexed.sources.scanners import console_signals


def test_port_alone_is_weak(rules):
    found = console_signals([{"port": 8787}], rules, "test", "")
    assert [(s.name, s.weight) for s in found] == [("ARTEX port open", "weak")]
    assert found[0].short == "ARTEX management console port open"
    assert found[0].evidence == {"port": 8787}


def test_gateway_is_strong(rules):
    found = console_signals([{"port": 8787}, {"port": 8790, "title": "Sub2API – AI API Gateway"}], rules, "t", "")
    assert any(s.name == "Sub2API gateway" and s.weight == "strong" for s in found)


def test_engine_survives_network_failure(rules, documentation_is_public):
    from haveibeenartexed.engine import Engine
    from haveibeenartexed.models import Target

    finding = Engine(rules).check(Target("ip", "203.0.113.214"))
    assert any(a.outcome == "error" for a in finding.asked)
    assert any(s.name == "in a reported operator range" for s in finding.signals)
