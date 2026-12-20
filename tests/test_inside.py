from haveibeenartexed.inside import check


def test_mounted_image(tmp_path, rules):
    root = tmp_path
    (root / "inetpub" / "wwwroot" / "aspnet_client").mkdir(parents=True)
    (root / "inetpub" / "wwwroot" / "aspnet_client" / "inject_memshell.aspx").write_text("<%@ Page %>")
    (root / "ProgramData" / "WinHost").mkdir(parents=True)
    (root / "ProgramData" / "WinHost" / "winhost.exe").write_bytes(b"MZ")
    before = sorted(p for p in root.rglob("*"))
    report = check(str(root), rules)
    assert report.verdict == "artexed"
    assert {h.meaning for h in report.files} >= {"memory web shell", "implant"}
    assert sorted(p for p in root.rglob("*")) == before  # read-only: nothing written


def test_clean_image(tmp_path, rules):
    (tmp_path / "inetpub" / "wwwroot").mkdir(parents=True)
    (tmp_path / "inetpub" / "wwwroot" / "default.aspx").write_text("hi")
    assert check(str(tmp_path), rules).verdict == "not artexed"
