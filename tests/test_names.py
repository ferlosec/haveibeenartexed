"""Fork names are learned from the sources' own wording, never listed in the code."""

from haveibeenartexed import names


def test_forks_are_learned_from_source_wording():
    texts = [
        "Scanner client of Alphafork (ARTEX fork)",
        "api-recon spider in upstream ARTEX, also in the Betafork fork",
        "Renamed ARTEX build (Gammaweave) with new defaults",
        "Heading of the English edition",  # no fork wording
    ]
    assert names.learn(texts) == {"alphafork": "Alphafork", "betafork": "Betafork", "gammaweave": "Gammaweave"}


def test_common_words_are_not_fork_names():
    assert names.learn(["the Docker fork build", "The upstream fork"]) == {}


def test_path_pattern_matches_whole_names_only(monkeypatch):
    monkeypatch.setattr(names, "forks", lambda: {"alphafork": "Alphafork"})
    rx = names.path_pattern()
    for path in ("2026/artex-iocs.csv", "reports/ARTEX_IOCs.txt", "Alphafork/hashes.sha256"):
        assert rx.search(path), path
    for path in ("tools/haveibeenartexed.txt", "partexpo/list.csv", "alphaforked/x.txt"):
        assert not rx.search(path), path


def test_new_names_relist_an_unchanged_repository(monkeypatch):
    from haveibeenartexed import feed, registry

    source = registry.get("eset")
    old = {"commit": "abc", "names": ["artex"]}
    monkeypatch.setattr(names, "forks", lambda: {"alphafork": "Alphafork"})
    monkeypatch.setattr(feed, "_github_commit", lambda *a: ("abc", "2026-12-01", {}))
    listed = []

    class Reply:
        def json(self):
            listed.append(True)
            return {"tree": []}

    monkeypatch.setattr(feed.net, "get", lambda *a, **k: Reply())
    got = feed._repo(source, old, folder=feed.cache(), timeout=1)
    assert listed and not got.unchanged  # same commit, but a fork name it never searched for
