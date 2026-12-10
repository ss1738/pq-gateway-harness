"""tools/corpus_fetch.py decides how to fetch a record from its URL: only a real gist.github.com host gets the
/raw suffix and is treated as plain text. A URL that merely contains that string must not."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("corpus_fetch", ROOT / "tools" / "corpus_fetch.py")
assert spec is not None and spec.loader is not None
cf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cf)

GIST = "https://gist.github.com/someone/0123456789abcdef"
LOOKALIKES = [
    "https://example.com/gist.github.com/page",
    "https://gist.github.com.evil.example/x",
    "https://evil.example/?u=gist.github.com",
    "https://evil.example/#gist.github.com",
    "https://user@evil.example/gist.github.com",
    "https://notgist.github.com/x",
]


def fetched_url(url: str, monkeypatch: pytest.MonkeyPatch) -> str:
    """The URL s5() hands to curl, without any network."""
    seen: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        return SimpleNamespace(stdout="")

    monkeypatch.setattr(cf.subprocess, "run", fake_run)
    cf.s5({"url": url})
    return seen[0][-1]


def test_real_gist_host_gets_raw_suffix(monkeypatch):
    assert fetched_url(GIST, monkeypatch) == GIST + "/raw"


def test_host_comparison_ignores_case_and_port(monkeypatch):
    assert fetched_url("https://GIST.GitHub.com:443/a/b", monkeypatch).endswith("/raw")


@pytest.mark.parametrize("url", LOOKALIKES)
def test_lookalike_urls_do_not_get_raw_suffix(url, monkeypatch):
    assert fetched_url(url, monkeypatch) == url


@pytest.mark.parametrize("url", [GIST, "https://GIST.github.com/x", *LOOKALIKES])
def test_is_gist_matches_only_the_real_host(url):
    assert cf.is_gist(url) is (url in (GIST, "https://GIST.github.com/x"))
