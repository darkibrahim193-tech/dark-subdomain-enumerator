"""Tests for the Subdomain Enumerator — ALL MOCKED.

No real network calls: requests.get is faked with canned crt.sh
JSON, socket.getaddrinfo is faked for --resolve.
"""

import json
import sys
from pathlib import Path
from unittest import mock

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import main


# ---------------------------------------------------------------- helpers

def fake_entries():
    """A small canned crt.sh response (list of cert entries)."""
    return [
        {"name_value": "example.com"},
        {"name_value": "www.example.com"},
        {"name_value": "*.api.example.com"},
        {"name_value": "mail.example.com\nsmtp.example.com"},
        {"name_value": "WWW.EXAMPLE.COM"},
        {"name_value": "other.org"},          # outside the target domain
        {"name_value": "notexample.com"},     # suffix look-alike, must be dropped
        {"name_value": "*.example.com"},      # bare wildcard on the apex
        {"name_value": ""},
        {"name_value": "deep.sub.example.com"},
    ]


class FakeResponse:
    def __init__(self, status_code=200, payload=None, bad_json=False):
        self.status_code = status_code
        self._payload = payload
        self._bad_json = bad_json

    def json(self):
        if self._bad_json:
            raise ValueError("No JSON object could be decoded")
        return self._payload


def mock_get(payload=None, status_code=200, bad_json=False):
    return mock.Mock(return_value=FakeResponse(status_code, payload, bad_json))


# ---------------------------------------------------------------- validation

@pytest.mark.parametrize("good", [
    "example.com", "EXAMPLE.COM", "  example.com  ", "sub.example.co.uk",
    "my-site.example.org", "a.b.c.example.io", "example.com.",
])
def test_validate_domain_accepts(good):
    assert main.validate_domain(good) == good.strip().lower().rstrip(".")


@pytest.mark.parametrize("bad", [
    "", "   ", "http://example.com", "https://example.com",
    "example.com/path", "example.com?x=1", "example.com#frag",
    "user@example.com", "example.com:443", "exa mple.com",
    "exa_mple.com", "example", "localhost", "192.168.1.1",
    "127.0.0.1", "::1", "-bad.example.com", "bad-.example.com",
    "example.c", "example.123", "a" * 64 + ".example.com",
])
def test_validate_domain_rejects(bad):
    with pytest.raises(ValueError):
        main.validate_domain(bad)


def test_validate_domain_none():
    with pytest.raises(ValueError):
        main.validate_domain(None)


# ---------------------------------------------------------------- parsing

def test_parse_subdomains_dedupes_and_filters():
    subs, wildcards, total = main.parse_subdomains(fake_entries(), "example.com")
    assert subs == [
        "deep.sub.example.com",
        "example.com",
        "mail.example.com",
        "smtp.example.com",
        "api.example.com",
        "www.example.com",
    ] or sorted(subs) == sorted([
        "deep.sub.example.com", "example.com", "mail.example.com",
        "smtp.example.com", "api.example.com", "www.example.com",
    ])
    assert "other.org" not in subs
    assert "notexample.com" not in subs
    assert total == len(fake_entries())


def test_parse_subdomains_wildcard_count():
    # "*.api.example.com" and "*.example.com" -> 2 wildcards
    _, wildcards, _ = main.parse_subdomains(fake_entries(), "example.com")
    assert wildcards == 2


def test_parse_subdomains_case_insensitive():
    subs, _, _ = main.parse_subdomains(
        [{"name_value": "WWW.Example.COM"}], "example.com")
    assert subs == ["www.example.com"]


def test_parse_subdomains_multiline():
    subs, _, _ = main.parse_subdomains(
        [{"name_value": "a.example.com\nb.example.com\nc.example.com"}],
        "example.com")
    assert subs == ["a.example.com", "b.example.com", "c.example.com"]


def test_parse_subdomains_empty():
    assert main.parse_subdomains([], "example.com") == ([], 0, 0)
    assert main.parse_subdomains(None, "example.com") == ([], 0, 0)


def test_parse_subdomains_apex_only():
    subs, wildcards, total = main.parse_subdomains(
        [{"name_value": "example.com"}], "example.com")
    assert subs == ["example.com"] and wildcards == 0 and total == 1


# ---------------------------------------------------------------- fetching

def test_fetch_crtsh_success():
    with mock.patch("main.requests.get", mock_get(fake_entries())):
        data = main.fetch_crtsh("example.com", sleep=lambda s: None)
    assert data == fake_entries()


def test_fetch_crtsh_uses_encoded_wildcard_query():
    with mock.patch("main.requests.get", mock_get([])) as get:
        main.fetch_crtsh("example.com", sleep=lambda s: None)
    url = get.call_args.args[0]
    assert url == "https://crt.sh/?q=%25.example.com&output=json"


def test_fetch_crtsh_sends_browser_ua_and_timeout():
    with mock.patch("main.requests.get", mock_get([])) as get:
        main.fetch_crtsh("example.com", sleep=lambda s: None)
    kwargs = get.call_args.kwargs
    assert "Mozilla" in kwargs["headers"]["User-Agent"]
    assert kwargs["timeout"] == 20


def test_fetch_crtsh_retries_429_then_succeeds():
    calls = {"n": 0}

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return FakeResponse(429, None)
        return FakeResponse(200, fake_entries())

    with mock.patch("main.requests.get", side_effect=flaky):
        data = main.fetch_crtsh("example.com", sleep=lambda s: None)
    assert calls["n"] == 2
    assert data == fake_entries()


def test_fetch_crtsh_retries_500_then_succeeds():
    calls = {"n": 0}

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] < 3:
            return FakeResponse(503, None)
        return FakeResponse(200, [])

    with mock.patch("main.requests.get", side_effect=flaky):
        data = main.fetch_crtsh("example.com", sleep=lambda s: None)
    assert calls["n"] == 3 and data == []


def test_fetch_crtsh_gives_up_after_retries():
    with mock.patch("main.requests.get", mock_get(None, status_code=500)):
        with pytest.raises(main.CrtShError):
            main.fetch_crtsh("example.com", sleep=lambda s: None)


def test_fetch_crtsh_404_is_error():
    with mock.patch("main.requests.get", mock_get(None, status_code=404)):
        with pytest.raises(main.CrtShError):
            main.fetch_crtsh("example.com", sleep=lambda s: None)


def test_fetch_crtsh_non_json_is_error():
    with mock.patch("main.requests.get", mock_get(bad_json=True)):
        with pytest.raises(main.CrtShError):
            main.fetch_crtsh("example.com", sleep=lambda s: None)


def test_fetch_crtsh_connection_error():
    with mock.patch("main.requests.get",
                    side_effect=requests.ConnectionError("boom")):
        with pytest.raises(main.CrtShError):
            main.fetch_crtsh("example.com", sleep=lambda s: None)


def test_fetch_crtsh_timeout():
    with mock.patch("main.requests.get",
                    side_effect=requests.Timeout("slow")):
        with pytest.raises(main.CrtShError):
            main.fetch_crtsh("example.com", sleep=lambda s: None)


# ---------------------------------------------------------------- resolve

def test_resolve_marks_resolved_and_unresolved():
    def fake_getaddrinfo(host, port, proto=0):
        if host == "www.example.com":
            return [(socket.AF_INET, None, None, None, ("93.184.216.34", 443))]
        raise OSError("no such host")

    import socket
    with mock.patch("main.socket.getaddrinfo", side_effect=fake_getaddrinfo):
        out = main.resolve_subdomains(
            ["www.example.com", "gone.example.com"])
    assert out == {"www.example.com": "93.184.216.34", "gone.example.com": None}


def test_resolve_never_raises():
    with mock.patch("main.socket.getaddrinfo",
                    side_effect=Exception("weird")):
        out = main.resolve_subdomains(["www.example.com"])
    assert out == {"www.example.com": None}


# ---------------------------------------------------------------- pipeline

def test_enumerate_domain_pipeline():
    with mock.patch("main.requests.get", mock_get(fake_entries())):
        report = main.enumerate_domain("example.com", sleep=lambda s: None)
    assert report["domain"] == "example.com"
    assert report["unique_subdomains"] == 6
    assert report["wildcard_count"] == 2
    assert report["total_certificates"] == len(fake_entries())
    assert report["resolved"] is None
    assert report["version"] == "4.0.4"


def test_enumerate_domain_with_resolve():
    with mock.patch("main.requests.get", mock_get(fake_entries())), \
         mock.patch("main.socket.getaddrinfo",
                    return_value=[(2, None, None, None, ("1.2.3.4", 443))]):
        report = main.enumerate_domain(
            "example.com", resolve=True, sleep=lambda s: None)
    assert all(ip == "1.2.3.4" for ip in report["resolved"].values())


def test_enumerate_domain_empty_results():
    with mock.patch("main.requests.get", mock_get([])):
        report = main.enumerate_domain("example.com", sleep=lambda s: None)
    assert report["subdomains"] == [] and report["unique_subdomains"] == 0


# ---------------------------------------------------------------- CLI

def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main.main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "4.0.4"


def test_help_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main.main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "--resolve" in out and "--output" in out and "--file" in out


def test_cli_invalid_domain_exit_code_2(capsys):
    assert main.main(["http://example.com"]) == 2


def test_cli_ip_target_exit_code_2(capsys):
    assert main.main(["192.168.1.1"]) == 2


def test_cli_request_failure_exit_code_1(capsys):
    with mock.patch("main.requests.get",
                    side_effect=requests.ConnectionError("down")):
        assert main.main(["example.com"]) == 1


def test_cli_json_output_shape(capsys):
    with mock.patch("main.requests.get", mock_get(fake_entries())):
        assert main.main(["example.com", "--json"]) == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["domain"] == "example.com"
    assert data["unique_subdomains"] == 6
    assert data["subdomains"][0] == "api.example.com"
    assert data["version"] == "4.0.4"


def test_cli_output_file(tmp_path):
    target = tmp_path / "subs.txt"
    with mock.patch("main.requests.get", mock_get(fake_entries())):
        assert main.main(["example.com", "--output", str(target)]) == 0
    lines = target.read_text().splitlines()
    assert lines == sorted([
        "deep.sub.example.com", "example.com", "mail.example.com",
        "smtp.example.com", "api.example.com", "www.example.com",
    ])


def test_cli_output_file_unwritable(tmp_path):
    with mock.patch("main.requests.get", mock_get(fake_entries())):
        assert main.main(["example.com", "--output", "/nonexistent-dir/x.txt"]) == 1


def test_cli_file_mode(tmp_path, capsys):
    domains = tmp_path / "domains.txt"
    domains.write_text("example.com\nbad_domain\n")
    with mock.patch("main.requests.get", mock_get(fake_entries())):
        rc = main.main(["--file", str(domains)])
    # example.com succeeds (0), bad_domain is invalid (2) -> last non-zero kept
    assert rc == 2


def test_cli_file_mode_missing_file(capsys):
    assert main.main(["--file", "/nonexistent-domains.txt"]) == 1


def test_cli_file_mode_empty_file(tmp_path):
    empty = tmp_path / "empty.txt"
    empty.write_text("\n\n")
    assert main.main(["--file", str(empty)]) == 0


def test_cli_domain_and_file_conflict():
    with pytest.raises(SystemExit):
        main.main(["example.com", "--file", "domains.txt"])


def test_save_subdomains_writes_one_per_line(tmp_path):
    target = tmp_path / "out.txt"
    assert main.save_subdomains(["b.example.com", "a.example.com"], str(target)) == 2
    assert target.read_text() == "b.example.com\na.example.com\n"


def test_banner_renders(capsys):
    main.show_banner()
    out = capsys.readouterr().out
    assert "SUBDOMAIN" in out
    assert "v4.0.4 by DARK IBRAHIM" in out
    assert max(len(line) for line in out.splitlines()) <= 80


def test_about_renders(capsys):
    main.show_about()
    out = capsys.readouterr().out
    assert "dark-subdomain-enumerator" in out
    assert "darkibrahim193-tech.github.io" in out
    assert "t.me/Hunter_1B4H14" in out
