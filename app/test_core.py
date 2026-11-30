"""Tests for validation, core, formatters, the CLI modules and HTTP layer.

Run from the app/ directory:  python -m pytest -q
ThreatFox is always mocked, so no network or API key is needed.
"""

import http.client
import json
import threading
from http.server import ThreadingHTTPServer
from unittest import mock

import pytest

import app_wrapper
import core
import formatters
import regex_validation as rv
from api_client_details import ThreatFoxError

MD5 = "d41d8cd98f00b204e9800998ecf8427e"

SAMPLE_IOC = {
    "id": "1",
    "ioc": "evil.example.com",
    "ioc_type": "domain",
    "threat_type": "botnet_cc",
    "threat_type_desc": "Botnet C&C",
    "malware_printable": "ZLoader",
    "confidence_level": 90,
    "reference": None,
    "first_seen": "2026-11-01 10:00:00 UTC",
}


def ok(data):
    return {"query_status": "ok", "data": data}


def patched(return_value=None, side_effect=None):
    return mock.patch.object(
        core, "threatfox_request",
        return_value=return_value, side_effect=side_effect,
    )


def feed(monkeypatch, *answers):
    """Make input() return the given answers in order."""
    it = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _="": next(it))


# ---- validation ----

def test_hash_validity_autodetect_and_typed():
    assert rv.hash_validity(MD5)
    assert rv.hash_validity(MD5, "md5")
    assert not rv.hash_validity(MD5, "sha256")
    assert not rv.hash_validity("xyz")


def test_domain_validation():
    assert rv.valid_domain("a1.b2.example.com")
    assert not rv.valid_domain("-bad.example.com")
    assert not rv.valid_domain("1.2.3.4")
    assert not rv.valid_domain("not a domain")


def test_ip_port_validation():
    assert rv.valid_ip_port("203.0.113.5:443")
    assert not rv.valid_ip_port("203.0.113.5")
    assert not rv.valid_ip_port("203.0.113.5:99999")


# ---- core ----

@pytest.mark.parametrize("days", [0, 8, -1])
def test_recent_iocs_rejects_bad_days(days):
    with pytest.raises(ValueError):
        core.fetch_recent_iocs(days)


def test_recent_iocs_returns_data():
    with patched(ok([SAMPLE_IOC])):
        assert core.fetch_recent_iocs(1) == [SAMPLE_IOC]


def test_no_result_is_empty_list():
    with patched({"query_status": "no_result"}):
        assert core.fetch_recent_iocs(1) == []


def test_api_error_status_raises():
    body = {"query_status": "illegal_search_term", "data": "bad term"}
    with patched(body):
        with pytest.raises(ThreatFoxError):
            core.fetch_recent_iocs(1)


def test_ioc_id_must_be_numeric():
    with pytest.raises(ValueError):
        core.fetch_ioc_by_id("abc")


def test_hash_search_accepts_md5_rejects_sha1():
    with patched(ok([SAMPLE_IOC])):
        assert core.fetch_iocs_by_hash(MD5) == [SAMPLE_IOC]
    with pytest.raises(ValueError):
        core.fetch_iocs_by_hash("a" * 40)


def test_keyword_accepts_ip_port():
    with patched(ok([SAMPLE_IOC])):
        assert core.fetch_ioc_by_keyword("203.0.113.5:443") == [SAMPLE_IOC]


def test_submit_maps_friendly_hash_type():
    with patched(ok([])) as fake:
        core.submit_new_ioc("md5", MD5, "payload_delivery", "win.zloader", 80)
    sent = fake.call_args[0][0]
    assert sent["ioc_type"] == "md5_hash"
    assert sent["iocs"] == [MD5]


def test_submit_rejects_bare_ip():
    with pytest.raises(ValueError):
        core.submit_new_ioc(
            "ip", "203.0.113.5", "botnet_cc", "win.cobalt_strike", 80)


def test_submit_rejected_by_api_raises():
    body = {"query_status": "illegal_threat_type", "data": "x"}
    with patched(body):
        with pytest.raises(ThreatFoxError):
            core.submit_new_ioc(
                "domain", "evil.example.com", "bogus", "win.zloader", 80)


# ---- formatters ----

def test_format_iocs_accepts_single_dict():
    assert "evil.example.com" in formatters.format_iocs(SAMPLE_IOC)


def test_format_iocs_empty():
    assert "No IOCs" in formatters.format_iocs([])


def test_format_iocs_shows_optional_fields():
    ioc = dict(SAMPLE_IOC, reporter="abuse_ch", tags=["NanoCore", "RAT"])
    text = formatters.format_iocs([ioc])
    assert "abuse_ch" in text and "NanoCore, RAT" in text


def test_format_malware_list_dict():
    data = {"win.zloader": {"malware_printable": "ZLoader",
                            "malware_alias": "Zbot"}}
    text = formatters.format_malware_list(data)
    assert "ZLoader" in text and "Zbot" in text


# ---- CLI modules ----

def test_main_menu_imports():
    import main_menu
    assert callable(main_menu.main)


def test_cli_recent_iocs_default_days(monkeypatch, capsys):
    import query_ioc
    feed(monkeypatch, "")
    with patched(ok([SAMPLE_IOC])) as fake:
        query_ioc.get_recent_iocs()
    assert fake.call_args[0][0]["days"] == 3
    assert "evil.example.com" in capsys.readouterr().out


def test_cli_by_id(monkeypatch, capsys):
    import get_ioc_byID
    feed(monkeypatch, "1")
    with patched(ok(SAMPLE_IOC)):
        get_ioc_byID.search_ioc_by_id()
    assert "evil.example.com" in capsys.readouterr().out


def test_cli_keyword_search(monkeypatch, capsys):
    import search_ioc_keyword
    feed(monkeypatch, "evil.example.com", "true")
    with patched(ok([SAMPLE_IOC])) as fake:
        search_ioc_keyword.search_ioc_by_keyword()
    assert fake.call_args[0][0]["exact_match"] == "true"
    assert "evil.example.com" in capsys.readouterr().out


def test_cli_keyword_invalid_does_not_crash(monkeypatch, capsys):
    import search_ioc_keyword
    feed(monkeypatch, "not a domain", "false")
    search_ioc_keyword.search_ioc_by_keyword()
    assert "valid IP" in capsys.readouterr().out


def test_cli_hash_found(monkeypatch, capsys):
    import search_ioc_hash
    feed(monkeypatch, MD5)
    with patched(ok([SAMPLE_IOC])):
        search_ioc_hash.search_by_file_hash()
    assert "evil.example.com" in capsys.readouterr().out


def test_cli_hash_invalid_does_not_crash(monkeypatch, capsys):
    import search_ioc_hash
    feed(monkeypatch, "zzz")
    search_ioc_hash.search_by_file_hash()
    assert "valid MD5 or SHA256" in capsys.readouterr().out


def test_cli_malware_list(capsys):
    import get_malware_list
    data = {"win.zloader": {"malware_printable": "ZLoader",
                            "malware_alias": "Zbot"}}
    with patched(ok(data)):
        get_malware_list.get_malware_list()
    out = capsys.readouterr().out
    assert "ZLoader" in out and "Zbot" in out


def test_cli_by_malware(monkeypatch, capsys):
    import iocs_malware_fam
    feed(monkeypatch, "win.zloader", "5")
    with patched(ok([SAMPLE_IOC])) as fake:
        iocs_malware_fam.search_ioc_by_malware()
    assert fake.call_args[0][0]["limit"] == 5
    assert "evil.example.com" in capsys.readouterr().out


def test_cli_submit_success(monkeypatch, capsys):
    import share_IOC
    feed(monkeypatch, "domain", "payload_delivery", "win.zloader", "80",
         "evil.example.com", "test")
    with patched(ok([])):
        share_IOC.submit_ioc()
    assert "HOORAY" in capsys.readouterr().out


def test_cli_submit_invalid_ioc(monkeypatch, capsys):
    import share_IOC
    feed(monkeypatch, "domain", "payload_delivery", "win.zloader", "80",
         "not a domain", "")
    with patched(ok([])) as fake:
        share_IOC.submit_ioc()
    out = capsys.readouterr().out
    assert not fake.called
    assert "not a valid" in out and "HOORAY" not in out


def test_cli_submit_api_failure_is_not_reported_as_success(monkeypatch, capsys):
    import share_IOC
    feed(monkeypatch, "domain", "bogus", "win.zloader", "80",
         "evil.example.com", "")
    with patched({"query_status": "illegal_threat_type", "data": "x"}):
        share_IOC.submit_ioc()
    out = capsys.readouterr().out
    assert "failed" in out and "HOORAY" not in out


# ---- HTTP ----

@pytest.fixture()
def port():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), app_wrapper.RequestHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


def get(port, path):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", path)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8")
    ctype = resp.getheader("Content-Type")
    conn.close()
    return resp.status, ctype, body


def test_http_health(port):
    status, _, body = get(port, "/")
    assert status == 200 and "running" in body


def test_http_default_is_plain_text(port):
    with patched(ok([SAMPLE_IOC])):
        status, ctype, body = get(port, "/recent_iocs?days=1")
    assert status == 200
    assert ctype.startswith("text/plain")
    assert "evil.example.com" in body
    assert not body.lstrip().startswith(("[", "{"))


def test_http_json_format(port):
    with patched(ok([SAMPLE_IOC])):
        status, ctype, body = get(port, "/recent_iocs?days=1&format=json")
    assert status == 200
    assert ctype.startswith("application/json")
    assert json.loads(body) == [SAMPLE_IOC]


def test_http_hash_route(port):
    with patched(ok([SAMPLE_IOC])):
        status, _, body = get(port, "/ioc_by_hash?hash=" + MD5)
    assert status == 200 and "evil.example.com" in body


def test_http_bad_days_is_400(port):
    status, _, _ = get(port, "/recent_iocs?days=9")
    assert status == 400


def test_http_non_numeric_days_is_400(port):
    status, _, _ = get(port, "/recent_iocs?days=abc")
    assert status == 400


def test_http_bad_format_is_400(port):
    status, _, _ = get(port, "/recent_iocs?format=xml")
    assert status == 400


def test_http_upstream_failure_is_502(port):
    with patched(side_effect=ThreatFoxError("boom")):
        status, _, body = get(port, "/recent_iocs?days=1")
    assert status == 502 and "boom" in body


def test_http_unknown_path_is_404(port):
    status, _, _ = get(port, "/nope")
    assert status == 404


def test_http_submit_is_not_exposed(port):
    status, _, _ = get(port, "/submit_ioc?ioc_type=domain&iocs=x.com")
    assert status == 404
