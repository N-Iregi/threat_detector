"""Tests for core, formatters, the CLI and the HTTP layer.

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
from api_client_details import ThreatFoxError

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


# ---- formatters ----

def test_format_iocs_accepts_single_dict():
    assert "evil.example.com" in formatters.format_iocs(SAMPLE_IOC)


def test_format_iocs_empty():
    assert "No IOCs" in formatters.format_iocs([])


def test_format_malware_list_dict():
    data = {"win.zloader": {"malware_printable": "ZLoader"}}
    assert "ZLoader" in formatters.format_malware_list(data)


# ---- CLI ----

def test_cli_recent_iocs_default_days(monkeypatch, capsys):
    import query_ioc
    monkeypatch.setattr("builtins.input", lambda _: "")
    with patched(ok([SAMPLE_IOC])) as fake:
        query_ioc.get_recent_iocs()
    assert fake.call_args[0][0]["days"] == 3
    assert "evil.example.com" in capsys.readouterr().out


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
