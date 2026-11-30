"""HTTP front end for Threat Detector.

Routing and serialisation only. ThreatFox logic lives in core.py and
plain-text rendering in formatters.py.

Every endpoint returns plain text by default and JSON with ?format=json.
"""

import json
import os
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import core
import formatters
from api_client_details import ThreatFoxError


def _param(params, name, default=None):
    values = params.get(name)
    return values[0] if values else default


def _required(params, name):
    value = _param(params, name)
    if not value:
        raise ValueError("Missing '{}' parameter.".format(name))
    return value


def _as_int(value, name):
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ValueError("'{}' must be an integer.".format(name)) from None


def _recent(params):
    return core.fetch_recent_iocs(_as_int(_param(params, "days", 3), "days"))


def _by_id(params):
    return core.fetch_ioc_by_id(_required(params, "id"))


def _by_keyword(params):
    exact = _param(params, "exact_match", "false").lower() == "true"
    return core.fetch_ioc_by_keyword(_required(params, "keyword"), exact)


def _by_hash(params):
    return core.fetch_iocs_by_hash(_required(params, "hash"))


def _malware_list(params):
    return core.fetch_malware_list()


def _by_malware(params):
    limit = _as_int(_param(params, "limit", 50), "limit")
    return core.fetch_iocs_by_malware_family(_required(params, "family"), limit)


# path -> (handler returning data, formatter for ?format=text)
ROUTES = {
    "/recent_iocs": (_recent, formatters.format_iocs),
    "/ioc_by_id": (_by_id, formatters.format_iocs),
    "/ioc_by_keyword": (_by_keyword, formatters.format_iocs),
    "/ioc_by_hash": (_by_hash, formatters.format_iocs),
    "/malware_list": (_malware_list, formatters.format_malware_list),
    "/ioc_by_malware": (_by_malware, formatters.format_iocs),
}


class RequestHandler(BaseHTTPRequestHandler):
    def _send(self, status, body, content_type="text/plain"):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "{}; charset=utf-8".format(content_type))
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path == "/":
            self._send(200, "Threat Detector API is running.\n")
            return

        route = ROUTES.get(parsed.path)
        if route is None:
            self._send(404, "Error: Endpoint not found.\n")
            return

        handler, formatter = route
        try:
            output_format = _param(params, "format", "text").lower()
            if output_format not in ("text", "json"):
                raise ValueError("'format' must be 'text' or 'json'.")
            data = handler(params)
        except ValueError as err:
            self._send(400, "Bad Request: {}\n".format(err))
        except ThreatFoxError as err:
            self._send(502, "Upstream error: {}\n".format(err))
        except Exception:
            traceback.print_exc(file=sys.stderr)
            self._send(500, "Internal Server Error.\n")
        else:
            if output_format == "json":
                self._send(200, json.dumps(data, indent=2), "application/json")
            else:
                self._send(200, formatter(data))


def run(port=None):
    port = port or int(os.getenv("PORT", 8080))
    httpd = ThreadingHTTPServer(("", port), RequestHandler)
    print("Threat Detector running on port {}...".format(port))
    httpd.serve_forever()


if __name__ == "__main__":
    run()
