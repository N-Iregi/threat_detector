"""ThreatFox API client: authentication, timeouts and error handling."""

import os

import requests
from dotenv import load_dotenv

load_dotenv()

BASE_URL = "https://threatfox-api.abuse.ch/api/v1/"
TIMEOUT_SECONDS = 15


class ThreatFoxError(Exception):
    """Raised when ThreatFox cannot be reached or rejects a query."""


def threatfox_request(query_params):
    """Send query_params to ThreatFox and return the parsed JSON dict.

    Raises ThreatFoxError on any transport, HTTP or parsing failure, so the
    caller (CLI or HTTP server) decides how to present the problem.
    """
    api_key = os.getenv("THREATFOX_API_KEY")
    if not api_key:
        raise ThreatFoxError("THREATFOX_API_KEY is not set (check your .env).")

    headers = {"Content-Type": "application/json", "Auth-Key": api_key}

    try:
        response = requests.post(
            BASE_URL, json=query_params, headers=headers, timeout=TIMEOUT_SECONDS
        )
        response.raise_for_status()
        return response.json()
    except requests.exceptions.Timeout as err:
        raise ThreatFoxError("The request to ThreatFox timed out.") from err
    except requests.exceptions.ConnectionError as err:
        raise ThreatFoxError("Could not connect to ThreatFox.") from err
    except requests.exceptions.HTTPError as err:
        raise ThreatFoxError("HTTP error from ThreatFox: {}".format(err)) from err
    except (requests.exceptions.RequestException, ValueError) as err:
        raise ThreatFoxError("Bad response from ThreatFox: {}".format(err)) from err


def threatfox_post(query_params):
    """Legacy wrapper: prints the error and returns None.

    Kept so the CLI modules you have not converted yet keep working.
    Delete it once every module uses core.py.
    """
    try:
        return threatfox_request(query_params)
    except ThreatFoxError as err:
        print("🌍 {}\n".format(err))
        return None
