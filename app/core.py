"""Core ThreatFox logic shared by the CLI and the HTTP server.

Nothing here prints, reads input or knows about HTTP. Functions validate
their arguments, query ThreatFox and return plain Python data.

    bad arguments  -> ValueError
    API problems   -> ThreatFoxError
"""

from api_client_details import ThreatFoxError, threatfox_request
from regex_validation import hash_validity, valid_domain, valid_ip, valid_url


def _query(query_params):
    """Run a query and return its `data`, or raise ThreatFoxError."""
    body = threatfox_request(query_params)
    status = body.get("query_status")
    if status == "ok":
        return body.get("data", [])
    if status == "no_result":
        return []
    detail = body.get("data", "")
    raise ThreatFoxError(
        "ThreatFox query failed: {} {}".format(status, detail).strip()
    )


def fetch_recent_iocs(days=3):
    if not (1 <= days <= 7):
        raise ValueError("Days must be between 1 and 7.")
    return _query({"query": "get_iocs", "days": days})


def fetch_ioc_by_id(ioc_id):
    if not str(ioc_id).isdigit():
        raise ValueError("IOC ID must be numeric.")
    return _query({"query": "ioc", "id": str(ioc_id)})


def fetch_ioc_by_keyword(keyword, exact_match=False):
    if not (valid_ip(keyword) or valid_domain(keyword)):
        raise ValueError("Keyword must be a valid IP address or domain.")
    return _query({
        "query": "search_ioc",
        "search_term": keyword,
        "exact_match": str(exact_match).lower(),
    })


def fetch_iocs_by_hash(file_hash):
    if not hash_validity(file_hash):
        raise ValueError("Invalid file hash format.")
    return _query({"query": "search_hash", "hash": file_hash})


def fetch_malware_list():
    return _query({"query": "malware_list"})


def fetch_iocs_by_malware_family(family, limit=50):
    if not family:
        raise ValueError("Malware family name is required.")
    if not (1 <= limit <= 1000):
        raise ValueError("Limit must be between 1 and 1000.")
    return _query({"query": "malwareinfo", "malware": family, "limit": limit})


def submit_new_ioc(ioc_type, iocs, threat_type, malware, confidence, comment=""):
    if not all([ioc_type, iocs, threat_type, malware]):
        raise ValueError("All required fields must be filled.")
    if not isinstance(confidence, int) or not (0 <= confidence <= 100):
        raise ValueError("Confidence must be an integer between 0 and 100.")

    if ioc_type == "domain" and not valid_domain(iocs):
        raise ValueError("Invalid domain format.")
    if ioc_type == "ip" and not valid_ip(iocs):
        raise ValueError("Invalid IP format.")
    if ioc_type == "url" and not valid_url(iocs):
        raise ValueError("Invalid URL format.")
    if ioc_type in ("md5", "sha1", "sha256") and not hash_validity(iocs):
        raise ValueError("Invalid file hash format.")

    return _query({
        "query": "submit_ioc",
        "ioc_type": ioc_type,
        "iocs": [iocs],
        "threat_type": threat_type,
        "malware": malware,
        "confidence_level": confidence,
        "comment": comment,
    })
