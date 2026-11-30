#!/usr/bin/env bash
# Smoke test for a running Threat Detector (needs a valid API key for the
# endpoints that reach ThreatFox).
# Usage: ./smoke_test.sh [base_url]     default: http://localhost:8080
BASE="${1:-http://localhost:8080}"
fail=0

check() {  # check <expected-status> <path> [text the body must contain]
    local expected="$1" path="$2" pattern="${3:-}"
    local response status body
    response="$(curl -s -m 30 -w '\n%{http_code}' "${BASE}${path}")"
    status="$(printf '%s\n' "$response" | tail -n1)"
    body="$(printf '%s\n' "$response" | sed '$d')"
    if [ "$status" != "$expected" ]; then
        echo "FAIL  ${path}  (expected ${expected}, got ${status})"
        fail=1
        return
    fi
    if [ -n "$pattern" ] && ! printf '%s' "$body" | grep -q "$pattern"; then
        echo "FAIL  ${path}  (response does not contain '${pattern}')"
        fail=1
        return
    fi
    echo "ok    ${path}"
}

check 200 "/" "running"
check 200 "/recent_iocs?days=1" "IOC #1"
check 200 "/recent_iocs?days=1&format=json" '"ioc"'
check 200 "/malware_list" "alias"
check 400 "/recent_iocs?days=9"
check 400 "/recent_iocs?days=abc"
check 400 "/recent_iocs?format=xml"
check 400 "/ioc_by_hash?hash=nothex"
check 404 "/submit_ioc"
check 404 "/nope"

[ "$fail" -eq 0 ] && echo "All checks passed." || echo "Some checks failed."
exit "$fail"
