"""CLI: search IOCs by IP address, ip:port or domain."""

import core
import formatters
from cli_common import run


def search_ioc_by_keyword():
    keyword = input("\nEnter the IP/domain you want to search for: ").strip()
    answer = input(
        "Do you want an exact match? true/false [false]: "
    ).strip().lower() or "false"
    if answer not in ("true", "false"):
        print("\n❗❗ Please enter either 'true' or 'false'.\n")
        return

    data = run(core.fetch_ioc_by_keyword, keyword, answer == "true")
    if data is None:
        return
    title = "IOCs matching '{}'".format(keyword)
    print("\n" + formatters.format_iocs(data, title))
