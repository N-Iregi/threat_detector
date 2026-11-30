"""CLI: look up one IOC by its ThreatFox id."""

import core
import formatters
from cli_common import run


def search_ioc_by_id():
    ioc_id = input("\nEnter the IOC id to look up: ").strip()
    data = run(core.fetch_ioc_by_id, ioc_id)
    if data is None:
        return
    title = "IOC(s) found for id {}".format(ioc_id)
    print("\n🎯 " + formatters.format_iocs(data, title))
