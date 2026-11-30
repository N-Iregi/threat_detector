"""CLI: recent IOCs. Prompts only; logic is in core, text in formatters."""

import core
import formatters
from cli_common import run


def get_recent_iocs():
    raw = input(
        "Enter number of days to filter IOCs for (based on first_seen) "
        "Min: 1, Max: 7, Default: 3: "
    ).strip() or "3"

    try:
        days = int(raw)
    except ValueError:
        print("\n⛔ Invalid input. Only a number between 1 & 7 is allowed\n")
        return

    iocs = run(core.fetch_recent_iocs, days)
    if iocs is None:
        return
    title = "IOCs seen in the past {} day(s)".format(days)
    print("\n" + formatters.format_iocs(iocs, title))
