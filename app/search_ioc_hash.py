"""CLI: find IOCs associated with a file hash."""

import core
import formatters
from cli_common import run


def search_by_file_hash():
    file_hash = input("\nEnter file hash (MD5/SHA256): ").strip()
    data = run(core.fetch_iocs_by_hash, file_hash)
    if data is None:
        return
    title = "IOCs associated with hash {}".format(file_hash)
    print("\n" + formatters.format_iocs(data, title))
