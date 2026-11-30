"""Plain-text rendering of ThreatFox data (CLI output and ?format=text)."""


def _row(label, value):
    return "   - {:<20}{}".format(label + ":", value)


def _flat(value):
    if isinstance(value, list):
        return ", ".join(str(item) for item in value)
    return value


def format_iocs(iocs, title="IOCs"):
    """Render a list of IOC dicts (or a single dict) as readable text."""
    if isinstance(iocs, dict):
        iocs = [iocs]
    if not iocs:
        return "Hmmm🧐...No IOCs found.\n"

    lines = ["Here are {} {}🔎:".format(len(iocs), title), ""]
    for index, ioc in enumerate(iocs, start=1):
        lines.append(" 💣 IOC #{}".format(index))
        lines.append(_row("IOC id", ioc.get("id")))
        lines.append(_row("IOC Value", ioc.get("ioc")))
        lines.append(_row("Type", ioc.get("ioc_type")))
        if ioc.get("ioc_type_desc"):
            lines.append(_row("Type description", ioc["ioc_type_desc"]))
        lines.append(_row("Threat Type", "{} ({})".format(
            ioc.get("threat_type"), ioc.get("threat_type_desc"))))
        lines.append(_row("Malware", ioc.get("malware_printable")))
        lines.append(_row("Confidence level", ioc.get("confidence_level")))
        for label, key in (("Reporter", "reporter"), ("Tags", "tags")):
            if ioc.get(key):
                lines.append(_row(label, _flat(ioc[key])))
        lines.append(_row("Reference Link", ioc.get("reference")))
        lines.append(_row("First Seen", ioc.get("first_seen")))
        lines.append("")
    return "\n".join(lines)


def format_malware_list(data):
    """Render the malware family list (a dict keyed by family id)."""
    if not isinstance(data, dict) or not data:
        return "No malware families returned.\n"

    lines = [
        "** ThreatFox supports {} malware families (sorted by id) 🧠 **".format(
            len(data)),
        "",
    ]
    for family_id in sorted(data):
        entry = data[family_id]
        if isinstance(entry, dict):
            name = entry.get("malware_printable", "N/A")
            alias = entry.get("malware_alias") or "N/A"
        else:
            name, alias = str(entry), "N/A"
        lines.append("{}  |  {}  |  alias: {}".format(family_id, name, alias))
    return "\n".join(lines) + "\n"
