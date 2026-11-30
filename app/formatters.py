"""Plain-text rendering of ThreatFox data (CLI output and ?format=text)."""


def format_iocs(iocs, title="IOCs"):
    """Render a list of IOC dicts (or a single dict) as readable text."""
    if isinstance(iocs, dict):
        iocs = [iocs]
    if not iocs:
        return "Hmmm🧐...No IOCs found.\n"

    lines = ["Here are {} {}🔎:".format(len(iocs), title), ""]
    for index, ioc in enumerate(iocs, start=1):
        lines.append(" 💣 IOC #{}".format(index))
        lines.append("   - IOC id:            {}".format(ioc.get("id")))
        lines.append("   - IOC Value:         {}".format(ioc.get("ioc")))
        lines.append("   - Type:              {}".format(ioc.get("ioc_type")))
        lines.append("   - Threat Type:       {} ({})".format(
            ioc.get("threat_type"), ioc.get("threat_type_desc")))
        lines.append("   - Malware:           {}".format(
            ioc.get("malware_printable")))
        lines.append("   - Confidence level:  {}".format(
            ioc.get("confidence_level")))
        lines.append("   - Reference Link:    {}".format(ioc.get("reference")))
        lines.append("   - First Seen:        {}".format(ioc.get("first_seen")))
        lines.append("")
    return "\n".join(lines)


def format_malware_list(data):
    """Render the malware family list (a dict keyed by family id)."""
    if isinstance(data, dict):
        names = {
            str(v.get("malware_printable", key)) if isinstance(v, dict)
            else str(key)
            for key, v in data.items()
        }
    else:
        names = {str(item) for item in data}

    if not names:
        return "No malware families returned.\n"
    lines = ["ThreatFox tracks {} malware families🧠:".format(len(names)), ""]
    lines.extend("  - {}".format(name) for name in sorted(names))
    return "\n".join(lines) + "\n"
