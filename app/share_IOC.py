"""CLI: submit a new IOC to ThreatFox."""

import core
from cli_common import run


def submit_ioc():
    print("\n** Submit an IOC to Threatfox **")
    print("** Help us lead the charge in threat intelligence and incident response 🛡 ⚔  **")

    ioc_type = input(
        "IOC type (domain, url, ip:port, md5_hash, sha256_hash): ").strip()
    threat_type = input(
        "Threat type (e.g., payload_delivery, botnet_cc): ").strip()
    malware = input(
        "Malpedia malware name (use 'List malware families' to look it up): "
    ).strip()
    confidence = input("Confidence level (0-100): ").strip()
    iocs = input("IOC you want to submit (e.g. tooeviltoexist.com): ").strip()
    comment = input("Comment on the IOC (optional): ").strip()

    required = (
        ("IOC type", ioc_type), ("IOC", iocs), ("Threat type", threat_type),
        ("Malware family name", malware), ("Confidence level", confidence),
    )
    missing = [label for label, value in required if not value]
    if missing:
        print("\n[ERROR] The following fields are required: {}\n".format(
            ", ".join(missing)))
        return

    try:
        confidence = int(confidence)
    except ValueError:
        print("\nERROR❗❗: Confidence must be an integer between 0 and 100.\n")
        return

    result = run(
        core.submit_new_ioc, ioc_type, iocs, threat_type, malware,
        confidence, comment,
    )
    if result is None:
        print("😞 HMMM... Your submission failed. Please check the message above.")
        return
    print("\n🎉 HOORAY!! Your submission is successful! "
          "Thank you for contributing to a safer cyber space")
