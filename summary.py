"""Plain-English summaries of scan results. Always two lines."""

# Short, plain reasons for common services. Anything else uses a generic reason.
PLAIN = {
    "telnet": "Telnet sends passwords as plain text and is a favorite target for attackers.",
    "ftp": "FTP often sends passwords as plain text and may allow anonymous access.",
    "tftp": "TFTP has no login at all, so anyone on the network can use it.",
    "microsoft-ds": "File sharing (SMB) has a history of serious attacks like EternalBlue.",
    "netbios-ssn": "Old Windows file sharing can leak information about the machine.",
    "ms-wbt-server": "Remote Desktop is a common way in for attackers if it is exposed.",
    "vnc": "Remote screen access is risky when the password is weak or missing.",
    "redis": "Redis is often left open without a password, so data can be stolen.",
    "mongodb": "MongoDB is often left open without a login, which exposes data.",
    "mysql": "A database open to the network can be attacked by guessing passwords.",
    "postgresql": "A database open to the network can be attacked by guessing passwords.",
    "http": "Web traffic here is not encrypted, so anyone on the network can read it.",
    "smtp": "Mail servers can be abused to send spam if they are not locked down.",
    "domain": "DNS servers can be abused to attack other machines.",
    "ssh": "SSH is encrypted and normally safe when strong keys or passwords are used.",
    "https": "This web service is encrypted, which is a good sign.",
}

GENERIC = {
    "high": "This kind of service is commonly attacked and should not be open to others.",
    "medium": "This kind of service is sometimes misused, so keep it open only if you need it.",
    "low": "This service looks well protected.",
}


def _plain_reason(port):
    """Short reason for one port."""
    return PLAIN.get(port["service"].lower(), GENERIC[port["risk"]])


def make_summary(ports, target):
    """Two lines about the riskiest findings. Ports must be sorted riskiest first."""
    if not ports:
        return [f"No open ports were found on {target}.",
                "There is nothing to fix right now."]

    top = ports[0]
    count = len(ports)
    plural = "" if count == 1 else "s"
    line1 = (f"{count} open port{plural} found on {target}. "
             f"Riskiest: port {top['port']} ({top['service']}), rated {top['risk']}.")

    if top["risk"] == "low":
        line2 = "Everything found looks low risk."
    else:
        others = sum(1 for p in ports[1:] if p["risk"] == "high")
        line2 = _plain_reason(top)
        if others:
            line2 += f" {others} other port{'s' if others > 1 else ''} also rated high."
        else:
            line2 += " Close it if you do not need it."
    return [line1, line2]


def explain_summary(ports):
    """Two lines that explain the riskiest port from the last scan."""
    if not ports:
        return ["The last scan found no open ports.", "There is nothing to explain."]
    top = ports[0]
    confidence = round(top["confidence"] * 100)
    state = "encrypted" if top["encrypted"] == "yes" else "not encrypted"
    return [
        f"Port {top['port']} ({top['service']}) is rated {top['risk']}, with {confidence}% confidence.",
        f"{_plain_reason(top)} Its traffic is {state}.",
    ]
