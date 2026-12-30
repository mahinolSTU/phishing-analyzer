from urllib.parse import urlparse

from urllib.parse import urlparse
import ipaddress


def analyze_domains(email_data):
    """
    Analyze email domains for suspicious characteristics.
    """

    findings = []
    score = 0

    urls = email_data.get("urls", [])

    for item in urls:
        url = item.get("url", "").strip()
        hostname = urlparse(url).hostname

        if not hostname:
            continue

        hostname = hostname.lower()

        # Ignore IP addresses.
        try:
            ipaddress.ip_address(hostname)
            continue
        except ValueError:
            pass

        labels = hostname.split(".")
        main_label = labels[0]

        # Punycode detection
        if "xn--" in hostname:
            findings.append(
                f"Punycode domain detected: {hostname}"
            )
            score += 25

        else:
            if len(labels) >= 5:
                findings.append(
                    f"Unusually long subdomain structure: {hostname}"
                )
                score += 15

            if any(char.isdigit() for char in main_label):
                findings.append(
                    f"Numbers found in main domain label: {hostname}"
                )
                score += 10

            if main_label.count("-") >= 2:
                findings.append(
                    f"Multiple hyphens in main domain label: {hostname}"
                )
                score += 10

    return {
        "score": min(score, 100),
        "findings": findings
    }
