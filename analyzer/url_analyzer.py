
from urllib.parse import urlparse
import ipaddress


def analyze_urls(email_data):
    """
    Analyze URLs extracted from an email.
    """

    findings = []
    score = 0

    urls = email_data.get("urls", [])

    for item in urls:
        url = item.get("url", "").strip()

        if not url:
            continue

        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            findings.append(f"Invalid URL detected: {url}")
            score += 15
            continue

        hostname = hostname.lower()

        # Check for HTTP instead of HTTPS
        if parsed.scheme.lower() == "http":
            findings.append(f"URL does not use HTTPS: {url}")
            score += 10

        # Check visible link versus actual destination
        display_text = item.get("display_text", "").strip()

        if display_text:
            visible_url = display_text

            if visible_url.lower().startswith("www."):
                visible_url = "https://" + visible_url

            visible_parsed = urlparse(visible_url)

            if (
                visible_parsed.scheme.lower() in ("http", "https")
                and visible_parsed.hostname
                and visible_parsed.hostname.lower() != hostname
            ):
                findings.append(
                    f"Visible link does not match actual destination: "
                    f"{display_text} -> {url}"
                )
                score += 30

        # Check whether the hostname is an IP address
        try:
            ipaddress.ip_address(hostname)

            findings.append(
                f"URL uses an IP address instead of a domain: {url}"
            )
            score += 30

        except ValueError:
            pass

        # Check for suspicious @ symbol
        if "@" in parsed.netloc:
            findings.append(
                f"URL contains an @ symbol: {url}"
            )
            score += 20

    return {
        "score": min(score, 100),
        "findings": findings
    }
