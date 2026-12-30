
import re


# Known brands and their legitimate email domains.
# This list is configurable and can be expanded.
KNOWN_BRANDS = {
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com"],
    "google": ["google.com"],
    "amazon": ["amazon.com"],
    "apple": ["apple.com"],
    "facebook": ["facebook.com"],
    "netflix": ["netflix.com"]
}


def normalize_domain(domain):
    """
    Normalize a domain for comparison.
    """

    domain = domain.lower().strip()

    if domain.startswith("www."):
        domain = domain[4:]

    return domain.rstrip(".")


def analyze_brand_impersonation(email_data):
    """
    Detect possible brand impersonation by comparing
    the sender display name with the actual sender domain.

    This is a heuristic check, not proof of impersonation.
    """

    findings = []
    score = 0

    sender = email_data.get("sender", {})

    display_name = sender.get("name", "").lower().strip()
    sender_domain = normalize_domain(
        sender.get("domain", "")
    )

    if not display_name or not sender_domain:
        return {
            "score": 0,
            "findings": []
        }

    for brand, legitimate_domains in KNOWN_BRANDS.items():

        # Check whether the display name mentions a known brand
        brand_pattern = r"\b" + re.escape(brand) + r"\b"

        if not re.search(brand_pattern, display_name):
            continue

        legitimate_domains = [
            normalize_domain(domain)
            for domain in legitimate_domains
        ]

        # Check whether the sender uses the legitimate brand domain
        domain_is_legitimate = any(
            sender_domain == domain
            or sender_domain.endswith("." + domain)
            for domain in legitimate_domains
        )

        if not domain_is_legitimate:

            findings.append(
                f"Possible brand impersonation detected: "
                f"display name mentions '{brand}', "
                f"but sender domain is '{sender_domain}'."
            )

            score += 40

    return {
        "score": min(score, 100),
        "findings": findings
    }
