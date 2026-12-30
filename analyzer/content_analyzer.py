
import re


URGENCY_KEYWORDS = [
    "urgent",
    "immediately",
    "action required",
    "account suspended",
    "account locked",
    "verify now",
    "limited time",
    "final warning",
    "within 24 hours",
    "requires immediate attention",
    "complete this process immediately",
]


CREDENTIAL_KEYWORDS = [
    "password",
    "login credentials",
    "account credentials",
    "confirm your identity",
    "verify your identity",
    "verify your account",
    "enter your password",
    "confirm your password",
    "security code",
    "one-time password",
    "otp",
    "login details",
    "account login details",
    "provide your credentials",
]


FINANCIAL_KEYWORDS = [
    "bank account",
    "credit card",
    "debit card",
    "payment details",
    "billing information",
    "bank details",
    "payment information",
    "financial information",
]


def normalize_text(text):
    """
    Convert text to lowercase and normalize whitespace.
    """

    text = text.lower()
    text = re.sub(r"\s+", " ", text)

    return text.strip()


def find_keywords(subject, body, keywords):
    """
    Find configured keywords in the subject and body.
    """

    matches = []

    for keyword in keywords:

        pattern = r"(?<!\w)" + re.escape(keyword) + r"(?!\w)"

        if (
            re.search(pattern, subject)
            or re.search(pattern, body)
        ):
            matches.append(keyword)

    return matches


def analyze_content(email_data):
    """
    Analyze email subject and body for suspicious language.

    This is a rule-based heuristic analyzer.
    Detected phrases do not independently prove phishing.
    """

    findings = []
    score = 0

    subject = normalize_text(
        email_data.get("subject", "")
    )

    body_data = email_data.get("body", {})

    if isinstance(body_data, dict):

        plain_text = body_data.get("plain_text", "")
        html_text = body_data.get("html", "")

        body = normalize_text(
            f"{plain_text} {html_text}"
        )

    elif isinstance(body_data, str):

        body = normalize_text(body_data)

    else:

        body = ""

    # Urgency-related language
    urgency_matches = find_keywords(
        subject,
        body,
        URGENCY_KEYWORDS
    )

    if urgency_matches:

        findings.append(
            "Urgency-related language detected: "
            + ", ".join(urgency_matches)
        )

        score += 15

    # Credential-related language
    credential_matches = find_keywords(
        subject,
        body,
        CREDENTIAL_KEYWORDS
    )

    if credential_matches:

        findings.append(
            "Credential-related language detected: "
            + ", ".join(credential_matches)
        )

        score += 25

    # Financial information-related language
    financial_matches = find_keywords(
        subject,
        body,
        FINANCIAL_KEYWORDS
    )

    if financial_matches:

        findings.append(
            "Financial information-related language detected: "
            + ", ".join(financial_matches)
        )

        score += 20

    return {
        "score": min(score, 100),
        "findings": findings
    }
