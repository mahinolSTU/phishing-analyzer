def analyze_headers(email_data):
    """
    Analyze email headers for potential phishing indicators.
    """

    findings = []
    score = 0

    sender = email_data.get("sender", {})
    sender_address = sender.get("address", "").lower()
    sender_domain = sender.get("domain", "").lower()

    reply_to = email_data.get("reply_to", "").lower()
    authentication = email_data.get("authentication", "").lower()

    # Check whether Reply-To differs from sender
    if reply_to and sender_address:
        from email.utils import parseaddr

        reply_address = parseaddr(reply_to)[1].lower()

        if reply_address and reply_address != sender_address:
            findings.append("Reply-To address differs from sender address.")
            score += 25

    # Check SPF
    if "spf=fail" in authentication:
        findings.append("SPF authentication failed.")
        score += 30

    # Check DKIM
    if "dkim=fail" in authentication:
        findings.append("DKIM authentication failed.")
        score += 30

    # Check DMARC
    if "dmarc=fail" in authentication:
        findings.append("DMARC authentication failed.")
        score += 30

    return {
        "score": min(score, 100),
        "findings": findings
    }
