
from analyzer.header_analyzer import analyze_headers
from analyzer.url_analyzer import analyze_urls
from analyzer.domain_analyzer import analyze_domains
from analyzer.attachment_analyzer import analyze_attachments
from analyzer.content_analyzer import analyze_content
from analyzer.brand_analyzer import analyze_brand_impersonation


# Importance of each analyzer
CATEGORY_WEIGHTS = {
    "headers": 0.20,
    "urls": 0.20,
    "domains": 0.15,
    "attachments": 0.20,
    "content": 0.15,
    "brand": 0.10
}


def calculate_risk(email_data):
    """
    Combine all analyzer results using weighted scoring
    and critical-indicator overrides.
    """

    # Run all analyzers
    results = {
        "headers": analyze_headers(email_data),
        "urls": analyze_urls(email_data),
        "domains": analyze_domains(email_data),
        "attachments": analyze_attachments(email_data),
        "content": analyze_content(email_data),
        "brand": analyze_brand_impersonation(email_data)
    }

    # Calculate weighted risk score
    weighted_score = sum(
        results[category]["score"] * weight
        for category, weight in CATEGORY_WEIGHTS.items()
    )

    total_score = round(weighted_score)

    # Critical-indicator checks
    authentication = email_data.get(
        "authentication", ""
    ).lower()

    failed_authentication_count = sum(
        1 for method in ("spf", "dkim", "dmarc")
        if f"{method}=fail" in authentication
    )

    dangerous_attachment_found = any(
        finding.startswith("Potentially dangerous attachment:")
        for finding in results["attachments"]["findings"]
    )

    suspicious_url_found = any(
        "IP address" in finding
        for finding in results["urls"]["findings"]
    )

    # High-risk override
    if (
        failed_authentication_count == 3
        and dangerous_attachment_found
        and suspicious_url_found
    ):
        total_score = 100

    # Determine risk verdict
    if total_score >= 60:
        verdict = "High Risk"

    elif total_score >= 30:
        verdict = "Medium Risk"

    else:
        verdict = "Low Risk"

    # Collect findings from all analyzers
    all_findings = []

    for category, result in results.items():

        for finding in result["findings"]:

            all_findings.append({
                "category": category,
                "description": finding
            })

    return {
        "risk_score": total_score,
        "verdict": verdict,
        "analysis": results,
        "findings": all_findings
    }
