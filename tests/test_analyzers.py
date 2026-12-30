
from analyzer.header_analyzer import analyze_headers
from analyzer.url_analyzer import analyze_urls
from analyzer.domain_analyzer import analyze_domains
from analyzer.attachment_analyzer import analyze_attachments
from analyzer.content_analyzer import analyze_content
from analyzer.risk_engine import calculate_risk


# --------------------------------------------------
# HEADER ANALYZER TESTS
# --------------------------------------------------

def test_normal_headers():
    data = {
        "sender": {
            "address": "user@example.com",
            "domain": "example.com"
        },
        "reply_to": "",
        "authentication": "spf=pass; dkim=pass; dmarc=pass"
    }

    result = analyze_headers(data)

    assert result["score"] == 0
    assert result["findings"] == []


def test_failed_authentication():
    data = {
        "sender": {
            "address": "attacker@example.com",
            "domain": "example.com"
        },
        "reply_to": "",
        "authentication": "spf=fail; dkim=fail; dmarc=fail"
    }

    result = analyze_headers(data)

    assert result["score"] == 90
    assert len(result["findings"]) == 3


def test_different_reply_to():
    data = {
        "sender": {
            "address": "user@example.com",
            "domain": "example.com"
        },
        "reply_to": "attacker@example.net",
        "authentication": "spf=pass; dkim=pass; dmarc=pass"
    }

    result = analyze_headers(data)

    assert result["score"] == 25
    assert len(result["findings"]) == 1


# --------------------------------------------------
# URL ANALYZER TESTS
# --------------------------------------------------

def test_ip_based_url():
    data = {
        "urls": [
            {
                "url": "http://192.168.1.10/login",
                "display_text": "",
                "source": "plain_text"
            }
        ]
    }

    result = analyze_urls(data)

    assert result["score"] == 40
    assert len(result["findings"]) == 2


def test_empty_url_list():
    data = {
        "urls": []
    }

    result = analyze_urls(data)

    assert result["score"] == 0
    assert result["findings"] == []


# --------------------------------------------------
# DOMAIN ANALYZER TESTS
# --------------------------------------------------

def test_punycode_domain():
    data = {
        "urls": [
            {
                "url": "https://xn--paypa1-4ve.com/login",
                "display_text": "",
                "source": "plain_text"
            }
        ]
    }

    result = analyze_domains(data)

    assert result["score"] == 25
    assert len(result["findings"]) >= 1


def test_ip_not_counted_as_domain():
    data = {
        "urls": [
            {
                "url": "http://192.168.1.10/login",
                "display_text": "",
                "source": "plain_text"
            }
        ]
    }

    result = analyze_domains(data)

    assert result["score"] == 0
    assert result["findings"] == []


# --------------------------------------------------
# ATTACHMENT ANALYZER TESTS
# --------------------------------------------------

def test_dangerous_attachment():
    data = {
        "attachments": [
            {
                "filename": "invoice.exe",
                "content_type": "application/octet-stream",
                "size": 2048
            }
        ]
    }

    result = analyze_attachments(data)

    assert result["score"] == 30
    assert len(result["findings"]) == 1


def test_multiple_dangerous_attachments():
    data = {
        "attachments": [
            {
                "filename": "invoice.exe",
                "content_type": "application/octet-stream",
                "size": 2048
            },
            {
                "filename": "script.js",
                "content_type": "application/octet-stream",
                "size": 1024
            }
        ]
    }

    result = analyze_attachments(data)

    assert result["score"] == 60
    assert len(result["findings"]) == 2


def test_file_signature_mismatch():
    data = {
        "attachments": [
            {
                "filename": "invoice.pdf",
                "content_type": "application/pdf",
                "size": 34,
                "signature": "4d5a9000"
            }
        ]
    }

    result = analyze_attachments(data)

    assert result["score"] == 25
    assert (
        "File signature does not match extension: invoice.pdf"
        in result["findings"]
    )


# --------------------------------------------------
# RISK ENGINE TESTS
# --------------------------------------------------

def test_high_risk_email():
    data = {
        "sender": {
            "address": "attacker@example.com",
            "domain": "example.com"
        },
        "reply_to": "",
        "authentication": "spf=fail; dkim=fail; dmarc=fail",
        "urls": [
            {
                "url": "http://192.168.1.10/login",
                "display_text": "",
                "source": "plain_text"
            }
        ],
        "attachments": [
            {
                "filename": "invoice.exe",
                "content_type": "application/octet-stream",
                "size": 2048
            }
        ]
    }

    result = calculate_risk(data)

    assert result["risk_score"] == 100
    assert result["verdict"] == "High Risk"


# --------------------------------------------------
# CONTENT ANALYZER TESTS
# --------------------------------------------------

def test_urgency_language_in_subject():
    data = {
        "subject": "Urgent: account suspended",
        "body": {
            "plain_text": "Please review your account.",
            "html": ""
        }
    }

    result = analyze_content(data)

    assert result["score"] == 15
    assert any(
        "Urgency-related language detected" in finding
        for finding in result["findings"]
    )


def test_credential_language_in_body():
    data = {
        "subject": "Account notification",
        "body": {
            "plain_text": "Please verify your password.",
            "html": ""
        }
    }

    result = analyze_content(data)

    assert result["score"] == 25
    assert any(
        "Credential-related language detected" in finding
        for finding in result["findings"]
    )


def test_financial_language_in_body():
    data = {
        "subject": "Payment information",
        "body": {
            "plain_text": "Please check your credit card details.",
            "html": ""
        }
    }

    result = analyze_content(data)

    assert result["score"] == 20
    assert any(
        "Financial information-related language detected" in finding
        for finding in result["findings"]
    )


def test_normal_email_content():
    data = {
        "subject": "Meeting schedule",
        "body": {
            "plain_text": "The meeting will take place tomorrow at 10 AM.",
            "html": ""
        }
    }

    result = analyze_content(data)

    assert result["score"] == 0
    assert result["findings"] == []


def test_empty_email_content():
    data = {
        "subject": "",
        "body": {
            "plain_text": "",
            "html": ""
        }
    }

    result = analyze_content(data)

    assert result["score"] == 0
    assert result["findings"] == []

from analyzer.brand_analyzer import analyze_brand_impersonation


def test_brand_impersonation_detected():
    email_data = {
        "sender": {
            "name": "PayPal Support",
            "domain": "example.com"
        }
    }

    result = analyze_brand_impersonation(email_data)

    assert result["score"] == 40
    assert len(result["findings"]) == 1


def test_legitimate_brand_domain_not_flagged():
    email_data = {
        "sender": {
            "name": "PayPal Support",
            "domain": "paypal.com"
        }
    }

    result = analyze_brand_impersonation(email_data)

    assert result["score"] == 0
    assert result["findings"] == []


def test_unrelated_display_name_not_flagged():
    email_data = {
        "sender": {
            "name": "Accounts Department",
            "domain": "example.com"
        }
    }

    result = analyze_brand_impersonation(email_data)

    assert result["score"] == 0
    assert result["findings"] == []
