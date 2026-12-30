
from pathlib import Path


DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd",
    ".com", ".pif", ".msi", ".ps1",
    ".vbs", ".js", ".jar", ".hta"
}


FILE_SIGNATURES = {
    ".pdf": [b"%PDF-"],
    ".exe": [b"MZ"],
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"],
    ".zip": [
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"PK\x07\x08"
    ]
}


EXPECTED_MIME_TYPES = {
    ".pdf": ["application/pdf"],
    ".exe": [
        "application/x-msdownload",
        "application/vnd.microsoft.portable-executable"
    ],
    ".png": ["image/png"],
    ".jpg": ["image/jpeg"],
    ".jpeg": ["image/jpeg"],
    ".zip": [
        "application/zip",
        "application/x-zip-compressed"
    ]
}


def analyze_attachments(email_data):
    """
    Analyze email attachments using:
    1. Dangerous filename extension checks
    2. File signature verification
    3. MIME type consistency checks

    These checks identify suspicious characteristics.
    They do not prove that a file is malicious or safe.
    """

    findings = []
    score = 0

    attachments = email_data.get("attachments", [])

    for attachment in attachments:

        filename = attachment.get("filename", "")
        signature_hex = attachment.get("signature", "")
        content_type = attachment.get("content_type", "").lower()

        if not filename:
            continue

        extension = Path(filename).suffix.lower()

        # Check dangerous file extensions
        if extension in DANGEROUS_EXTENSIONS:
            findings.append(
                f"Potentially dangerous attachment: {filename}"
            )
            score += 30

        # Decode the stored file signature
        try:
            signature = bytes.fromhex(signature_hex)
        except (ValueError, TypeError):
            signature = b""

        # Check actual file signature against claimed extension
        expected_signatures = FILE_SIGNATURES.get(extension, [])

        if expected_signatures and signature:
            if not any(
                signature.startswith(expected)
                for expected in expected_signatures
            ):
                findings.append(
                    f"File signature does not match extension: {filename}"
                )
                score += 25

        # Check MIME type consistency
        # Ignore application/octet-stream because it is generic.
        allowed_types = EXPECTED_MIME_TYPES.get(extension, [])

        if (
            allowed_types
            and content_type
            and content_type != "application/octet-stream"
        ):
            if content_type not in allowed_types:
                findings.append(
                    f"MIME type does not match extension: "
                    f"{filename} ({content_type})"
                )
                score += 15

    return {
        "score": min(score, 100),
        "findings": findings
    }
