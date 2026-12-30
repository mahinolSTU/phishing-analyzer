
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
import re


class EmailLinkParser(HTMLParser):
    """Extract hyperlinks from HTML email content."""

    def __init__(self):
        super().__init__()
        self.links = []
        self.current_href = None
        self.current_text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.current_href = dict(attrs).get("href")
            self.current_text = []

    def handle_data(self, data):
        if self.current_href is not None:
            self.current_text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self.current_href is not None:
            self.links.append({
                "url": self.current_href,
                "display_text": "".join(self.current_text).strip(),
                "source": "html"
            })

            self.current_href = None
            self.current_text = []


def analyze_email(file_path):
    """
    Parse an .eml file and return structured email information.
    """

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError("Email file was not found.")

    if path.stat().st_size == 0:
        raise ValueError("The uploaded email file is empty.")

    with path.open("rb") as email_file:
        msg = BytesParser(policy=policy.default).parse(email_file)

    sender_name, sender_address = parseaddr(
        str(msg.get("From", ""))
    )

    text_body = []
    html_body = []
    attachments = []

    for part in msg.walk():

        if part.is_multipart():
            continue

        filename = part.get_filename()

        if filename:
            payload = part.get_payload(decode=True)

            attachments.append({
                "filename": filename,
                "content_type": part.get_content_type(),
                "size": len(payload) if payload else 0,
                "signature": payload[:16].hex() if payload else ""
            })

            continue

        if part.get_content_disposition() == "attachment":
            continue

        content_type = part.get_content_type()

        if content_type not in ("text/plain", "text/html"):
            continue

        try:
            content = part.get_content()
        except (ValueError, UnicodeError):
            continue

        if content_type == "text/plain":
            text_body.append(str(content))

        elif content_type == "text/html":
            html_body.append(str(content))

    plain_text = "\n".join(text_body)
    html_text = "\n".join(html_body)

    link_parser = EmailLinkParser()

    for html in html_body:
        link_parser.feed(html)

    urls = list(link_parser.links)

    plain_urls = re.findall(
        r"""https?://[^\s<>"']+""",
        plain_text,
        flags=re.IGNORECASE
    )

    for url in plain_urls:
        urls.append({
            "url": url.rstrip(".,);]"),
            "display_text": "",
            "source": "plain_text"
        })

    authentication = str(
        msg.get("Authentication-Results", "")
    )

    return {
        "sender": {
            "name": sender_name,
            "address": sender_address,
            "domain": sender_address.rpartition("@")[2].lower()
        },
        "reply_to": str(msg.get("Reply-To", "")),
        "subject": str(msg.get("Subject", "")),
        "authentication": authentication,
        "body": {
            "plain_text": plain_text,
            "html": html_text
        },
        "urls": urls,
        "attachments": attachments,
        "parsing_defects": [
            str(defect) for defect in msg.defects
        ]
    }
