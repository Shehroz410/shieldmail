import re
import email

MAX_BODY_CHARS = 250_000
MAX_URLS = 100
MAX_ATTACHMENTS = 25
MAX_FILENAME_CHARS = 255
from email import policy
from email.utils import parseaddr
from bs4 import BeautifulSoup

class ParsedEmail:
    def __init__(self, **kwargs):
        self.sender_display_name = ""
        self.sender_address = ""
        self.sender_domain = ""
        self.reply_to_address = ""
        self.reply_to_domain = ""
        self.return_path = ""
        self.recipient = ""
        self.subject = ""
        self.date = ""
        self.external_message_id = ""
        self.message_id = ""
        self.body_text = ""
        self.body_html = ""
        self.headers = {}
        self.urls = []         # list of dicts: {'url': ..., 'anchor_text': ...}
        self.attachments = []  # list of dicts: {'filename': ..., 'size': ..., 'content_type': ..., 'content': bytes}
        self.raw_eml = ""
        self.input_type = "direct"
        # Allow keyword construction (used by the Microsoft Graph fetcher).
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, value)

def extract_urls_from_text(text: str) -> list:
    """Extract standalone URLs from plain text, including bare www./shortener links."""
    found = []
    for match in re.findall(r'https?://[^\s<>"\'{}|\\^`]+', text):
        found.append(match.rstrip(".,);]"))
    for match in re.findall(r'\b(?:www\.|bit\.ly/|tinyurl\.com/|t\.co/)[^\s<>"\'{}|\\^`]+', text):
        url = "https://" + match.rstrip(".,);]")
        if url not in found:
            found.append(url)
    return found

def parse_direct_input(sender: str, subject: str, body: str, reply_to: str = "", attachments_names: list = None) -> ParsedEmail:
    """Parse direct copy-pasted email input."""
    parsed = ParsedEmail()
    parsed.input_type = "direct"
    parsed.subject = (subject or "")[:500].strip()
    body = (body or "")[:MAX_BODY_CHARS]
    parsed.body_text = body.strip()

    # Parse sender: "Display Name <email@domain.com>" or just "email@domain.com"
    name, addr = parseaddr(sender)
    parsed.sender_display_name = name.strip()
    parsed.sender_address = addr.lower().strip() if addr else sender.lower().strip()
    if "@" in parsed.sender_address:
        parsed.sender_domain = parsed.sender_address.split("@")[-1]

    if reply_to:
        _, r_addr = parseaddr(reply_to)
        parsed.reply_to_address = r_addr.lower().strip() if r_addr else reply_to.lower().strip()
        if "@" in parsed.reply_to_address:
            parsed.reply_to_domain = parsed.reply_to_address.split("@")[-1]

    # Check for HTML content in body
    has_html_tags = bool(re.search(r'<(p|div|html|body|table|tr|td|span|b|strong|i|em|h[1-6]|a\s|br\s*/?>|ul|ol|li|script|iframe)[^>]*>', body, re.IGNORECASE))
    if has_html_tags:
        parsed.body_html = body
        soup = BeautifulSoup(body, "html.parser")
        parsed.body_text = soup.get_text(separator="\n").strip()
        for a_tag in soup.find_all("a", href=True):
            href = a_tag["href"].strip()
            anchor_text = a_tag.get_text().strip()
            parsed.urls.append({
                "url": href,
                "anchor_text": anchor_text
            })
    else:
        # Plain text URLs
        found_urls = extract_urls_from_text(body)
        for u in found_urls:
            parsed.urls.append({
                "url": u,
                "anchor_text": u
            })

    # Attachments
    if attachments_names:
        for fname in list(attachments_names)[:MAX_ATTACHMENTS]:
            if isinstance(fname, str) and fname.strip():
                parsed.attachments.append({
                    "filename": fname.strip()[:MAX_FILENAME_CHARS],
                    "size": 0,
                    "content_type": "application/octet-stream"
                })

    parsed.urls = parsed.urls[:MAX_URLS]
    return parsed

def parse_eml_bytes(eml_bytes: bytes) -> ParsedEmail:
    """Parse raw .eml file content with complete MIME headers and attachments."""
    msg = email.message_from_bytes(eml_bytes, policy=policy.default)
    parsed = ParsedEmail()
    parsed.input_type = "eml"
    parsed.raw_eml = ""  # never retain the full raw message (zero-body storage)

    # Headers
    parsed.headers = {k: str(v)[:2000] for k, v in list(msg.items())[:100]}
    parsed.subject = str(msg.get("Subject", ""))[:500].strip()
    parsed.date = str(msg.get("Date", "")).strip()
    parsed.message_id = str(msg.get("Message-ID", "")).strip().strip("<>").lower()

    # Sender parsing
    raw_from = str(msg.get("From", ""))
    disp_name, addr = parseaddr(raw_from)
    parsed.sender_display_name = disp_name.strip()
    parsed.sender_address = addr.lower().strip() if addr else raw_from.lower().strip()
    if "@" in parsed.sender_address:
        parsed.sender_domain = parsed.sender_address.split("@")[-1]

    # Reply-To parsing
    raw_reply = str(msg.get("Reply-To", ""))
    if raw_reply:
        _, r_addr = parseaddr(raw_reply)
        parsed.reply_to_address = r_addr.lower().strip() if r_addr else raw_reply.lower().strip()
        if "@" in parsed.reply_to_address:
            parsed.reply_to_domain = parsed.reply_to_address.split("@")[-1]

    # Return-Path
    parsed.return_path = str(msg.get("Return-Path", "")).strip()
    parsed.recipient = str(msg.get("To", "")).strip()

    # Extract Body and Attachments
    text_parts = []
    html_parts = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition", ""))
            filename = part.get_filename()

            # Attachments (including inline images, which can carry QR codes)
            is_inline_image = content_type.startswith("image/") and "inline" in content_disposition.lower()
            if "attachment" in content_disposition.lower() or filename or is_inline_image:
                payload = part.get_payload(decode=True) or b""
                parsed.attachments.append({
                    "filename": filename or "inline-image.png",
                    "size": len(payload),
                    "content_type": content_type,
                    # Cap retained bytes; content is used for in-memory checks
                    # only and is never persisted (zero-body storage).
                    "content": payload if len(payload) <= 2_000_000 else b"",
                })
            elif content_type == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    text_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="ignore"))
            elif content_type == "text/html":
                payload = part.get_payload(decode=True)
                if payload:
                    html_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="ignore"))
    else:
        content_type = msg.get_content_type()
        payload = msg.get_payload(decode=True)
        decoded = payload.decode(msg.get_content_charset() or "utf-8", errors="ignore") if payload else ""
        if content_type == "text/html":
            html_parts.append(decoded)
        else:
            text_parts.append(decoded)

    parsed.body_html = "\n".join(html_parts)
    if parsed.body_html:
        soup = BeautifulSoup(parsed.body_html, "html.parser")
        parsed.body_text = soup.get_text(separator="\n").strip()
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            anchor_text = a.get_text().strip()
            parsed.urls.append({
                "url": href,
                "anchor_text": anchor_text
            })
    else:
        parsed.body_text = "\n".join(text_parts).strip()
        found_urls = extract_urls_from_text(parsed.body_text)
        for u in found_urls:
            parsed.urls.append({
                "url": u,
                "anchor_text": u
            })

    parsed.body_text = parsed.body_text[:MAX_BODY_CHARS]
    parsed.body_html = parsed.body_html[:MAX_BODY_CHARS]
    parsed.urls = parsed.urls[:MAX_URLS]
    parsed.attachments = parsed.attachments[:MAX_ATTACHMENTS]
    for att in parsed.attachments:
        att["filename"] = str(att.get("filename", ""))[:MAX_FILENAME_CHARS]
    return parsed
