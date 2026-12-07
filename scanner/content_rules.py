"""
Deterministic content signals for QR-payment (quishing) language and
business-email-compromise (BEC) wire-transfer language.

These are language signals only. QR *image* decoding, when available, lives in
link_checker.detect_qr_code_in_attachment; this module does not claim OCR.
"""
import re

QR_MENTION = re.compile(r"\bqr\s*code\b|\bquishing\b", re.IGNORECASE)
QR_ACTION = re.compile(
    r"\bscan\b[^.]{0,60}\bqr\b|\bqr\b[^.]{0,60}\b(scan|pay|payment|verify|login|confirm)\b",
    re.IGNORECASE,
)
QR_PAYMENT = re.compile(
    r"\bqr\b[^.]{0,80}\b(pay|payment|transfer|deposit|wallet|bank)\b"
    r"|\b(pay|payment|transfer)\b[^.]{0,80}\bqr\b",
    re.IGNORECASE,
)

WIRE_REQUEST = re.compile(
    r"\b(wire\s+transfer|wire\s+payment|bank\s+transfer|swift\s+transfer|"
    r"transfer\s+(the\s+)?(funds|money|payment|amount)|send\s+(the\s+)?(funds|money|payment)|"
    r"process\s+(a\s+|the\s+)?(wire|transfer)|arrange\s+(a\s+|the\s+)?(wire|transfer))\b",
    re.IGNORECASE,
)
BEC_CONTEXT = re.compile(
    r"\b(urgent|immediately|confidential|keep\s+(this\s+)?(secret|quiet)|"
    r"first[-\s]time|new\s+(bank\s+)?account|changed?\s+bank|updated?\s+bank\s+details|"
    r"before\s+\d|today\s+itself|"
    r"do\s+not\s+(tell|inform|discuss)|routing\s+(number|slip)|account\s+number)\b",
    re.IGNORECASE,
)
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"}

def analyze_content(subject: str, body: str, attachments: list = None) -> dict:
    """
    Returns {score, indicators, qr_language_detected, bec_language_detected,
             quishing_suspected}.
    Score is a 0-100 content-risk dimension the engine folds into AI intent.
    """
    text = f"{subject or ''}\n{body or ''}"
    indicators = []
    score = 0

    qr_mention = bool(QR_MENTION.search(text))
    qr_action = bool(QR_ACTION.search(text))
    qr_payment = bool(QR_PAYMENT.search(text))
    has_image_attachment = any(
        ("." + (a.get("filename", "").rsplit(".", 1)[-1].lower())) in IMAGE_EXTENSIONS
        for a in (attachments or []) if a.get("filename")
    )

    qr_language = qr_mention and (qr_action or qr_payment)
    quishing_suspected = bool(qr_language and has_image_attachment)
    if quishing_suspected:
        score = max(score, 75)
        indicators.append({
            "rule_id": "RULE-QUISHING-QR-06",
            "type": "Quishing Suspected (QR Image + Payment Language)",
            "description": "Email contains an image attachment and asks the reader to scan a QR code to pay/verify. QR codes hide the real destination from link scanners — do not scan it.",
            "severity": "High",
            "weight": 40,
        })
    elif qr_language:
        score = max(score, 55 if qr_payment else 40)
        indicators.append({
            "rule_id": "RULE-QUISHING-QR-06",
            "type": "QR Payment Request (Quishing Language)" if qr_payment else "QR Code Scan Request",
            "description": "Email asks the reader to scan a QR code to pay or verify. QR codes hide the real destination from link scanners — verify the sender through a known channel first.",
            "severity": "High" if qr_payment else "Medium",
            "weight": 30 if qr_payment else 25,
        })

    gift_card = bool(re.search(r"\b(buy|purchase|send|get)\b[^.]{0,40}\bgift\s+cards?\b", text, re.IGNORECASE))
    wire = bool(WIRE_REQUEST.search(text)) or gift_card
    bec_context = BEC_CONTEXT.findall(text)
    bec_language = wire and bool(bec_context)
    if bec_language:
        strong = len(bec_context) >= 2
        score = max(score, 70 if strong else 55)
        indicators.append({
            "rule_id": "RULE-BEC-WIRE-18",
            "type": "BEC Wire-Transfer Request",
            "description": "Email requests a wire/bank transfer with BEC pressure markers (urgency, secrecy, first-time or changed account details). Confirm payment instructions by phone on a known number before sending funds.",
            "severity": "High",
            "weight": 40 if strong else 30,
        })
    elif wire:
        score = max(score, 35)
        indicators.append({
            "rule_id": "RULE-BEC-WIRE-18",
            "type": "Wire-Transfer Request",
            "description": "Email requests a wire/bank transfer. Verify the request and account details through a known channel before sending funds.",
            "severity": "Medium",
            "weight": 25,
        })

    if qr_language and bec_language:
        score = max(score, 85)

    return {
        "score": float(score),
        "indicators": indicators,
        "qr_language_detected": qr_language,
        "bec_language_detected": bec_language,
        "quishing_suspected": quishing_suspected,
    }
