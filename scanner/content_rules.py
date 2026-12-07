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

# --- Round-2 judge cases: scams with no brand impersonation / no links ---
# Asking the reader to hand over credentials is never legitimate. Negated
# safety notices ("we will never ask for your OTP", "do not share") suppress it.
CREDENTIAL_REQUEST = re.compile(
    r"\b(reply|send|share|provide|enter|confirm|verify|update|submit|tell\s+us)\b"
    r"[^.]{0,60}\b(password|passcode|otp|one[-\s]time\s+(password|code)|pin|credentials|login\s+details)\b"
    r"|\b(password|credentials)\b[^.]{0,40}\b(expires?|expiry|renew|reset\s+by\s+reply)\b",
    re.IGNORECASE,
)
CREDENTIAL_NEGATION = re.compile(
    r"\b(never\s+ask|will\s+never|do\s+not\s+share|don'?t\s+share|never\s+share|"
    r"do\s+not\s+(enter|provide|send))\b",
    re.IGNORECASE,
)
CRYPTO_GIVEAWAY = re.compile(
    r"\b(send|deposit|transfer)\b[^.]{0,50}\b(btc|bitcoin|eth|ethereum|crypto|usdt)\b"
    r"[^.]{0,80}\b(double|triple|back|return|giveaway|free|bonus|multiply)\b"
    r"|\b(double|triple)\s+your\s+(btc|bitcoin|eth|ethereum|crypto|money)\b"
    r"|\b(crypto|bitcoin|btc)\s+giveaway\b",
    re.IGNORECASE,
)
BANK_DETAILS_CHANGE = re.compile(
    r"\b(update|change|changed|new|revised)\b[^.]{0,50}"
    r"\b(bank\s+(account|details)|account\s+details|payment\s+details|remittance\s+account)\b"
    r"|\b(bank\s+details|account\s+details)\b[^.]{0,40}\b(changed|updated|new)\b",
    re.IGNORECASE,
)
GIFT_CARD_CODES = re.compile(
    r"\bgift\s+cards?\b[^.]{0,80}\b(code|codes|pin|send|share|photo|scratch)\b"
    r"|\b(send|share)\b[^.]{0,40}\bgift\s+card\b",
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

    credential_request = bool(CREDENTIAL_REQUEST.search(text)) and not bool(
        CREDENTIAL_NEGATION.search(text))
    if credential_request:
        score = max(score, 85)
        indicators.append({
            "rule_id": "RULE-CRED-REQUEST-20",
            "type": "Credential Request by Email",
            "description": "Email asks the reader to reply with, send, or enter a password/OTP/PIN. Legitimate organisations never ask for credentials by email — do not reply or click.",
            "severity": "Critical",
            "weight": 45,
        })

    crypto_giveaway = bool(CRYPTO_GIVEAWAY.search(text))
    if crypto_giveaway:
        score = max(score, 85)
        indicators.append({
            "rule_id": "RULE-CRYPTO-SCAM-21",
            "type": "Crypto Giveaway / Doubling Scam",
            "description": "Email promises to double or return cryptocurrency sent to it. This is a classic giveaway scam — funds sent cannot be recovered.",
            "severity": "Critical",
            "weight": 45,
        })

    bank_details_change = bool(BANK_DETAILS_CHANGE.search(text))
    if bank_details_change and not bec_language:
        # Classic invoice-redirection fraud, even from a compromised legit
        # mailbox with passing authentication.
        score = max(score, 75)
        indicators.append({
            "rule_id": "RULE-BEC-WIRE-18",
            "type": "Bank Details Change Request",
            "description": "Email asks to update bank/payment account details. Verify by phone on a previously known number before paying — compromised supplier mailboxes are used for exactly this fraud.",
            "severity": "High",
            "weight": 40,
        })
        bec_language = True

    gift_card_codes = bool(GIFT_CARD_CODES.search(text))
    if gift_card_codes and not bec_language:
        score = max(score, 80)
        indicators.append({
            "rule_id": "RULE-BEC-WIRE-18",
            "type": "Gift Card Code Request",
            "description": "Email asks for gift cards or their codes. No legitimate manager or agency is paid in gift cards — this is a hallmark of CEO/impersonation fraud.",
            "severity": "High",
            "weight": 40,
        })
        bec_language = True

    return {
        "score": float(score),
        "indicators": indicators,
        "qr_language_detected": qr_language,
        "bec_language_detected": bec_language,
        "quishing_suspected": quishing_suspected,
        "credential_request_detected": credential_request,
        "crypto_giveaway_detected": crypto_giveaway,
        "bank_details_change_detected": bank_details_change,
        "gift_card_codes_detected": gift_card_codes,
    }
