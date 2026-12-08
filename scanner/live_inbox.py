import imaplib
import re
import socket
import email
from email import policy
import requests
import json
from scanner.parser import parse_eml_bytes, ParsedEmail
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

def _iso_date(value):
    """Email Date header / Graph timestamp -> ISO-8601 UTC (or None)."""
    if not value:
        return None
    text = str(value).strip()
    try:
        dt = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text)
    except ValueError:
        try:
            dt = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

# In-memory storage for active session's fetched live emails
_LIVE_INBOX_STORE = {}

def get_imap_host_by_provider(email_address: str) -> tuple[str, int]:
    """Auto-detect IMAP server based on email domain."""
    email_lower = email_address.lower().strip()
    domain = email_lower.split("@")[-1] if "@" in email_lower else ""

    if "gmail.com" in domain or "googlemail.com" in domain:
        return "imap.gmail.com", 993
    elif "outlook.com" in domain or "hotmail.com" in domain or "live.com" in domain or "office365.com" in domain:
        return "outlook.office365.com", 993
    elif "yahoo.com" in domain or "ymail.com" in domain:
        return "imap.mail.yahoo.com", 993
    elif "zoho.com" in domain:
        return "imappro.zoho.com", 993
    elif "icloud.com" in domain or "me.com" in domain:
        return "imap.mail.me.com", 993
    else:
        return f"imap.{domain}" if domain else "imap.gmail.com", 993

def assign_behavioral_badges(parsed: ParsedEmail, known_senders: set = None) -> list[str]:
    """Assigns behavioral badges based on heuristics and sender baseline."""
    badges = []
    sender_addr = (parsed.sender_address or "").lower()
    subject_lower = (parsed.subject or "").lower()
    body_lower = (parsed.body_text or "").lower()
    combined = f"{subject_lower} {body_lower}"

    # 1. First-Time Sender
    if known_senders is not None and sender_addr and sender_addr not in known_senders:
        badges.append("First-Time Sender")

    # 2. Unusual Wire / Financial Request
    if any(k in combined for k in ["wire transfer", "$42,500", "wire payment", "offshore account", "swift", "routing slip", "urgent wire"]):
        badges.append("Unusual Wire Request")
    elif any(k in combined for k in ["invoice", "payment past due", "billing update", "update your payment"]):
        badges.append("Urgent Billing Action")

    # 3. Trusted Baseline
    if parsed.sender_domain in ["amazon.com", "netflix.com", "google.com", "microsoft.com", "apple.com"] and not any(k in combined for k in ["wire", "steal", "compromised"]):
        badges.append("Trusted Baseline")

    # 4. Suspicious Link or Raw IP
    if any("http" in u.get("url", "") for u in parsed.urls):
        if any(".xyz" in u.get("url", "") or ".top" in u.get("url", "") or "login" in u.get("url", "") for u in parsed.urls):
            badges.append("Suspicious Link")

    return badges

def detect_phishing_campaigns(emails_list: list) -> list[dict]:
    """
    Groups correlated threat emails into actionable phishing campaigns.
    Returns list of detected campaign objects.
    """
    campaigns = []
    domain_groups = {}
    pattern_groups = {}

    for em in emails_list:
        sender = em.get("sender", "").lower()
        subject = em.get("subject", "").lower()
        em_id = em.get("id")

        # Group by sender domain
        domain = sender.split("@")[-1].replace(">", "").strip() if "@" in sender else ""
        if domain and domain not in ["gmail.com", "outlook.com", "yahoo.com"]:
            domain_groups.setdefault(domain, []).append(em_id)

        # Group by phishing campaign theme
        if any(w in subject for w in ["office 365", "microsoft", "invoice", "renewal"]):
            pattern_groups.setdefault("Credential Harvesting Campaign: Office 365 / Invoice Lure", []).append(em_id)
        elif any(w in subject for w in ["wire transfer", "domestic wire", "confidential"]):
            pattern_groups.setdefault("BEC Wire Fraud Campaign: Executive Impersonation", []).append(em_id)
        elif any(w in subject for w in ["account is compromised", "account is comprorised", "hbl", "restricted", "verify"]):
            pattern_groups.setdefault("Banking Phishing Campaign: Account Suspension Panic", []).append(em_id)

    # Convert groups with 1+ high-severity matches or multi-email clusters into campaigns
    for theme, ids in pattern_groups.items():
        if ids:
            campaigns.append({
                "campaign_id": f"CAMP-{hash(theme) % 10000:04d}",
                "theme": theme,
                "email_ids": ids,
                "count": len(ids),
                "severity": "Critical",
                "recommended_action": "Quarantine All"
            })

    return campaigns

def _estimate_lightweight_risk(parsed: ParsedEmail, badges: list[str]) -> int:
    """Computes a fast header/heuristic risk score for inbox listing without external AI calls."""
    score = 0
    if "Unusual Wire Request" in badges:
        score += 45
    if "Urgent Billing Action" in badges:
        score += 25
    if "Suspicious Link" in badges:
        score += 35
    if parsed.reply_to_address and parsed.sender_domain:
        reply_domain = parsed.reply_to_address.split("@")[-1].lower().strip()
        if reply_domain and reply_domain != parsed.sender_domain.lower().strip():
            score += 30
    if any(att.get("filename", "").lower().endswith((".zip", ".exe", ".scr", ".js", ".html", ".iso")) for att in parsed.attachments):
        score += 35
    if "Trusted Baseline" in badges and score < 30:
        score = min(score, 10)
    return min(score, 98)

def fetch_gmail_api_messages(access_token: str, limit: int = 15, user_id: int = None) -> dict:
    """Fetches recent emails via official Google Gmail REST API."""
    if not access_token:
        return {"success": False, "status_code": 401, "error": "No access token provided."}

    headers = {"Authorization": f"Bearer {access_token}"}
    try:
        url = f"https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults={limit}"
        r = requests.get(url, headers=headers, timeout=5)
        if r.status_code != 200:
            err_msg = f"Gmail API returned {r.status_code}"
            try:
                err_json = r.json().get("error", {})
                if isinstance(err_json, dict) and err_json.get("message"):
                    err_msg = err_json["message"]
            except Exception:
                pass
            return {"success": False, "status_code": r.status_code, "error": err_msg}

        msg_list = r.json().get("messages", [])
        ids_returned = len(msg_list)
        if not msg_list:
            return {"success": True, "status_code": 200, "ids_returned": 0, "count": 0, "emails": [], "provider": "gmail_oauth"}

        fetched = []
        store_key = user_id if user_id is not None else "_anon"
        user_store = _LIVE_INBOX_STORE.setdefault(store_key, {})

        for m_item in msg_list[:limit]:
            mid = m_item.get("id")
            if not mid:
                continue
            try:
                m_res = requests.get(f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{mid}?format=raw", headers=headers, timeout=5)
                if m_res.status_code == 200:
                    raw_b64 = m_res.json().get("raw", "")
                    import base64
                    raw_bytes = base64.urlsafe_b64decode(raw_b64.encode("utf-8"))
                    parsed = parse_eml_bytes(raw_bytes)
                    parsed.input_type = "gmail_oauth"

                    item_id = f"gmail_{mid}"
                    parsed.external_message_id = item_id
                    user_store[item_id] = {"parsed": parsed, "raw_bytes": raw_bytes}
                    snippet = parsed.body_text[:140].replace("\n", " ").strip() if parsed.body_text else "No preview text."
                    badges = assign_behavioral_badges(parsed)
                    risk = _estimate_lightweight_risk(parsed, badges)

                    fetched.append({
                        "id": item_id,
                        "sender": f"{parsed.sender_display_name} <{parsed.sender_address}>" if parsed.sender_display_name else (parsed.sender_address or "Unknown Sender"),
                        "reply_to": parsed.reply_to_address,
                        "subject": parsed.subject or "(No Subject)",
                        "date": _iso_date(parsed.date) or "Recent",
                        "message_date": _iso_date(parsed.date),
                        "message_id": parsed.message_id or None,
                        "snippet": snippet,
                        "attachments": [att["filename"] for att in parsed.attachments],
                        "links_count": len(parsed.urls),
                        "badges": badges,
                        "risk": risk,
                        "provider": "gmail_oauth"
                    })
            except Exception:
                continue

        return {
            "success": True,
            "status_code": 200,
            "ids_returned": ids_returned,
            "count": len(fetched),
            "emails": fetched,
            "provider": "gmail_oauth"
        }
    except Exception as e:
        return {"success": False, "status_code": 502, "error": f"Failed to contact Gmail API: {str(e)}"}

def fetch_single_gmail_message(access_token: str, item_id: str, user_id: int = None):
    """Fetches and parses a single Gmail message on demand (ephemeral/cold-start safe)."""
    if not access_token or not item_id.startswith("gmail_"):
        return None
    mid = item_id[len("gmail_"):]
    headers = {"Authorization": f"Bearer {access_token}"}
    try:
        m_res = requests.get(f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{mid}?format=raw", headers=headers, timeout=5)
        if m_res.status_code != 200:
            return None
        raw_b64 = m_res.json().get("raw", "")
        import base64
        raw_bytes = base64.urlsafe_b64decode(raw_b64.encode("utf-8"))
        parsed = parse_eml_bytes(raw_bytes)
        parsed.input_type = "gmail_oauth"
        parsed.external_message_id = item_id
        store_key = user_id if user_id is not None else "_anon"
        _LIVE_INBOX_STORE.setdefault(store_key, {})[item_id] = {"parsed": parsed, "raw_bytes": raw_bytes}
        return parsed
    except Exception:
        return None

def fetch_microsoft_graph_messages(access_token: str, limit: int = 15, user_id: int = None) -> dict:
    """Fetches recent emails via official Microsoft Graph REST API."""
    headers = {"Authorization": f"Bearer {access_token}"}
    try:
        url = f"https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages?$top={limit}&$select=id,internetMessageId,subject,bodyPreview,from,replyTo,receivedDateTime,hasAttachments"
        r = requests.get(url, headers=headers, timeout=8)
        if r.status_code != 200:
            return {"success": False, "status_code": r.status_code, "error": f"Microsoft Graph API returned {r.status_code}"}

        values = r.json().get("value", [])
        fetched = []
        store_key = user_id if user_id is not None else "_anon"
        user_store = _LIVE_INBOX_STORE.setdefault(store_key, {})

        for v in values:
            mid = v.get("id")
            from_obj = v.get("from", {}).get("emailAddress", {})
            sender_name = from_obj.get("name", "")
            sender_email = from_obj.get("address", "")
            subject = v.get("subject", "(No Subject)")
            date_str = v.get("receivedDateTime", "")
            snippet = v.get("bodyPreview", "")

            reply_to_list = v.get("replyTo") or []
            reply_to_email = ""
            if reply_to_list:
                reply_to_email = (reply_to_list[0].get("emailAddress") or {}).get("address", "")
            from scanner.parser import ParsedEmail, extract_urls_from_text
            parsed = ParsedEmail(
                input_type="microsoft_oauth",
                sender_display_name=sender_name,
                sender_address=sender_email.lower(),
                sender_domain=sender_email.split("@")[-1].lower() if "@" in sender_email else "",
                reply_to_address=reply_to_email.lower(),
                reply_to_domain=reply_to_email.split("@")[-1].lower() if "@" in reply_to_email else "",
                subject=subject,
                date=date_str,
                # Graph bodyPreview only: Outlook deep scans see the snippet,
                # not full body/links/attachments. Reported as a limitation.
                body_text=snippet,
                body_html="",
                urls=[{"url": u, "anchor_text": u} for u in extract_urls_from_text(snippet)],
                attachments=[{"filename": "attachment", "size": 0, "content_type": "application/octet-stream"}] if v.get("hasAttachments") else [],
            )

            import hashlib
            item_id = "ms_" + hashlib.sha256(str(mid).encode("utf-8")).hexdigest()[:24]
            parsed.external_message_id = item_id
            parsed.message_id = str(v.get("internetMessageId") or "").strip().strip("<>").lower()
            user_store[item_id] = {"parsed": parsed, "raw_bytes": snippet.encode("utf-8")}
            badges = assign_behavioral_badges(parsed)
            risk = _estimate_lightweight_risk(parsed, badges)

            fetched.append({
                "id": item_id,
                "sender": f"{sender_name} <{sender_email}>" if sender_name else sender_email,
                "reply_to": reply_to_email,
                "subject": subject,
                "date": _iso_date(date_str) or "Recent",
                "message_date": _iso_date(date_str),
                "message_id": parsed.message_id or None,
                "snippet": snippet[:140],
                "attachments": ["Attachment"] if v.get("hasAttachments") else [],
                "links_count": len(parsed.urls),
                "badges": badges,
                "risk": risk,
                "provider": "microsoft_oauth"
            })

        return {"success": True, "count": len(fetched), "emails": fetched, "provider": "microsoft_oauth"}
    except Exception as e:
        return {"success": False, "error": f"Failed to fetch from Microsoft Graph: {str(e)}"}


def normalize_app_password(password: str) -> str:
    """Google displays app passwords grouped ('abcd efgh ijkl mnop') and
    users paste them exactly like that; IMAP login needs the bare
    16-character code. Strip whitespace only when the result is exactly
    a 16-char alphanumeric app password, so real passwords that happen
    to contain spaces are never altered."""
    pw = (password or "").strip()
    compact = re.sub(r"\s+", "", pw)
    if compact != pw and re.fullmatch(r"[A-Za-z0-9]{16}", compact):
        return compact
    return pw

def connect_and_fetch_inbox(
    username: str,
    password: str,
    host: str = None,
    port: int = 993,
    limit: int = 15,
    user_id: int = None,
    mailbox_id: int = None,
    verify_only: bool = False,
) -> dict:
    """Connects to real IMAP server (SSL Port 993), fetches recent real emails directly."""
    username = username.strip()
    password = normalize_app_password(password)

    if not host:
        host, port = get_imap_host_by_provider(username)
    host = str(host).strip().lower()
    # SSRF guard: IMAP connect must never reach internal/private hosts or
    # arbitrary ports (authenticated port-scan oracle otherwise).
    if port != 993:
        return {"success": False, "error_code": "invalid_port", "error": "Only IMAP over SSL (port 993) is supported."}
    from scanner.unshortener import validate_url_target
    check = validate_url_target(f"https://{host}/")
    if check["category"] != "ok":
        return {"success": False, "error_code": "invalid_host", "error": "IMAP host is not a public mail server."}

    try:
        mail = imaplib.IMAP4_SSL(host, port, timeout=10)
        mail.login(username, password)
        _sel = mail.select("INBOX", readonly=True)
        sel_status = _sel[0] if isinstance(_sel, tuple) and _sel else "OK"
        if sel_status != "OK":
            try:
                mail.logout()
            except Exception:
                pass
            return {"success": False, "error_code": "imap_disabled",
                    "error": "Signed in, but the INBOX could not be opened. For Gmail, enable IMAP access in Gmail Settings > See all settings > Forwarding and POP/IMAP."}
        if verify_only:
            # Connect-time check only: a slow/large mailbox fetch must not
            # fail an otherwise correct app password. Sync fetches later.
            try:
                mail.logout()
            except Exception:
                pass
            return {"success": True, "count": 0, "emails": [], "host": host,
                    "username": username, "verified": True}

        status, messages = mail.uid("search", None, "ALL")
        if status != "OK" or not messages[0]:
            mail.logout()
            return {"success": True, "count": 0, "emails": [], "host": host}

        message_ids = messages[0].split()
        target_ids = message_ids[-limit:]
        target_ids.reverse()

        fetched_emails = []
        store_key = user_id if user_id is not None else "_anon"
        user_store = _LIVE_INBOX_STORE.setdefault(store_key, {})

        for mid in target_ids:
            msg_id_str = mid.decode()
            res, data = mail.uid("fetch", mid, "(RFC822)")
            if res != "OK" or not data:
                continue

            raw_bytes = data[0][1]
            parsed = parse_eml_bytes(raw_bytes)
            parsed.input_type = "imap_sync"

            item_id = f"imap_{mailbox_id or 'pending'}_{msg_id_str}"
            parsed.external_message_id = item_id
            user_store[item_id] = {
                "parsed": parsed,
                "raw_bytes": raw_bytes
            }

            snippet = parsed.body_text[:140].replace("\n", " ").strip() if parsed.body_text else "No preview text available."
            badges = assign_behavioral_badges(parsed)

            fetched_emails.append({
                "id": item_id,
                "sender": f"{parsed.sender_display_name} <{parsed.sender_address}>" if parsed.sender_display_name else parsed.sender_address,
                "reply_to": parsed.reply_to_address,
                "subject": parsed.subject or "(No Subject)",
                "date": _iso_date(parsed.date) or "Recent",
                "message_date": _iso_date(parsed.date),
                "message_id": parsed.message_id or None,
                "snippet": snippet,
                "attachments": [att["filename"] for att in parsed.attachments],
                "links_count": len(parsed.urls),
                "badges": badges,
                "provider": "imap"
            })

        mail.logout()
        return {
            "success": True,
            "count": len(fetched_emails),
            "emails": fetched_emails,
            "host": host,
            "username": username
        }

    except imaplib.IMAP4.error as e:
        err_msg = str(e)
        if "AUTHENTICATIONFAILED" in err_msg or "Invalid credentials" in err_msg:
            return {
                "success": False,
                "error_code": "auth_failed",
                "error": "Authentication failed. For Gmail/Yahoo/iCloud/Zoho, please generate and use an App-Specific Password (not your regular account password) with 2FA enabled."
            }
        return {"success": False, "error_code": "imap_error", "error": f"IMAP Error: {err_msg}"}
    except (socket.timeout, TimeoutError, ConnectionError, OSError) as e:
        return {"success": False, "error_code": "unreachable",
                "error": f"Could not reach the mailbox server {host}:{port} ({e}). Check the host and try again."}
    except Exception as e:
        return {"success": False, "error_code": "connect_failed", "error": f"Failed to connect to mailbox server {host}:{port}: {str(e)}"}

def get_live_email_parsed(item_id: str, user_id: int = None):
    store_key = user_id if user_id is not None else "_anon"
    user_store = _LIVE_INBOX_STORE.get(store_key)
    if isinstance(user_store, dict) and item_id in user_store:
        return user_store[item_id].get("parsed")
    return None

def get_live_inbox_items(user_id: int = None):
    store_key = user_id if user_id is not None else "_anon"
    user_store = _LIVE_INBOX_STORE.get(store_key, {})
    if not isinstance(user_store, dict):
        return []
    items = []
    for item_id, data in user_store.items():
        if not isinstance(data, dict):
            continue
        parsed = data.get("parsed")
        if parsed:
            snippet = parsed.body_text[:140].replace("\n", " ").strip() if parsed.body_text else "No preview text."
            badges = assign_behavioral_badges(parsed)
            risk = _estimate_lightweight_risk(parsed, badges)
            items.append({
                "id": item_id,
                "sender": f"{parsed.sender_display_name} <{parsed.sender_address}>" if parsed.sender_display_name else parsed.sender_address,
                "reply_to": parsed.reply_to_address,
                "subject": parsed.subject or "(No Subject)",
                "date": _iso_date(parsed.date) or "Recent",
                "message_date": _iso_date(parsed.date),
                "message_id": parsed.message_id or None,
                "snippet": snippet,
                "attachments": [att["filename"] for att in parsed.attachments],
                "links_count": len(parsed.urls),
                "badges": badges,
                "risk": risk
            })
    return items

def clear_live_inbox(user_id: int = None):
    store_key = user_id if user_id is not None else "_anon"
    _LIVE_INBOX_STORE.pop(store_key, None)
