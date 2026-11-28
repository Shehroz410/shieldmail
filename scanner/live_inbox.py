import imaplib
import email
from email import policy
import requests
import json
from scanner.parser import parse_eml_bytes, ParsedEmail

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

def fetch_gmail_api_messages(access_token: str, limit: int = 8) -> dict:
    """Fetches recent emails via official Google Gmail REST API with resilient timeouts."""
    if not access_token:
        return {"success": False, "error": "No access token provided."}

    headers = {"Authorization": f"Bearer {access_token}"}
    try:
        url = f"https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults={limit}"
        r = requests.get(url, headers=headers, timeout=4)
        if r.status_code != 200:
            return {"success": False, "error": f"Gmail API returned {r.status_code}: {r.text}"}
        
        msg_list = r.json().get("messages", [])
        if not msg_list:
            return {"success": True, "count": 0, "emails": [], "provider": "gmail_oauth"}

        fetched = []
        _LIVE_INBOX_STORE.clear()

        for m_item in msg_list[:limit]:
            mid = m_item.get("id")
            try:
                m_res = requests.get(f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{mid}?format=raw", headers=headers, timeout=4)
                if m_res.status_code == 200:
                    raw_b64 = m_res.json().get("raw", "")
                    import base64
                    raw_bytes = base64.urlsafe_b64decode(raw_b64.encode("utf-8"))
                    parsed = parse_eml_bytes(raw_bytes)
                    parsed.input_type = "gmail_oauth"

                    item_id = f"gmail_{mid}"
                    _LIVE_INBOX_STORE[item_id] = {"parsed": parsed, "raw_bytes": raw_bytes}
                    snippet = parsed.body_text[:140].replace("\n", " ").strip() if parsed.body_text else "No preview text."
                    badges = assign_behavioral_badges(parsed)

                    fetched.append({
                        "id": item_id,
                        "sender": f"{parsed.sender_display_name} <{parsed.sender_address}>" if parsed.sender_display_name else parsed.sender_address,
                        "reply_to": parsed.reply_to_address,
                        "subject": parsed.subject or "(No Subject)",
                        "date": parsed.date or "Recent",
                        "snippet": snippet,
                        "attachments": [att["filename"] for att in parsed.attachments],
                        "links_count": len(parsed.urls),
                        "badges": badges,
                        "provider": "gmail_oauth"
                    })
            except Exception:
                continue

        return {"success": True, "count": len(fetched), "emails": fetched, "provider": "gmail_oauth"}
    except Exception as e:
        return {"success": False, "error": f"Failed to fetch from Gmail API: {str(e)}"}

def fetch_microsoft_graph_messages(access_token: str, limit: int = 15) -> dict:
    """Fetches recent emails via official Microsoft Graph REST API."""
    headers = {"Authorization": f"Bearer {access_token}"}
    try:
        url = f"https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages?$top={limit}&$select=id,subject,bodyPreview,from,receivedDateTime,hasAttachments"
        r = requests.get(url, headers=headers, timeout=8)
        if r.status_code != 200:
            return {"success": False, "error": f"Microsoft Graph API returned {r.status_code}: {r.text}"}

        values = r.json().get("value", [])
        fetched = []
        _LIVE_INBOX_STORE.clear()

        for v in values:
            mid = v.get("id")
            from_obj = v.get("from", {}).get("emailAddress", {})
            sender_name = from_obj.get("name", "")
            sender_email = from_obj.get("address", "")
            subject = v.get("subject", "(No Subject)")
            date_str = v.get("receivedDateTime", "")
            snippet = v.get("bodyPreview", "")

            from scanner.parser import ParsedEmail
            parsed = ParsedEmail(
                input_type="microsoft_oauth",
                sender_display_name=sender_name,
                sender_address=sender_email,
                sender_domain=sender_email.split("@")[-1] if "@" in sender_email else "",
                reply_to_address=sender_email,
                subject=subject,
                date=date_str,
                body_text=snippet,
                body_html=f"<p>{snippet}</p>",
                urls=[],
                attachments=[],
                spf_result="NONE",
                dkim_result="NONE",
                dmarc_result="NONE"
            )

            item_id = f"ms_{mid[:20]}"
            _LIVE_INBOX_STORE[item_id] = {"parsed": parsed, "raw_bytes": snippet.encode("utf-8")}
            badges = assign_behavioral_badges(parsed)

            fetched.append({
                "id": item_id,
                "sender": f"{sender_name} <{sender_email}>" if sender_name else sender_email,
                "reply_to": sender_email,
                "subject": subject,
                "date": date_str or "Recent",
                "snippet": snippet[:140],
                "attachments": ["Attachment"] if v.get("hasAttachments") else [],
                "links_count": 0,
                "badges": badges,
                "provider": "microsoft_oauth"
            })

        return {"success": True, "count": len(fetched), "emails": fetched, "provider": "microsoft_oauth"}
    except Exception as e:
        return {"success": False, "error": f"Failed to fetch from Microsoft Graph: {str(e)}"}

def connect_and_fetch_inbox(username: str, password: str, host: str = None, port: int = 993, limit: int = 15) -> dict:
    """Connects to real IMAP server (SSL Port 993), fetches recent real emails directly."""
    username = username.strip()
    password = password.strip()

    if not host:
        host, port = get_imap_host_by_provider(username)

    try:
        mail = imaplib.IMAP4_SSL(host, port)
        mail.login(username, password)
        mail.select("INBOX", readonly=True)

        status, messages = mail.search(None, "ALL")
        if status != "OK" or not messages[0]:
            mail.logout()
            return {"success": True, "count": 0, "emails": [], "host": host}

        message_ids = messages[0].split()
        target_ids = message_ids[-limit:]
        target_ids.reverse()

        fetched_emails = []
        _LIVE_INBOX_STORE.clear()

        for idx, mid in enumerate(target_ids):
            msg_id_str = mid.decode()
            res, data = mail.fetch(mid, "(RFC822)")
            if res != "OK" or not data:
                continue

            raw_bytes = data[0][1]
            parsed = parse_eml_bytes(raw_bytes)
            parsed.input_type = "imap_sync"

            item_id = f"live_{msg_id_str}_{idx}"
            _LIVE_INBOX_STORE[item_id] = {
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
                "date": parsed.date or "Recent",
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
                "error": "Authentication failed. For Gmail/Yahoo/iCloud/Zoho, please generate and use an App-Specific Password (not your regular account password) with 2FA enabled."
            }
        return {"success": False, "error": f"IMAP Error: {err_msg}"}
    except Exception as e:
        return {"success": False, "error": f"Failed to connect to mailbox server {host}:{port}: {str(e)}"}

def get_live_email_parsed(item_id: str):
    entry = _LIVE_INBOX_STORE.get(item_id)
    if entry:
        return entry.get("parsed")
    return None

def get_live_inbox_items():
    items = []
    for item_id, data in _LIVE_INBOX_STORE.items():
        parsed = data.get("parsed")
        if parsed:
            snippet = parsed.body_text[:140].replace("\n", " ").strip() if parsed.body_text else "No preview text."
            badges = assign_behavioral_badges(parsed)
            items.append({
                "id": item_id,
                "sender": f"{parsed.sender_display_name} <{parsed.sender_address}>" if parsed.sender_display_name else parsed.sender_address,
                "reply_to": parsed.reply_to_address,
                "subject": parsed.subject or "(No Subject)",
                "date": parsed.date or "Recent",
                "snippet": snippet,
                "attachments": [att["filename"] for att in parsed.attachments],
                "links_count": len(parsed.urls),
                "badges": badges
            })
    return items

def clear_live_inbox():
    _LIVE_INBOX_STORE.clear()
