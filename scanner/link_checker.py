import re
import io
import hashlib
import base64
import requests
from urllib.parse import urlparse
from config import Config
from database import get_reported_domains
from scanner.header_rules import is_official_brand_domain
from scanner.unshortener import unshorten_url, is_non_web_url

DANGEROUS_EXTENSIONS_CRITICAL = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jse", ".hta", ".ps1", ".jar",
    ".iso", ".img", ".msi", ".pif", ".wsf", ".wsh", ".apk", ".com", ".cpl",
    ".lnk", ".reg", ".sct", ".chm", ".vhd", ".vhdx", ".application", ".xbap",
}

# HTML/SVG attachments are a top phishing vector (fake login pages that run
# locally and evade link scanners); archives/macros drop ransomware.
DANGEROUS_EXTENSIONS_HIGH = {
    ".zip", ".rar", ".7z", ".tar.gz", ".tgz", ".xlsm", ".docm", ".dotm", ".pptm",
    ".html", ".htm", ".xhtml", ".mht", ".svg", ".url",
}
DOUBLE_EXTENSION_INNER = DANGEROUS_EXTENSIONS_CRITICAL | DANGEROUS_EXTENSIONS_HIGH | {
    ".doc", ".xls", ".ppt", ".pdf", ".rtf",
}
MAX_LINKS_ANALYZED = 50

IMAGE_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".buzz", ".work", ".click", ".club", ".cfd", ".rest", ".live", ".support", ".gq", ".ml", ".cf", ".tk", ".online", ".site"
}

SUSPICIOUS_URL_PATHS = [
    "verify", "login", "signin", "account-update", "confirm", "wallet", "banking", "secure-portal", "auth", "credential", "suspend", "steal"
]

def compute_sha256(data: bytes) -> str:
    if not data:
        return ""
    return hashlib.sha256(data).hexdigest()

def detect_qr_code_in_attachment(content_bytes: bytes) -> tuple[bool, str]:
    """
    Scans image bytes for QR codes (Quishing defense) using OpenCV QRCodeDetector.
    Returns (has_qr, decoded_payload).
    """
    if not content_bytes:
        return False, ""
    try:
        import numpy as np
        import cv2
        nparr = np.frombuffer(content_bytes, np.uint8)
        img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
        if img is None:
            return False, ""
        detector = cv2.QRCodeDetector()
        val, pts, st = detector.detectAndDecode(img)
        if val and val.strip():
            return True, val.strip()
    except Exception:
        pass
    return False, ""

def check_google_safe_browsing(urls: list, api_key: str) -> dict:
    """
    Checks URLs using Google Safe Browsing API v5 (hashes:search with 4-byte hash prefixes)
    with automatic graceful fallback to v4 threatMatches.
    """
    if not api_key or not urls:
        return {}

    flagged = {}
    
    # Try Google Safe Browsing v5 hashes:search (Privacy-preserving 4-byte prefix lookup)
    try:
        prefixes = []
        url_prefix_map = {}
        for u in urls[:50]:
            h = hashlib.sha256(u.encode("utf-8")).digest()
            # First 4 bytes encoded in base64 as required by v5 API
            prefix_b64 = base64.b64encode(h[:4]).decode("utf-8")
            prefixes.append(prefix_b64)
            url_prefix_map[prefix_b64] = u

        v5_endpoint = f"https://safebrowsing.googleapis.com/v5/hashes:search?key={api_key}"
        res = requests.post(v5_endpoint, json={"hashPrefixes": prefixes}, timeout=3)
        if res.status_code == 200:
            data = res.json()
            full_hashes = data.get("fullHashes", [])
            for fh in full_hashes:
                # Match found in Safe Browsing v5
                p = fh.get("hashPrefix", "")
                if p in url_prefix_map:
                    matched_url = url_prefix_map[p]
                    threat_desc = fh.get("threatTypes", ["MALWARE_OR_PHISHING"])
                    flagged[matched_url] = ", ".join(threat_desc) if isinstance(threat_desc, list) else str(threat_desc)
            if flagged:
                return flagged
    except Exception:
        pass

    # Fallback to Safe Browsing v4 threatMatches:find
    try:
        v4_endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
        payload = {
            "client": {"clientId": "shieldmail-security-scanner", "clientVersion": "2.1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u} for u in urls[:50]]
            }
        }
        res = requests.post(v4_endpoint, json=payload, timeout=3)
        if res.status_code == 200:
            data = res.json()
            for m in data.get("matches", []):
                flagged[m.get("threat", {}).get("url")] = m.get("threatType", "CONFIRMED_THREAT")
    except Exception:
        pass

    return flagged

def extract_domain_from_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        netloc = parsed.netloc.lower().split(":")[0]
        if "@" in netloc:
            netloc = netloc.split("@")[-1]
        return netloc.strip("[]")
    except Exception:
        return ""

def get_registered_domain(domain: str) -> str:
    if not domain:
        return ""
    clean = domain.lower().split(":")[0].strip("[]").strip()
    parts = clean.split(".")
    if len(parts) >= 2:
        if len(parts) >= 3 and parts[-2] in ["co", "com", "gov", "org", "edu", "net"] and len(parts[-1]) <= 3:
            return ".".join(parts[-3:])
        return ".".join(parts[-2:])
    return clean

def analyze_links_and_attachments(parsed_email, user_id=None, enable_unshortener: bool = True) -> dict:
    """
    Step 3: Link & Attachment Analysis with Quishing (QR Defense) and SSRF-safe unshortening.
    Tags each signal with a deterministic Glass-Box Rule ID and severity.
    """
    indicators = []
    penalties = 0
    malicious_links_found = False
    dangerous_attachments_found = False
    quishing_detected = False
    inspected_links = []
    inspected_attachments = []
    reported_ssrf_findings = set()
    item_risks = []

    # Get local & global blacklisted domains
    reported_db = get_reported_domains(user_id=user_id)
    blacklisted_set = {b["domain"].lower(): b["reason"] for b in reported_db}

    # Gather URLs
    raw_urls = [item["url"] for item in parsed_email.urls if item.get("url") and not is_non_web_url(item["url"])]

    # 1. Google Safe Browsing check if API key exists
    gsb_results = {}
    if Config.SAFE_BROWSING_API_KEY:
        gsb_results = check_google_safe_browsing(raw_urls, Config.SAFE_BROWSING_API_KEY)

    # 2. Inspect each link with SSRF-safe unshortening (capped: a crafted
    # email with hundreds of links must not turn one scan into hundreds of
    # outbound fetches)
    for link_item in list(parsed_email.urls)[:MAX_LINKS_ANALYZED]:
        url = link_item.get("url", "").strip()
        anchor_text = link_item.get("anchor_text", "").strip()
        if not url:
            continue

        domain = extract_domain_from_url(url)
        link_risk = 0
        link_reasons = []
        is_hidden_mismatch = False
        link_status = "clean"

        # Non-web links (tel:, mailto:, cid:, #anchors) are normal in email
        # footers. Never fetch or score them — and never call them "clean".
        if is_non_web_url(url):
            scheme = url.split(":", 1)[0].lower() if ":" in url else "relative"
            inspected_links.append({
                "url": url,
                "final_url": None,
                "domain": "",
                "anchor_text": anchor_text,
                "is_hidden_mismatch": False,
                "was_shortened": False,
                "status": "non_web",
                "risk_score": 0,
                "reasons": [f"Non-web link ({scheme}:) — not fetched or scored"],
            })
            continue

        # Unshorten link with SSRF protection (follow redirects safely).
        # If the user disabled expansion in Settings, do not fetch the
        # shortener; report the destination as not expanded instead of clean.
        if not enable_unshortener and domain in __import__("scanner.unshortener", fromlist=["KNOWN_SHORTENERS"]).KNOWN_SHORTENERS:
            from scanner.unshortener import validate_url_target as _validate
            _check = _validate(url)
            if _check["category"] == "private_ip":
                unshorten_res = {"resolved_url": url, "was_shortened": True,
                                 "resolution_status": "ssrf_blocked", "ssrf_blocked": True,
                                 "block_reason": _check["reason"]}
            else:
                unshorten_res = {"resolved_url": url, "was_shortened": True,
                                 "resolution_status": "not_expanded", "ssrf_blocked": False,
                                 "block_reason": None}
        else:
            unshorten_res = unshorten_url(url)
        final_url = unshorten_res["resolved_url"]
        final_domain = extract_domain_from_url(final_url)
        resolution_status = unshorten_res.get("resolution_status", "")
        
        if unshorten_res["ssrf_blocked"]:
            link_risk += 100
            malicious_links_found = True
            ssrf_reason = unshorten_res["block_reason"]
            if ssrf_reason not in reported_ssrf_findings:
                indicators.append({
                    "rule_id": "RULE-SSRF-01",
                    "type": "SSRF Attack / Private Metadata Probe",
                    "description": f"Dangerous Link Blocked: URL attempts to probe private internal infrastructure or cloud metadata: {ssrf_reason}",
                    "severity": "Critical",
                    "weight": 35
                })
                reported_ssrf_findings.add(ssrf_reason)
            link_reasons.append("SSRF Protection Alert: Internal IP target blocked")

        if unshorten_res["ssrf_blocked"]:
            link_status = "ssrf_blocked"
        elif resolution_status == "resolved":
            link_reasons.append(f"Redirect expanded: {domain} -> {final_domain}")
            domain = final_domain
        elif resolution_status == "unresolved":
            # A shortener we could not expand is suspicious, never "clean".
            link_status = "unresolved_shortener"
            link_risk += 45
            indicators.append({
                "rule_id": "RULE-URL-SHORTENER-16",
                "type": "Unresolved Shortened Link",
                "description": f"Shortened link '{url}' could not be expanded, so its real destination is unknown. Treat it as suspicious and do not click it.",
                "severity": "High",
                "weight": 20
            })
            link_reasons.append("Shortened link destination could not be verified — treat as suspicious")
        elif resolution_status == "not_expanded":
            link_status = "not_expanded"
            link_risk += 20
            link_reasons.append("Shortened link not expanded (disabled in Settings) — destination unknown")
        elif resolution_status == "dns_unverified":
            link_status = "unverified"
            link_risk += 20
            indicators.append({
                "rule_id": "RULE-LINK-UNVERIFIED-17",
                "type": "Link Destination Unverified",
                "description": f"Link domain '{domain}' could not be resolved, so the destination could not be verified.",
                "severity": "Low",
                "weight": 10
            })
            link_reasons.append("Destination domain could not be resolved or verified")
        elif resolution_status in ("invalid", "unsupported"):
            link_status = "unverified"
            link_risk += 30
            indicators.append({
                "rule_id": "RULE-LINK-UNVERIFIED-17",
                "type": "Malformed Link",
                "description": f"Link '{url}' is malformed or uses a refused scheme and could not be verified.",
                "severity": "Medium",
                "weight": 15
            })
            link_reasons.append("Malformed or refused link — destination not verified")

        # A. Hidden Link Mismatch
        anchor_lower = anchor_text.lower().strip()
        is_email_address = "@" in anchor_lower or (anchor_lower.startswith("[") and "@" in anchor_lower)

        looks_like_url = False
        if not is_email_address:
            if "http://" in anchor_lower or "https://" in anchor_lower or anchor_lower.startswith("www."):
                looks_like_url = True
            elif "." in anchor_lower and " " not in anchor_lower and any(anchor_lower.endswith(t) or anchor_lower.split("/")[0].endswith(t) for t in [".com", ".org", ".net", ".pk", ".edu", ".gov", ".co"]):
                looks_like_url = True

        if looks_like_url:
            anchor_domain = extract_domain_from_url(anchor_text if "://" in anchor_text else f"https://{anchor_text}")
            anchor_root = get_registered_domain(anchor_domain)
            dest_root = get_registered_domain(domain)
            
            is_dest_official, dest_brand = is_official_brand_domain(domain)
            is_anchor_official, anchor_brand = is_official_brand_domain(anchor_domain)

            if anchor_root and dest_root and anchor_root != dest_root:
                if is_dest_official and (is_anchor_official and anchor_brand == dest_brand):
                    is_hidden_mismatch = False
                elif is_dest_official and not is_anchor_official:
                    is_hidden_mismatch = False
                else:
                    is_hidden_mismatch = True
                    link_risk += 85
                    malicious_links_found = True
                    indicators.append({
                        "rule_id": "RULE-LINK-MISMATCH-02",
                        "type": "Hidden Link Mismatch (Phishing Trap)",
                        "description": f"Deceptive Link Trap: The displayed text says '{anchor_text}' but the hidden destination actually redirects to '{url}' ({domain})!",
                        "severity": "Critical",
                        "weight": 30
                    })
                    link_reasons.append(f"Deceptive href mismatch: text shows {anchor_domain} but loads {domain}")

        # B. Google Safe Browsing match
        if url in gsb_results or final_url in gsb_results:
            threat_type = gsb_results.get(url) or gsb_results.get(final_url)
            link_risk += 95
            malicious_links_found = True
            indicators.append({
                "rule_id": "RULE-GSB-INTEL-03",
                "type": "Google Safe Browsing Match",
                "description": f"URL '{url}' is confirmed as {threat_type} in Google Safe Browsing threat intelligence database!",
                "severity": "Critical",
                "weight": 35
            })
            link_reasons.append(f"Flagged by Google Safe Browsing: {threat_type}")

        # C. Local & Global Threat Intelligence Blacklist match
        for b_dom, reason in blacklisted_set.items():
            if domain == b_dom or domain.endswith("." + b_dom):
                link_risk += 90
                malicious_links_found = True
                indicators.append({
                    "rule_id": "RULE-BLACKLIST-DOM-04",
                    "type": "Blacklisted URL Destination",
                    "description": f"Link destination domain '{domain}' is listed in Threat Database: {reason}",
                    "severity": "Critical",
                    "weight": 30
                })
                link_reasons.append(f"Blacklisted domain: {reason}")
                break

        # D. Raw IP Address host
        ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
        if re.match(ip_pattern, domain):
            link_risk += 70
            indicators.append({
                "rule_id": "RULE-RAW-IP-05",
                "type": "Direct IP Address Link",
                "description": f"Suspicious Link: Uses a raw IP address ({domain}) instead of an authenticated domain name.",
                "severity": "High",
                "weight": 20
            })
            link_reasons.append("Raw numeric IP host instead of domain name")

        # E. Suspicious TLD check
        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                link_risk += 35
                indicators.append({
                    "rule_id": "RULE-SUSP-TLD-06",
                    "type": "High-Risk Top-Level Domain (TLD)",
                    "description": f"URL uses high-abuse TLD '{tld}' commonly associated with spam and phishing campaigns ({domain}).",
                    "severity": "Medium",
                    "weight": 15
                })
                link_reasons.append(f"High-abuse TLD {tld}")
                break

        # F. Suspicious Phishing Keywords in URL Path
        is_official_dest, _ = is_official_brand_domain(domain)
        if not is_official_dest:
            path_lower = final_url.lower()
            matched_kw = [kw for kw in SUSPICIOUS_URL_PATHS if kw in path_lower]
            if len(matched_kw) >= 2:
                link_risk += 30
                indicators.append({
                    "rule_id": "RULE-SUSP-PATH-07",
                    "type": "Suspicious URL Path Pattern",
                    "description": f"Link path contains credential harvesting indicators: {', '.join(matched_kw)}",
                    "severity": "Medium",
                    "weight": 10
                })
                link_reasons.append(f"Suspicious path keywords: {matched_kw}")
        else:
            link_reasons.append("Official verified brand destination")

        item_risks.append(link_risk)
        if link_status == "clean" and link_risk >= 40:
            link_status = "flagged"
        elif link_status == "clean" and link_risk > 0:
            link_status = "suspicious"
        inspected_links.append({
            "url": url,
            "status": link_status,
            "final_url": final_url if (resolution_status == "resolved" and final_url != url) else None,
            "domain": domain,
            "anchor_text": anchor_text,
            "is_hidden_mismatch": is_hidden_mismatch,
            "was_shortened": unshorten_res["was_shortened"],
            "risk_score": min(100, link_risk),
            "reasons": link_reasons
        })

    # 3. Dangerous Attachments & Quishing (QR Code) Check
    for att in parsed_email.attachments:
        filename = att.get("filename", "")
        raw_payload = att.get("content", b"")
        size = att.get("size", len(raw_payload) if isinstance(raw_payload, bytes) else 0)
        lower_name = filename.lower()
        ext = ".tar.gz" if lower_name.endswith(".tar.gz") else (
            "." + lower_name.rsplit(".", 1)[-1] if "." in lower_name else "")
        name_parts = lower_name.split(".")
        inner_ext = "." + name_parts[-2] if len(name_parts) >= 3 else ""
        att_risk = 0
        reasons = []

        # Compute SHA-256 hash for attachment hygiene
        sha256_hash = ""
        if isinstance(raw_payload, bytes) and raw_payload:
            sha256_hash = compute_sha256(raw_payload)
        else:
            sha256_hash = compute_sha256(filename.encode("utf-8"))

        # Quishing Detection: Scan image attachments for embedded QR codes
        if ext in IMAGE_EXTENSIONS and isinstance(raw_payload, bytes) and raw_payload:
            has_qr, decoded_qr_val = detect_qr_code_in_attachment(raw_payload)
            if has_qr:
                quishing_detected = True
                att_risk += 90
                reasons.append(f"Quishing Alert: Embedded QR Code detected resolving to '{decoded_qr_val[:60]}'")
                indicators.append({
                    "rule_id": "RULE-QUISHING-QR-08",
                    "type": "Quishing Threat (QR Code Phishing)",
                    "description": f"Malicious QR Code identified inside image attachment '{filename}'. QR resolves to: {decoded_qr_val}",
                    "severity": "Critical",
                    "weight": 35
                })

        if ext in DANGEROUS_EXTENSIONS_CRITICAL:
            att_risk += 95
            dangerous_attachments_found = True
            indicators.append({
                "rule_id": "RULE-ATTACH-CRITICAL-09",
                "type": "Critical Dangerous Attachment",
                "description": f"High Threat File: Attachment '{filename}' has an executable or script extension ({ext}) that can execute malware immediately upon opening!",
                "severity": "Critical",
                "weight": 35
            })
            reasons.append(f"Executable/script file extension {ext}")
        elif ext in DANGEROUS_EXTENSIONS_HIGH:
            att_risk += 60
            dangerous_attachments_found = True
            indicators.append({
                "rule_id": "RULE-ATTACH-HIGH-10",
                "type": "High-Risk Attachment",
                "description": f"Suspicious Attachment: File '{filename}' ({ext}) is an archive, macro document, or HTML/SVG file frequently used to drop ransomware or present a fake login page that evades link scanners.",
                "severity": "High",
                "weight": 25
            })
            reasons.append(f"High-risk archive/macro/HTML attachment {ext}")
        elif inner_ext in DOUBLE_EXTENSION_INNER:
            # invoice.exe.pdf / report.zip.docx style disguise.
            att_risk += 55
            dangerous_attachments_found = True
            indicators.append({
                "rule_id": "RULE-ATTACH-HIGH-10",
                "type": "Double-Extension Attachment",
                "description": f"Suspicious Attachment: File '{filename}' hides a {inner_ext} payload behind a harmless-looking {ext} extension — a classic disguise trick.",
                "severity": "High",
                "weight": 25
            })
            reasons.append(f"Double extension disguise ({inner_ext}{ext})")

        item_risks.append(att_risk)
        inspected_attachments.append({
            "filename": filename,
            "extension": ext,
            "size": size,
            "sha256": sha256_hash,
            "risk_score": min(100, att_risk),
            "reasons": reasons
        })

    # Aggregate by worst item plus a small increment per extra risky item,
    # so one bad link and five bad links do not score identically.
    risky = sorted([r for r in item_risks if r > 0], reverse=True)
    if risky:
        penalties = risky[0] + 10 * (len(risky) - 1)
    final_link_score = min(100, penalties)

    return {
        "score": final_link_score,
        "indicators": indicators,
        "malicious_links_found": malicious_links_found,
        "dangerous_attachments_found": dangerous_attachments_found,
        "quishing_detected": quishing_detected,
        "links": inspected_links,
        "attachments": inspected_attachments
    }
