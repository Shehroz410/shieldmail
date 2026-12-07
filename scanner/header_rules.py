import re
from database import get_reported_domains, find_allowlist_match

# High-value target brand domains to protect against typosquatting & homoglyph attacks
KNOWN_BRANDS = {
    "amazon": "amazon.com",
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "google": "google.com",
    "apple": "apple.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "meta": "meta.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "hbl": "hbl.com",
    "ubl": "ubl.com.pk",
    "office365": "office.com",
    "outlook": "outlook.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "binance": "binance.com",
    "spotify": "spotify.com",
    "nayapay": "nayapay.com"
}

# Whitelist of legitimate registered secondary domains and mail relays used officially by major brands
LEGITIMATE_BRAND_DOMAINS = {
    "netflix": {
        "netflix.com", "netflixmail.com", "mailer.netflix.com", "account.netflix.com",
        "help.netflix.com", "msg.netflix.com", "members.netflix.com", "info.netflix.com",
        "updates.netflix.com", "mail.netflix.com"
    },
    "amazon": {
        "amazon.com", "amazonses.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.ca",
        "amazon.in", "amazon.co.jp", "amazon.com.au", "marketplace.amazon.com"
    },
    "paypal": {
        "paypal.com", "paypal-communication.com", "paypal.co.uk", "paypal.de", "paypal.ca"
    },
    "microsoft": {
        "microsoft.com", "office.com", "office365.com",
        "onedrive.com", "sharepoint.com", "azure.com", "teams.microsoft.com"
    },
    "google": {
        "google.com", "googlemail.com", "accounts.google.com", "youtube.com",
        "notifications.google.com", "cloud.google.com"
    },
    "apple": {
        "apple.com", "email.apple.com", "id.apple.com", "appleid.apple.com"
    },
    "spotify": {
        "spotify.com", "news.spotify.com", "spotifymail.com"
    },
    "github": {
        "github.com", "githubmail.com"
    },
    "slack": {
        "slack.com", "slack-mail.com", "slack-msgs.com"
    },
    "hbl": {
        "hbl.com"
    },
    "ubl": {
        "ubl.com.pk"
    },
    "nayapay": {
        "nayapay.com"
    },
    "binance": {
        "binance.com"
    },
    "chase": {
        "chase.com", "jpmorganchase.com"
    },
    "wellsfargo": {
        "wellsfargo.com"
    },
    "bankofamerica": {
        "bankofamerica.com"
    },
    "dhl": {
        "dhl.com"
    },
    "fedex": {
        "fedex.com"
    }
}

FREE_MAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "mail.com", "protonmail.com", "yandex.com", "zoho.com", "icloud.com"
}

# Universities whose programmes are routinely marketed/delivered by
# established course platforms. A display name like "Johns Hopkins
# University" sending from learn.mygreatlearning.com is normal partner
# marketing, not impersonation — unlike a bank brand from a random
# domain. Content/link checks still apply in full, so a platform-domain
# message asking for passwords/payment/OTP is caught downstream.
EDUCATION_BRANDS = {
    "johns hopkins": "jhu.edu",
    "harvard university": "harvard.edu",
    "stanford university": "stanford.edu",
    "yale university": "yale.edu",
    "princeton university": "princeton.edu",
    "columbia university": "columbia.edu",
    "university of oxford": "ox.ac.uk",
    "university of cambridge": "cam.ac.uk",
    "imperial college": "imperial.ac.uk",
    "london school of economics": "lse.ac.uk",
    "massachusetts institute of technology": "mit.edu",
}

LEARNING_PLATFORM_DOMAINS = {
    "mygreatlearning.com", "greatlearning.in", "coursera.org",
    "edx.org", "udemy.com", "simplilearn.com", "upgrad.com",
    "emeritus.org", "getsmarter.com", "futurelearn.com",
    "pluralsight.com", "datacamp.com", "codecademy.com",
    "khanacademy.org", "skillsoft.com",
}

# Two-label public suffixes where the registrable domain is three labels.
_TWO_LABEL_SUFFIXES = {
    "co.uk", "ac.uk", "org.uk", "com.pk", "org.pk", "edu.pk",
    "co.in", "ac.in", "com.au", "co.nz", "com.br", "co.za",
}


def registrable_domain(domain: str) -> str:
    """Registrable (eTLD+1) domain: learn.mygreatlearning.com and
    mygreatlearning.com are the same sender organisation; mail
    platforms routinely send from one subdomain and take replies on
    another (or the parent)."""
    clean = (domain or "").lower().split(":")[0].strip().strip(".")
    labels = [p for p in clean.split(".") if p]
    if len(labels) <= 2:
        return clean
    if ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_learning_platform_domain(domain: str) -> bool:
    clean = (domain or "").lower().split(":")[0].strip()
    return any(clean == d or clean.endswith("." + d)
               for d in LEARNING_PLATFORM_DOMAINS)

# Common Cyrillic & Greek homoglyphs mimicking Latin letters
HOMOGLYPH_MAP = {
    '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
    '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0455': 's',
    '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M',
    '\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T',
    '\u0425': 'X', '\u03bf': 'o', '\u03c1': 'p', '\u03b1': 'a', '\u03bd': 'v'
}

def is_official_brand_domain(domain: str) -> tuple[bool, str]:
    """Check if domain is an authentic registered domain/subdomain of a known brand."""
    if not domain:
        return False, ""
    clean = domain.lower().split(":")[0].strip()
    if clean in FREE_MAIL_PROVIDERS:
        return False, ""
    for brand, domains in LEGITIMATE_BRAND_DOMAINS.items():
        for d in domains:
            if clean == d or clean.endswith("." + d):
                return True, brand
    return False, ""

def detect_homoglyphs(domain_name: str) -> tuple[bool, str, str]:
    """
    Detects IDN/Punycode and Cyrillic/Greek homoglyphs in domain.
    Returns (has_homoglyphs, normalized_latin_domain, detected_chars).
    """
    clean = domain_name.lower().split(":")[0].strip()
    
    # 1. Punycode check (xn--)
    if "xn--" in clean:
        try:
            decoded = clean.encode("ascii").decode("idna")
            return True, decoded, "Punycode IDN Encoded"
        except Exception:
            return True, clean, "Punycode IDN"
            
    # 2. Check for non-ASCII characters matching homoglyph table
    detected = []
    normalized_chars = []
    has_homoglyphs = False
    
    for char in clean:
        if char in HOMOGLYPH_MAP:
            detected.append(f"'{char}'->'{HOMOGLYPH_MAP[char]}'")
            normalized_chars.append(HOMOGLYPH_MAP[char])
            has_homoglyphs = True
        else:
            normalized_chars.append(char)
            
    return has_homoglyphs, "".join(normalized_chars), ", ".join(detected) if detected else ""

def levenshtein_distance(s1: str, s2: str) -> int:
    """Compute Levenshtein distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

def normalize_lookalike(domain_name: str) -> str:
    """Normalize common typosquatting visual swaps (rn->m, 0->o, 1->l, etc)."""
    norm = domain_name.lower()
    norm = norm.replace("rn", "m")
    norm = norm.replace("vv", "w")
    norm = norm.replace("0", "o")
    norm = norm.replace("1", "l")
    norm = norm.replace("!", "i")
    norm = norm.replace("3", "e")
    norm = norm.replace("@", "a")
    norm = norm.replace("5", "s")
    return norm

# Words attackers glue onto a brand name (ublsecure, secure-paypal, ...).
# A short brand (ubl/hbl/dhl/meta) only counts as "embedded" when it is a
# whole hyphen/underscore token or glued to one of these — otherwise plain
# English words containing the letters ("double", "public", "trouble",
# "metamask") false-positive as brand impersonation.
_BRAND_GLUE_WORDS = {
    "secure", "security", "verify", "verification", "alert", "alerts",
    "login", "signin", "support", "help", "bank", "banking", "online",
    "official", "account", "accounts", "update", "service", "services",
    "auth", "wallet", "pay", "payment", "pk", "com", "net", "my",
    "customer", "care", "center", "centre", "portal", "access",
}


def _brand_embedded(root_dom: str, brand: str) -> bool:
    """True when `brand` is genuinely embedded in a domain root label.

    Token-boundary matches always count (nayapay-verify, ubl-secure,
    paypa1-secure after lookalike normalization). Long brands (>=5 chars)
    also count when concatenated (paypalsecure). Short brands only count
    glued to an attacker-style word (ublsecure, secureubl), never as an
    incidental substring of an unrelated word (crypto-double, public).
    """
    if not root_dom or not brand:
        return False
    tokens = [t for t in re.split(r"[-_]+", root_dom) if t]
    for token in tokens:
        if token == brand or normalize_lookalike(token) == brand:
            return True
    normalized = normalize_lookalike(root_dom)
    if len(brand) >= 5:
        return brand in root_dom or brand in normalized
    for candidate in (root_dom, normalized):
        if candidate.startswith(brand) and candidate[len(brand):] in _BRAND_GLUE_WORDS:
            return True
        if candidate.endswith(brand) and candidate[:-len(brand)] in _BRAND_GLUE_WORDS:
            return True
    return False


def check_lookalike_domain(domain: str, enable_homoglyph_check: bool = True) -> dict:
    """Check if domain is a typosquatting / lookalike clone of a known brand."""
    if not domain:
        return None

    clean_dom = domain.lower().split(":")[0].strip()
    
    # Official brand domains are never typosquatting clones
    is_official, _ = is_official_brand_domain(clean_dom)
    if is_official:
        return None

    # Check homoglyphs first (user-toggleable in Settings)
    has_homo, decoded_dom, char_desc = (
        detect_homoglyphs(clean_dom) if enable_homoglyph_check else (False, clean_dom, ""))
    if has_homo:
        for brand, target_dom in KNOWN_BRANDS.items():
            if _brand_embedded(decoded_dom.split(".")[0], brand):
                return {
                    "detected": True,
                    "target_brand": brand.title(),
                    "target_domain": target_dom,
                    "spoofed_domain": clean_dom,
                    "reason": f"IDN/Punycode Homoglyph attack: Domain '{clean_dom}' mimics '{target_dom}' using visually identical characters ({char_desc})!"
                }

    root_dom = clean_dom.split(".")[0]
    normalized = normalize_lookalike(root_dom)

    # 1. Exact visual replacement match (e.g. arnazon -> amazon, paypai -> paypal)
    for brand, target_dom in KNOWN_BRANDS.items():
        if clean_dom == target_dom:
            continue
        
        target_root = target_dom.split(".")[0]
        
        if normalized == target_root:
            return {
                "detected": True,
                "target_brand": brand.title(),
                "target_domain": target_dom,
                "spoofed_domain": clean_dom,
                "reason": f"Typosquatting/Homoglyph clone targeting {brand.title()} (e.g. visual character swap 'rn' -> 'm' or 'I' -> 'l')"
            }

        # Edit-distance allowance scales with brand length and requires
        # the same first letter, so unrelated words (phase~chase,
        # double/public containing "ubl") don't match short brands.
        dist = levenshtein_distance(root_dom, target_root)
        max_dist = 1 if len(target_root) <= 5 else 2
        if (1 <= dist <= max_dist and len(root_dom) >= 4
                and abs(len(root_dom) - len(target_root)) <= max_dist
                and root_dom[:1] == target_root[:1]):
            return {
                "detected": True,
                "target_brand": brand.title(),
                "target_domain": target_dom,
                "spoofed_domain": clean_dom,
                "reason": f"Lookalike domain closely resembling legitimate brand {brand.title()} ({target_dom}) with distance {dist}"
            }

        if _brand_embedded(root_dom, brand) and not clean_dom.endswith("." + target_dom) and clean_dom != target_dom:
            return {
                "detected": True,
                "target_brand": brand.title(),
                "target_domain": target_dom,
                "spoofed_domain": clean_dom,
                "reason": f"Suspicious lookalike domain embedding official trademark '{brand}' in unauthorized host '{clean_dom}'"
            }

    return None

def analyze_headers(parsed_email, user_id=None, enable_homoglyph_check: bool = True) -> dict:
    """
    Step 2: Header & Sender Spoofing Check (Rule-Based Engine)
    Returns:
      - score: 0 to 100 technical risk
      - indicators: list of detected threat items
      - spoof_detected: bool
    """
    indicators = []
    technical_penalties = 0
    is_spoofed = False
    education_platform = False
    institution_brand = ""

    display_name = parsed_email.sender_display_name
    sender_addr = parsed_email.sender_address
    sender_domain = parsed_email.sender_domain
    reply_to_addr = parsed_email.reply_to_address
    reply_to_domain = parsed_email.reply_to_domain

    # 1. Check Reported Domains Database (Local & Global Blacklist)
    try:
        blacklisted = get_reported_domains(user_id=user_id)
        for b in blacklisted:
            b_domain = b["domain"].lower()
            if sender_domain and (sender_domain == b_domain or sender_domain.endswith("." + b_domain)):
                technical_penalties += 90
                is_spoofed = True
                indicators.append({
                    "type": "Blacklisted Domain",
                    "description": f"Sender domain '{sender_domain}' is actively flagged in Threat Intelligence Blacklist: {b['reason']}",
                    "severity": "Critical"
                })
            if reply_to_domain and (reply_to_domain == b_domain or reply_to_domain.endswith("." + b_domain)):
                technical_penalties += 90
                is_spoofed = True
                indicators.append({
                    "type": "Blacklisted Domain",
                    "description": f"Reply-To domain '{reply_to_domain}' is flagged in Threat Intelligence Blacklist: {b['reason']}",
                    "severity": "Critical"
                })
    except Exception:
        pass

    # 2. Display Name vs. Actual Email Mismatch Check
    is_official_sender, official_brand_name = is_official_brand_domain(sender_domain)

    if display_name:
        display_lower = display_name.lower()
        # Institution name via an established course platform (or the
        # institution's own domain) is legitimate partner marketing.
        # The same name from free webmail is impersonation; from an
        # unrelated domain it is a moderate, named mismatch — content
        # and link checks decide whether it is actually a scam.
        for edu_brand, edu_dom in EDUCATION_BRANDS.items():
            if edu_brand in display_lower:
                institution_brand = edu_brand
                if sender_domain == edu_dom or sender_domain.endswith("." + edu_dom):
                    indicators.append({
                        "type": "Authenticated Brand Identity",
                        "description": f"Verified official sender domain for {display_name} ({sender_domain}).",
                        "severity": "Safe"
                    })
                elif is_learning_platform_domain(sender_domain):
                    education_platform = True
                    indicators.append({
                        "type": "Course Platform Sender",
                        "description": f"'{display_name}' programme mail sent via established learning platform domain '{sender_domain}'. Universities commonly deliver and market programmes through platform partners, so the platform domain alone is not impersonation.",
                        "severity": "Safe"
                    })
                elif sender_domain in FREE_MAIL_PROVIDERS:
                    is_spoofed = True
                    technical_penalties += 60
                    indicators.append({
                        "type": "Sender Impersonation (Bahroop)",
                        "description": f"Display Name claims to be '{display_name}', but sender is using a free public webmail address ({sender_addr}) instead of {edu_dom}!",
                        "severity": "Critical"
                    })
                else:
                    technical_penalties += 35
                    indicators.append({
                        "type": "Institution Name / Sender Domain Mismatch",
                        "description": f"Display Name claims to be '{display_name}' ({edu_dom}), but the sending domain is '{sender_domain}', which is neither the institution nor a known course platform. Verify before trusting links or payment requests.",
                        "severity": "High"
                    })
                break
        for brand, official_dom in KNOWN_BRANDS.items():
            if brand in display_lower:
                is_legit, matched_brand = is_official_brand_domain(sender_domain)
                if is_legit and matched_brand == brand:
                    indicators.append({
                        "type": "Authenticated Brand Identity",
                        "description": f"Verified official sender domain for {brand.title()} ({sender_domain}). Matches display identity '{display_name}'.",
                        "severity": "Safe"
                    })
                    break
                
                if sender_domain != official_dom and not sender_domain.endswith("." + official_dom):
                    is_spoofed = True
                    technical_penalties += 75
                    if sender_domain in FREE_MAIL_PROVIDERS:
                        indicators.append({
                            "type": "Sender Impersonation (Bahroop)",
                            "description": f"Display Name claims to be '{display_name}', but sender is using a free public webmail address ({sender_addr}) instead of {official_dom}!",
                            "severity": "Critical"
                        })
                    else:
                        indicators.append({
                            "type": "Sender Impersonation (Bahroop)",
                            "description": f"Display Name claims to be '{display_name}', but the real sending address is {sender_addr} (expected official domain {official_dom})!",
                            "severity": "High"
                        })
                break

        authority_keywords = ["it support", "security team", "billing department", "account verification", "help desk", "ceo office", "admin team"]
        for kw in authority_keywords:
            if kw in display_lower and sender_domain in FREE_MAIL_PROVIDERS:
                technical_penalties += 60
                indicators.append({
                    "type": "Display Name Authority Spoofing",
                    "description": f"Sender display name implies official authority ('{display_name}') while originating from public free webmail '{sender_domain}'.",
                    "severity": "High"
                })
                break

    # 3. Reply-To Mismatch Check.
    # A different Reply-To domain alone is NOT proof of spoofing:
    # mailing/course platforms routinely send from a subdomain
    # (learn.mygreatlearning.com) and take replies on the parent or a
    # partner domain. Treating every difference as confirmed spoofing
    # pushed legitimate platform marketing to High Risk via the
    # override floor. Calibrate by relationship:
    #  - same registrable domain: normal, no signal;
    #  - replies rerouted to free webmail from an organisational
    #    sender: strong BEC-style signal;
    #  - unrelated domain: moderate named signal, no spoof override
    #    (lookalike/blacklisted Reply-To domains are caught below).
    if reply_to_addr and reply_to_domain and sender_domain:
        if registrable_domain(reply_to_domain) == registrable_domain(sender_domain):
            pass
        elif reply_to_domain in FREE_MAIL_PROVIDERS and sender_domain not in FREE_MAIL_PROVIDERS:
            technical_penalties += 45
            indicators.append({
                "type": "Reply-To Mismatch",
                "description": f"Reply redirection detected: Email sent from '{sender_addr}', but responses are rerouted to a free webmail address '{reply_to_addr}'. Legitimate organisations rarely take replies on public webmail.",
                "severity": "High",
                "weight": 30,
            })
        else:
            technical_penalties += 25
            indicators.append({
                "type": "Reply-To Domain Differs",
                "description": f"Replies go to '{reply_to_addr}', a different domain from the sender '{sender_addr}'. Mailing and course platforms often do this legitimately, so this alone is not proof of spoofing — but verify before sending money or credentials in a reply.",
                "severity": "Medium",
                "weight": 15,
            })

    # 4. Lookalike & Homoglyph Domains (Typosquatting Check)
    lookalike_info = check_lookalike_domain(sender_domain, enable_homoglyph_check=enable_homoglyph_check)
    if lookalike_info:
        technical_penalties += 85
        is_spoofed = True
        indicators.append({
            "type": "Lookalike Domain (Typosquatting)",
            "description": f"Typosquatting fraud: Sender domain '{sender_domain}' mimics legitimate brand {lookalike_info['target_brand']} ({lookalike_info['target_domain']}). {lookalike_info['reason']}",
            "severity": "Critical"
        })

    if reply_to_domain and reply_to_domain != sender_domain:
        rt_lookalike = check_lookalike_domain(reply_to_domain, enable_homoglyph_check=enable_homoglyph_check)
        if rt_lookalike:
            technical_penalties += 85
            is_spoofed = True
            indicators.append({
                "type": "Lookalike Reply-To Domain",
                "description": f"Reply-To domain '{reply_to_domain}' is a typosquatting imitation of {rt_lookalike['target_brand']}.",
                "severity": "Critical"
            })

    # 5. SPF / DKIM / DMARC Header Authentication Check
    raw_headers = parsed_email.headers
    auth_results = raw_headers.get("Authentication-Results", "") or raw_headers.get("authentication-results", "")
    received_spf = raw_headers.get("Received-SPF", "") or raw_headers.get("received-spf", "")
    dkim_sig = raw_headers.get("DKIM-Signature", "") or raw_headers.get("dkim-signature", "")

    # Missing authentication is reported as NOT PROVIDED — never as passed.
    spf_status = "NOT PROVIDED"
    dkim_status = "NOT PROVIDED"
    dmarc_status = "NOT PROVIDED"

    if auth_results or received_spf or dkim_sig:
        combined_auth = f"{auth_results} {received_spf}".lower()

        if "spf=pass" in combined_auth or "pass (google.com:" in combined_auth:
            spf_status = "PASS"
        elif "spf=fail" in combined_auth or "spf=softfail" in combined_auth or "fail (google.com:" in combined_auth:
            spf_status = "FAIL"
            technical_penalties += 45
            indicators.append({
                "type": "SPF Authentication Failure",
                "description": "SPF check failed: Sender IP server is NOT authorized to send emails on behalf of this domain.",
                "severity": "High"
            })
        elif "spf=neutral" in combined_auth or "spf=none" in combined_auth:
            spf_status = "NONE"

        if "dkim=pass" in combined_auth:
            dkim_status = "PASS"
        elif "dkim=fail" in combined_auth:
            dkim_status = "FAIL"
            technical_penalties += 45
            indicators.append({
                "type": "DKIM Cryptographic Failure",
                "description": "DKIM signature check failed: Digital cryptographic signature is invalid or email was altered in transit.",
                "severity": "High"
            })
        elif dkim_sig:
            dkim_status = "PRESENT"

        if "dmarc=pass" in combined_auth:
            dmarc_status = "PASS"
        elif "dmarc=fail" in combined_auth:
            dmarc_status = "FAIL"
            technical_penalties += 50
            indicators.append({
                "type": "DMARC Policy Failure",
                "description": "DMARC alignment check failed: Domain policy rejects this email due to spoofing or unauthenticated sender.",
                "severity": "Critical"
            })

    # Missing authentication is UNKNOWN, not failure. Snippet-only
    # scans (Outlook bodyPreview, pasted text) carry no auth headers
    # at all, and even full messages can arrive without results in
    # the supplied copy. It is named as a zero-weight informational
    # signal so the explanation stays honest, but it never adds
    # penalty points or pushes a verdict up by itself. Only an
    # actual FAIL result (above) is penalised.
    auth_failed = "FAIL" in (spf_status, dkim_status, dmarc_status)
    if not auth_failed:
        missing = [name for name, st in (("SPF", spf_status), ("DKIM", dkim_status), ("DMARC", dmarc_status))
                   if st in ("NOT PROVIDED", "NONE")]
        if len(missing) == 3:
            indicators.append({
                "rule_id": "RULE-AUTH-MISSING-19",
                "type": "Email Authentication Not Provided",
                "description": "No SPF, DKIM or DMARC result was provided for this message (common in snippet-only scans), so sender authentication is unknown — not failed. This alone does not make the email risky.",
                "severity": "Low",
                "weight": 0
            })

    # Trusted-sender allowlist (per-user). Blacklist/spoofing still wins, and a
    # failed authentication result cancels the trust.
    allowlist_match = None
    try:
        allowlist_match = find_allowlist_match(user_id, sender_addr, sender_domain)
    except Exception:
        allowlist_match = None
    is_allowlisted = bool(allowlist_match) and not auth_failed and not is_spoofed

    final_tech_score = min(100, technical_penalties)
    if (is_official_sender or is_allowlisted) and not is_spoofed and not auth_failed:
        final_tech_score = 0
    elif not indicators and (spf_status == "PASS" or dkim_status == "PASS"):
        final_tech_score = max(0, final_tech_score - 10)

    return {
        "score": final_tech_score,
        "indicators": indicators,
        "is_spoofed": is_spoofed,
        "education_platform": education_platform,
        "institution_brand": institution_brand,
        "is_official_brand": is_official_sender,
        "official_brand_name": official_brand_name,
        "is_allowlisted": is_allowlisted,
        "allowlist_entry": (allowlist_match or {}).get("entry") if is_allowlisted else None,
        "auth_failed": auth_failed,
        "auth_fail_count": sum(1 for s in (spf_status, dkim_status, dmarc_status) if s == "FAIL"),
        "spf_status": spf_status,
        "dkim_status": dkim_status,
        "dmarc_status": dmarc_status,
        "spf": {"status": spf_status},
        "dkim": {"status": dkim_status},
        "dmarc": {"status": dmarc_status},
    }
