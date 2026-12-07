from scanner.header_rules import analyze_headers
from scanner.link_checker import analyze_links_and_attachments
from scanner.ai_analyzer import analyze_with_gemini
from scanner.content_rules import analyze_content
from scanner.sanitization import create_safe_preview
from database import save_scan_result, mailbox_scan_uid, normalize_timestamp
import uuid as _uuid
from datetime import datetime as _datetime, timezone as _timezone

def calculate_verdict(final_score: float) -> tuple[str, str, str]:
    """
    Returns (verdict_label, category_color, status_badge)
    Green (Safe - 0-30)
    Yellow (Suspicious / Warning - 31-69)
    Red (High Risk / Phishing - 70-100)
    """
    if final_score <= 30.0:
        return "Safe", "green", "PASS / VERIFIED"
    elif final_score <= 69.0:
        return "Suspicious / Warning", "yellow", "WARNING / UNVERIFIED"
    else:
        return "High Risk / Phishing", "red", "CRITICAL THREAT / PHISHING"

def assign_rule_id_and_weight(ind: dict, idx: int) -> dict:
    """Ensures every indicator has an explicit Glass-Box Rule ID, severity badge, and risk weight."""
    ind_copy = dict(ind)
    itype = ind_copy.get("type", "").lower()
    _preset_weight = ind_copy.get("weight")

    if not ind_copy.get("rule_id"):
        # Order matters: "Reply-To Mismatch" must not fall into link-mismatch.
        if "ssrf" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-SSRF-01", 35
        elif "reply-to" in itype or "reply to" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-HDR-REPLYTO-14", 30
        elif "quishing" in itype or "qr" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-QUISHING-QR-06", 35
        elif "bec" in itype or "wire-transfer" in itype or "wire transfer" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-BEC-WIRE-18", 35
        elif "unresolved shortened" in itype or "shortened link" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-URL-SHORTENER-16", 20
        elif "unverified" in itype or "malformed link" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-LINK-UNVERIFIED-17", 10
        elif "hidden link" in itype or "link mismatch" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-LINK-MISMATCH-02", 30
        elif "safe browsing" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-GSB-INTEL-03", 35
        elif "blacklist" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-BLACKLIST-04", 30
        elif "raw ip" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-RAW-IP-05", 20
        elif "executable" in itype or "critical dangerous" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-ATTACH-CRITICAL-07", 35
        elif "archive" in itype or "macro" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-ATTACH-HIGH-08", 25
        elif "prompt injection" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-AI-INJECTION-09", 40
        elif "authentication not provided" in itype:
            # Unknown auth is informational only — zero weight.
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-AUTH-MISSING-19", 0
        elif "spf" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-AUTH-SPF-11", 20
        elif "dkim" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-AUTH-DKIM-12", 20
        elif "dmarc" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-AUTH-DMARC-13", 30
        elif "impersonation" in itype or "spoof" in itype or "lookalike" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-HDR-SPOOF-10", 35
        elif "tld" in itype:
            ind_copy["rule_id"], ind_copy["weight"] = "RULE-SUSP-TLD-15", 15
        else:
            ind_copy["rule_id"], ind_copy["weight"] = f"RULE-GENERIC-{idx+1:02d}", 15

    # A calibrated weight set by the producing rule wins over the
    # generic per-rule weight (e.g. Reply-To Domain Differs = 15,
    # free-webmail Reply-To Mismatch = 30).
    if _preset_weight is not None:
        ind_copy["weight"] = _preset_weight

    if not ind_copy.get("severity"):
        ind_copy["severity"] = "Medium"

    return ind_copy

def run_full_scan(parsed_email, user_id=None, save_to_db=True, preferences: dict = None) -> dict:
    """
    Executes the Complete Technical Workflow with Glass-Box Signals and Deterministic Override Lock.
    """
    prefs = preferences or {}
    # Step 2: Header & Sender Spoofing Check (Rule-Based Engine)
    header_results = analyze_headers(
        parsed_email, user_id=user_id,
        enable_homoglyph_check=prefs.get("enable_homoglyph_check", True) is not False)
    tech_score = float(header_results["score"])

    # Step 3: Link & Attachment Analysis (with Quishing & SSRF defense)
    link_results = analyze_links_and_attachments(
        parsed_email, user_id=user_id,
        enable_unshortener=prefs.get("enable_unshortener", True) is not False)
    link_score = float(link_results["score"])

    # Step 4: Gemini AI Threat & Intent Analysis (NLP Layer) with Sender & Brand Context
    sender_context = {
        "sender_address": parsed_email.sender_address,
        "sender_display_name": parsed_email.sender_display_name,
        "sender_domain": parsed_email.sender_domain,
        "is_official_brand": header_results.get("is_official_brand", False),
        "is_spoofed": header_results.get("is_spoofed", False),
        "official_brand_name": header_results.get("official_brand_name", ""),
        "spf_status": header_results.get("spf_status", "None"),
        "dkim_status": header_results.get("dkim_status", "None"),
        "link_domains": [l.get("domain") for l in link_results.get("links", []) if l.get("domain")]
    }
    ai_results = analyze_with_gemini(parsed_email.subject, parsed_email.body_text, sender_context)
    ai_score = float(ai_results.get("ai_risk_score", 0.0))

    # Deterministic content signals (QR-payment language, BEC wire requests).
    content_results = analyze_content(parsed_email.subject, parsed_email.body_text, parsed_email.attachments)
    if content_results["score"] > ai_score:
        ai_score = float(content_results["score"])
    ai_results["content_signals"] = {
        "qr_language_detected": content_results["qr_language_detected"],
        "bec_language_detected": content_results["bec_language_detected"],
        "quishing_suspected": content_results["quishing_suspected"],
        "credential_request_detected": content_results.get("credential_request_detected", False),
        "crypto_giveaway_detected": content_results.get("crypto_giveaway_detected", False),
        "bank_details_change_detected": content_results.get("bank_details_change_detected", False),
        "gift_card_codes_detected": content_results.get("gift_card_codes_detected", False),
    }

    # Align AI intent vectors with deterministic rule findings so the verdict
    # never shows e.g. "Authority Spoofing 0%" next to an impersonation finding.
    if header_results.get("is_spoofed") and float(ai_results.get("authority_score") or 0) < 50:
        ai_results["authority_score"] = 75
        ai_results["authority_analysis"] = "Rule engine confirmed sender impersonation/spoofing."

    is_official_brand = header_results.get("is_official_brand", False)
    is_allowlisted = header_results.get("is_allowlisted", False)
    trusted_sender = bool(is_official_brand or is_allowlisted)

    # Collect indicators early: the score is computed from them transparently.
    raw_indicators = list(header_results.get("indicators", [])) + list(link_results.get("indicators", []))
    raw_indicators.extend(content_results["indicators"])
    if ai_results.get("prompt_injection_detected"):
        raw_indicators.append({
            "rule_id": "RULE-AI-INJECTION-09",
            "type": "Indirect Prompt Injection Attack",
            "description": "Adversarial command injection detected in email content attempting to subvert AI safety rules.",
            "severity": "Critical",
            "weight": 40
        })
    # Safe-severity notes (authenticated brand identity) are not threats.
    all_indicators = [assign_rule_id_and_weight(ind, i) for i, ind in enumerate(raw_indicators)
                      if ind.get("severity") != "Safe"]
    # User-disabled detection rules (Settings toggles) do not contribute
    # indicators or signal score.
    _disabled = {str(r) for r in (prefs.get("disabled_rules") or [])}
    if _disabled:
        all_indicators = [ind for ind in all_indicators
                          if not any(ind.get("rule_id", "").startswith(d) for d in _disabled)]

    # Step 5: Transparent score = max(weighted dimensions, signal score,
    # graduated override floor). No fixed score: different evidence gives
    # different results, and every component is returned in score_breakdown.
    weighted_score = (tech_score * 0.40) + (link_score * 0.30) + (ai_score * 0.30)

    def _signal_group(ind):
        rid = ind.get("rule_id", "")
        if rid.startswith("RULE-AUTH"):
            return "auth"
        if rid in ("RULE-HDR-SPOOF-10",):
            return "spoof"
        if rid == "RULE-HDR-REPLYTO-14":
            return "reply_to"
        if rid.startswith("RULE-QUISHING"):
            return "quishing"
        if rid.startswith("RULE-BEC"):
            return "bec"
        if rid.startswith("RULE-ATTACH"):
            return "attachment"
        if rid.startswith("RULE-BLACKLIST"):
            return "blacklist"
        if rid == "RULE-AI-INJECTION-09":
            return "injection"
        if rid.startswith("RULE-CRED"):
            return "credential"
        if rid.startswith("RULE-CRYPTO"):
            return "crypto"
        return "link"

    group_weights = {}
    for ind in all_indicators:
        group = _signal_group(ind)
        group_weights[group] = max(group_weights.get(group, 0), int(ind.get("weight") or 0))
    signal_score = min(95.0, round(0.6 * sum(group_weights.values()), 1))

    # Confirmed-critical categories raise a graduated floor (AI can never
    # downgrade them), scaled by how many independent categories fired.
    override_categories = []
    if header_results.get("is_spoofed"):
        override_categories.append("Sender spoofing / impersonation")
    if link_results.get("malicious_links_found"):
        override_categories.append("Malicious link (hidden mismatch, blacklist, Safe Browsing or SSRF target)")
    if link_results.get("dangerous_attachments_found"):
        override_categories.append("Dangerous attachment")
    if link_results.get("quishing_detected"):
        override_categories.append("Decoded QR code in image attachment")
    if ai_results.get("prompt_injection_detected"):
        override_categories.append("Prompt injection")
    if content_results.get("credential_request_detected"):
        override_categories.append("Credential request by email")
    if content_results.get("crypto_giveaway_detected"):
        override_categories.append("Crypto giveaway/doubling scam")
    if content_results.get("gift_card_codes_detected"):
        override_categories.append("Gift card code request")
    if header_results.get("dmarc_status") == "FAIL" or header_results.get("auth_fail_count", 0) >= 2:
        override_categories.append("Email authentication failure (SPF/DKIM/DMARC)")
    override_applied = bool(override_categories)
    override_reasons = list(override_categories)
    override_floor = 0.0
    if override_applied:
        override_floor = min(95.0, 68.0 + 4.0 * len(override_categories) + weighted_score * 0.10)

    bec_floor = 55.0 if (content_results.get("bec_language_detected")
                         and content_results.get("score", 0) >= 70) else 0.0
    raw_final_score = round(min(100.0, max(weighted_score, signal_score, override_floor, bec_floor)), 1)

    # Trust credit: authenticated brand / user-allowlisted sender with no
    # confirmed malicious payload scores low. A malicious link, dangerous
    # attachment or prompt injection cancels the trust.
    hard_threat = bool(
        link_results.get("malicious_links_found")
        or link_results.get("dangerous_attachments_found")
        or link_results.get("quishing_detected")
        or ai_results.get("prompt_injection_detected")
        # A compromised trusted mailbox asking for credentials/crypto/gift
        # cards must not be capped to Safe by trust credit.
        or content_results.get("credential_request_detected")
        or content_results.get("crypto_giveaway_detected")
        or content_results.get("gift_card_codes_detected")
        or content_results.get("bank_details_change_detected")
    )
    trust_applied = bool(trusted_sender and not header_results.get("is_spoofed")
                         and not header_results.get("auth_failed") and not hard_threat)
    final_risk_score = raw_final_score
    if trust_applied:
        final_risk_score = round(min(12.0, raw_final_score), 1)
        override_applied = False
        override_reasons = []

    score_breakdown = {
        "weighted_score": round(weighted_score, 1),
        "signal_score": signal_score,
        "signal_groups": group_weights,
        "override_floor": round(override_floor, 1),
        "override_categories": override_categories,
        "trust_credit_applied": trust_applied,
        "formula": "max(weighted 40/30/30, 0.6 x grouped signal weights, graduated critical floor)",
    }

    # Consistency guarantee: a Suspicious/High Risk verdict must name
    # its signals. Scores can come from a dimension whose indicator
    # was filtered (user-disabled rule) or from AI intent alone;
    # never render "75% High Risk" next to "no suspicious indicators".
    _strong = [i for i in all_indicators
               if i.get("severity") in ("Critical", "High", "Medium")]
    if final_risk_score >= 70 and not _strong:
        _reason = (override_reasons[0] if override_reasons else
                   "AI threat-intent analysis" if ai_score >= tech_score and ai_score >= link_score else
                   "header/sender analysis" if tech_score >= link_score else
                   "link/attachment analysis")
        all_indicators.append({
            "rule_id": "RULE-CONSISTENCY-20",
            "type": "High Risk Verdict Basis",
            "description": f"This verdict is driven by {_reason} (Header Auth {tech_score:.0f}/100, Links & Files {link_score:.0f}/100, AI Threat Intent {ai_score:.0f}/100). Treat the message as high risk and do not click links, reply with credentials, or send payment.",
            "severity": "High",
            "weight": 0,
        })
    elif final_risk_score >= 31 and not all_indicators:
        all_indicators.append({
            "rule_id": "RULE-CONSISTENCY-20",
            "type": "Suspicious Verdict Basis",
            "description": f"This verdict is driven by the combined analysis (Header Auth {tech_score:.0f}/100, Links & Files {link_score:.0f}/100, AI Threat Intent {ai_score:.0f}/100) rather than one named rule. Verify the sender before acting.",
            "severity": "Medium",
            "weight": 0,
        })

    verdict_label, verdict_color, verdict_badge = calculate_verdict(final_risk_score)
    if is_official_brand and verdict_label == "Safe":
        verdict_badge = "AUTHENTIC / VERIFIED BRAND"
    elif is_allowlisted and verdict_label == "Safe":
        verdict_badge = "TRUSTED SENDER (ALLOWLIST)"

    # Prepare bullet points depending on verdict (Safe vs Threat)
    if verdict_label == "Safe":
        brand_title = header_results.get("official_brand_name", "").title()
        findings_heading = "SECURITY VERIFICATION FINDINGS (SAFE & AUTHENTIC)"
        findings_points = []
        if is_allowlisted:
            findings_points.append(f"Trusted Sender: '{header_results.get('allowlist_entry')}' is on your personal allowlist.")
        if is_official_brand:
            findings_points.append(f"Verified Authentic Sender: Originates from legitimate {brand_title} registered infrastructure ({parsed_email.sender_domain}).")
        elif header_results.get("education_platform"):
            findings_points.append(f"Course Platform Sender: Institution programme mail via established learning platform ({parsed_email.sender_domain}); platform delivery alone is not impersonation, and no credential/payment request was detected.")
        elif header_results.get("spf_status") == "PASS" or header_results.get("dkim_status") == "PASS":
            findings_points.append(f"Sender Domain: {parsed_email.sender_domain or 'standard address'} passed email authentication checks.")
        else:
            findings_points.append(f"Sender Domain: No spoofing signals detected for {parsed_email.sender_domain or 'this sender'} (email authentication was not provided, so origin is not independently verified).")

        if header_results.get("spf_status") == "PASS":
            findings_points.append("Cryptographic Verification: SPF server authorization passed.")
        if header_results.get("dkim_status") == "PASS":
            findings_points.append("Cryptographic Verification: DKIM digital signature validated.")

        _link_statuses = {l.get("status") for l in link_results.get("links", [])}
        if not link_results.get("links"):
            findings_points.append("Link Integrity: This email contains no hyperlinks.")
        elif _link_statuses <= {"clean", "non_web"}:
            findings_points.append("Link Integrity: No deceptive, shortened, or unverified hyperlinks were detected.")
        else:
            findings_points.append("Link Integrity: Some links could not be fully verified — see the inspected links list before clicking.")
        if parsed_email.attachments and not link_results.get("dangerous_attachments_found"):
            findings_points.append("Payload Security: Attachments were inspected and none matched dangerous executable/macro/HTML patterns.")
        elif not parsed_email.attachments:
            findings_points.append("Payload Security: This email has no attachments.")
        findings_points.append(f"Linguistic Assessment: Genuine service communication ({ai_results.get('summary_verdict', 'Normal non-coercive intent')}).")
        why_not_click_points = findings_points
    else:
        findings_heading = "WHY YOU SHOULD NOT CLICK ON THIS EMAIL (CRITICAL WARNINGS)"
        why_not_click_points = []
        for ind in all_indicators:
            if ind.get("severity") in ["Critical", "High", "Medium"]:
                desc = ind.get("description", "")
                if desc and desc not in why_not_click_points:
                    why_not_click_points.append(desc)
        
        for pt in ai_results.get("key_warning_points", []):
            if pt and pt not in why_not_click_points:
                why_not_click_points.append(pt)

        if not why_not_click_points:
            why_not_click_points.append("Sender origin or message contents could not be authenticated.")
        findings_points = why_not_click_points

    # Generate Defanged & Sanitized Safe Preview (Zero-Body-Storage in database)
    safe_preview = create_safe_preview(parsed_email)

    # Truthful action: mailbox access is read-only, so mail is flagged,
    # never moved/quarantined by ShieldMail.
    if is_allowlisted and verdict_label == "Safe":
        action = "Allowed (trusted sender allowlist)"
    elif final_risk_score >= 70:
        action = ("Flagged high risk (not moved — read-only mailbox)"
                  if prefs.get("auto_flag", True) is not False
                  else "High risk detected (auto-flag off in Settings — not flagged)")
    elif final_risk_score >= 31:
        action = "Flagged for review"
    else:
        action = "Allowed"

    # Stable identity for this scan across ephemeral serverless instances:
    # numeric DB ids collide between instances, scan_uid does not. The
    # browser keeps a metadata-only copy keyed by this uid and de-duplicates
    # against the server row when the database is durable.
    external_message_id = str(getattr(parsed_email, "external_message_id", "") or "").strip()
    if parsed_email.input_type == "mailbox_sync" and external_message_id:
        # Same email re-synced/re-scanned on any instance = same scan.
        scan_uid = mailbox_scan_uid(user_id, external_message_id)
    else:
        scan_uid = str(_uuid.uuid4())
    scan_date = _datetime.now(_timezone.utc).isoformat().replace("+00:00", "Z")

    # Save to Database (Zero Body Storage - only metadata!)
    scan_id = None
    if save_to_db:
        scan_id = save_scan_result(
            sender=parsed_email.sender_address or parsed_email.sender_display_name or "Unknown Sender",
            subject=parsed_email.subject or "No Subject",
            risk_score=final_risk_score,
            verdict=verdict_label,
            input_type=parsed_email.input_type,
            technical_score=tech_score,
            link_score=link_score,
            ai_score=ai_score,
            indicators=all_indicators,
            override_applied=override_applied,
            user_id=user_id,
            ai_summary=ai_results.get("summary_verdict"),
            ai_analysis=ai_results,
            action=action,
            scan_uid=scan_uid,
            external_message_id=external_message_id or None,
            message_id=getattr(parsed_email, "message_id", "") or None,
            message_date=getattr(parsed_email, "date", "") or None,
            scan_date=scan_date,
            spf_status=header_results.get("spf_status"),
            dkim_status=header_results.get("dkim_status"),
            dmarc_status=header_results.get("dmarc_status")
        )

    _sender_display = (
        f"{parsed_email.sender_display_name} <{parsed_email.sender_address}>"
        if parsed_email.sender_display_name and parsed_email.sender_address
        else (parsed_email.sender_address or parsed_email.sender_display_name or "Unknown Sender"))
    return {
        "scan_id": scan_id,
        "scan_uid": scan_uid,
        "scan_date": scan_date,
        "external_message_id": external_message_id or None,
        "message_id": getattr(parsed_email, "message_id", "") or None,
        "message_date": normalize_timestamp(getattr(parsed_email, "date", "")),
        "input_type": parsed_email.input_type,
        "threat_count": len(all_indicators),
        "sender": _sender_display,
        "subject": parsed_email.subject or "(No Subject)",
        "final_risk_score": final_risk_score,
        "raw_weighted_score": raw_final_score,
        "technical_score": tech_score,
        "link_score": link_score,
        "ai_score": ai_score,
        "verdict": verdict_label,
        "verdict_color": verdict_color,
        "verdict_badge": verdict_badge,
        "override_applied": override_applied,
        "override_reasons": override_reasons,
        "score_breakdown": score_breakdown,
        "content_analysis": content_results,
        "action": action,
        "is_allowlisted": is_allowlisted,
        "scores": {
            "technical": tech_score,
            "technical_weight": "40%",
            "link_attachment": link_score,
            "link_weight": "30%",
            "ai_intent": ai_score,
            "ai_weight": "30%"
        },
        "links": link_results.get("links", []),
        "attachments": link_results.get("attachments", []),
        "ai_summary": ai_results.get("summary_verdict") or findings_heading,
        "key_warnings": ai_results.get("key_warning_points", []) or findings_points,
        "spf_status": header_results.get("spf_status", "NOT PROVIDED"),
        "dkim_status": header_results.get("dkim_status", "NOT PROVIDED"),
        "dmarc_status": header_results.get("dmarc_status", "NOT PROVIDED"),
        "header_analysis": header_results,
        "link_analysis": link_results,
        "ai_analysis": ai_results,
        "indicators": all_indicators,
        "why_not_click_points": why_not_click_points,
        "findings_heading": findings_heading,
        "findings_points": findings_points,
        "safe_preview": safe_preview,
        "clean_preview": safe_preview,
        "email_metadata": {
            "sender_display_name": parsed_email.sender_display_name,
            "sender_address": parsed_email.sender_address,
            "sender_domain": parsed_email.sender_domain,
            "reply_to": parsed_email.reply_to_address,
            "subject": parsed_email.subject,
            "date": parsed_email.date,
            "attachments_count": len(parsed_email.attachments),
            "links_count": len(parsed_email.urls),
            "input_type": parsed_email.input_type
        }
    }
