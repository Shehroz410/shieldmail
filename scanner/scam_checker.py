"""
Universal Scam Checker for WhatsApp / SMS / link / phone-number inputs.

The common user in Pakistan rarely opens email; scams arrive as WhatsApp
and SMS messages impersonating mobile wallets (JazzCash, EasyPaisa,
NayaPay, SadaPay), banks, BISP/Ehsaas, couriers, employers and family.
This module gives a deterministic, explainable verdict in plain English
and Roman Urdu, reusing the existing content rules and link checker.

No external phone-number lookup is performed and a number is never
claimed to be verified safe from format alone.
"""
import re
import uuid as _uuid
from datetime import datetime, timezone

from scanner.content_rules import analyze_content
from scanner.link_checker import analyze_links_and_attachments, extract_domain_from_url
from scanner.header_rules import is_official_brand_domain, check_lookalike_domain
from scanner.parser import ParsedEmail, extract_urls_from_text

# (rule_id, type_en, type_ur, severity, weight, regex, desc_en, desc_ur)
_PATTERNS = [
    ("RULE-PK-OTP-30", "OTP / PIN Request", "OTP / PIN maanga gaya hai", "Critical", 50,
     r"\b(otp|one[- ]?time (password|code)|pin code|mpin|verification code)\b[^.]{0,60}\b(bata|batao|bhej|send|share|enter|likh|darj|confirm)\w*\b"
     r"|\b(bata|batao|bhej|send|share|enter|likh|darj)\w*\b[^.]{0,60}\b(otp|one[- ]?time (password|code)|pin code|mpin|verification code)\b"
     r"|\bapna (otp|pin|mpin|code)\b[^.]{0,40}\b(bata|bhej|share|enter)\w*\b",
     "The message asks for an OTP/PIN code. No bank or wallet company ever asks for this — sharing it gives the scammer full access to your account.",
     "Message mein OTP/PIN code maanga gaya hai. Koi bank ya wallet company ye kabhi nahi maangti — ye bata diya to scammer ko aap ke account ka pura access mil jayega."),
    ("RULE-PK-WALLET-31", "Mobile Wallet Impersonation", "Mobile wallet ki nakal", "High", 40,
     r"\b(jazz\s?cash|easy\s?paisa|naya\s?pay|sada\s?pay|upaisa|nayatel)\b[^.]{0,90}\b(block|band|verify|verification|tasdeeq|update|upgrade|expire|khatam|limit|account)\w*\b"
     r"|\b(block|band|verify|tasdeeq)\w*\b[^.]{0,90}\b(jazz\s?cash|easy\s?paisa|naya\s?pay|sada\s?pay|upaisa)\b",
     "The message uses a mobile-wallet name (JazzCash/EasyPaisa/NayaPay/SadaPay) with a block/verify threat. Real companies do not verify accounts through WhatsApp/SMS links.",
     "Message mein mobile wallet (JazzCash/EasyPaisa/NayaPay/SadaPay) ka naam le kar block/verify ki dhamki di gayi hai. Asal companies WhatsApp/SMS link se account verify nahi kartin."),
    ("RULE-PK-BANKBLOCK-32", "Bank Account Blocked / Verify Threat", "Bank account band honay ki dhamki", "High", 40,
     r"\b(account|khata|atm|card|debit card)\b[^.]{0,70}\b(block|band|suspend|freeze|deactivat|expire|verify|tasdeeq|update)\w*\b"
     r"|\b(apka|aapka|your)\b[^.]{0,40}\b(account|khata)\b[^.]{0,50}\b(band|block)\b",
     "The message threatens that your bank account/card will be blocked unless you verify. This pressure tactic is a classic bank-impersonation scam.",
     "Message mein dhamki hai ke bank account/card band ho jayega agar verify na kiya. Ye dabao wala tareeqa bank ki nakal walay scam ki pehchan hai."),
    ("RULE-PK-PRIZE-33", "Prize / Lottery / BISP Scam", "Inaam / lottery / BISP scam", "High", 45,
     r"\b(mubarak|congratulations|inaam|prize|lottery|lucky draw|jeet|won|winner)\b[^.]{0,90}\b(rs\.?|rupees|rupay|lakh|crore|hazaar|hazara|iphone|car|bike)\b"
     r"|\b(bisp|ehsaas|benazir|wazifa|8171)\b[^.]{0,90}\b(rs\.?|rupees|rupay|payment|raqam|mil|eligible|register|fee)\w*\b"
     r"|\b(jeo|geo|ary|hum tv|ptv)\b[^.]{0,60}\b(inaam|prize|jeet|winner)\b",
     "The message claims you won a prize/lottery or government (BISP/Ehsaas) money. Real prize and BISP payments never ask for a fee or OTP first.",
     "Message kehta hai aap inaam/lottery ya BISP/Ehsaas ki raqam jeet gaye hain. Asal inaam aur BISP payment se pehle kabhi fee ya OTP nahi maanga jata."),
    ("RULE-PK-PARCEL-34", "Parcel / Customs Fee Scam", "Parcel / customs fee scam", "High", 40,
     r"\b(parcel|package|courier|delivery|customs|post office|tcs|leopards|trax)\b[^.]{0,90}\b(fee|charges|payment|ada|pay|pending|ruka|held|release|address confirm)\w*\b"
     r"|\b(apka|aapka|your)\s+(parcel|package)\b[^.]{0,70}\b(ruka|pending|held|fee|charges)\b",
     "The message says a parcel is held and asks for a fee or address confirmation through a link. Courier companies do not collect customs fees through random WhatsApp links.",
     "Message kehta hai parcel ruka hua hai aur fee ya address confirm karne ko kehta hai. Courier companies random WhatsApp link se customs fee nahi letin."),
    ("RULE-PK-JOB-35", "Fake Job / Task Earning Scam", "Naqli nokri / task earning scam", "High", 40,
     r"\b(ghar bethay|ghar baithe|online (job|kaam|earning|kamai)|part[- ]?time job|task (complete|karo|karain)|daily (earning|kamai|income)|rozana (kamai|earning))\b"
     r"|\b(job|nokri|naukri)\b[^.]{0,70}\b(registration fee|security fee|deposit|training fee)\b"
     r"|\b(like|subscribe|review)\b[^.]{0,50}\b(task|earning|paise|paisay|commission)\b",
     "The message offers easy online earning / a job but this pattern (tasks, registration or security fee) is a well-known fake-job scam in Pakistan.",
     "Message asaan online kamai ya nokri ka lalach deta hai, lekin task/registration fee wala ye tareeqa Pakistan mein mashhoor naqli nokri scam hai."),
    ("RULE-PK-INVEST-36", "Investment Doubling Scam", "Investment double karne ka scam", "Critical", 50,
     r"\b(invest|investment|sarmaya)\w*\b[^.]{0,80}\b(double|triple|dugna|munafa|profit|return|guaranteed)\b"
     r"|\b(rs\.?|rupees|rupay)\s*[\d,]+\b[^.]{0,60}\b(double|dugna)\b"
     r"|\b(double|dugna)\b[^.]{0,50}\b(paise|paisay|raqam|money|investment)\b",
     "The message promises to double your money or guaranteed investment profit. No legitimate investment guarantees doubling — money sent is usually lost.",
     "Message paisay double karne ya guaranteed munafay ka wada karta hai. Koi asal investment double ki guarantee nahi deti — bheji hui raqam aam tor par doob jati hai."),
    ("RULE-PK-FAMILY-37", "Family Emergency Money Request", "Ghar walon ke naam par paisay maangna", "High", 45,
     r"\b(ami|ammi|abu|abbu|bhai|behan|beta|beti|mama|papa|mother|father)\b[^.]{0,80}\b(mushkil|pareshani|emergency|hospital|accident|police|thana|girftar|phas)\w*\b[^.]{0,80}\b(paise|paisay|raqam|bhej|send|transfer)\w*\b"
     r"|\b(mein|main|i am)\b[^.]{0,50}\b(mushkil|pareshani|emergency)\b[^.]{0,80}\b(paise|paisay|raqam|bhej|send)\w*\b"
     r"|\b(ye|yeh|this is)\s+(mera|meri|my)\s+(naya|new)\s+(number|num)\b[^.]{0,80}\b(paise|paisay|bhej|send)\w*\b",
     "The message claims a family member is in trouble and urgently needs money, often from a new number. Always call the family member on their known number before sending anything.",
     "Message kehta hai ghar ka koi fard mushkil mein hai aur foran paisay chahiye, aksar naye number se. Paisay bhejne se pehle hamesha un ke puranay maloom number par call kar ke tasdeeq karain."),
    ("RULE-PK-SIM-38", "SIM Re-verification Scam", "SIM dobara verify karne ka scam", "High", 40,
     r"\b(sim|number|mobile)\b[^.]{0,70}\b(re[- ]?verif|dobara (verify|tasdeeq)|biometric|pta|band ho|block ho|deactivat)\w*\b"
     r"|\b(pta|pakistan telecommunication)\b[^.]{0,80}\b(sim|verify|tasdeeq|band|block)\w*\b",
     "The message threatens SIM blocking or asks for SIM re-verification/biometrics through a link. PTA and mobile companies do not re-verify SIMs through WhatsApp links.",
     "Message SIM band honay ki dhamki deta hai ya link se dobara tasdeeq maangta hai. PTA aur mobile companies WhatsApp link se SIM dobara verify nahi kartin."),
    ("RULE-PK-BILL-39", "Electricity Bill Disconnection Scam", "Bijli bill / connection katne ka scam", "High", 40,
     r"\b(bijli|electricity|wapda|lesco|iesco|hesco|kelectric|k-electric|meter)\b[^.]{0,90}\b(bill|connection (kat|cut|band)|disconnect|ada|pay|due|baqaya)\w*\b"
     r"|\b(connection|bijli)\b[^.]{0,50}\b(kat jayega|kat jaye ga|disconnect ho|band ho)\b",
     "The message threatens electricity disconnection over a bill and pushes payment through a link/number. Pay bills only through your bank app or official channels using the reference number on the paper bill.",
     "Message bijli ka connection katne ki dhamki de kar link/number se bill bharne ko kehta hai. Bill sirf bank app ya asal bill par diye gaye reference number se ada karain."),
    ("RULE-PK-URGENCY-40", "Urgency / Fear Pressure", "Jaldi aur dar ka dabao", "Medium", 20,
     r"\b(foran|fauran|abhi|jaldi|aaj hi|today itself|immediately|urgent|last chance|akhri mauqa|warna|otherwise)\b[^.]{0,60}\b(band|block|khatam|expire|kat|action|karwai|legal)\w*\b"
     r"|\b(24 ghant|24 hour|2 ghant|do ghant)\w*\b[^.]{0,50}\b(andar|within|band|block)\b",
     "The message creates urgency and fear (act now or else) so you do not stop to verify. Real organisations give you time and official channels.",
     "Message jaldi aur dar paida karta hai (abhi karo warna nuqsan hoga) taake aap tasdeeq na kar sakain. Asal idaray waqt aur official tareeqa dete hain."),
    ("RULE-PK-FEE-41", "Advance Fee Request", "Pehle fee maangna", "High", 40,
     r"\b(processing fee|registration fee|security fee|advance fee|pehle fee|fee (bhej|ada|jama)|charges (bhej|ada))\b"
     r"|\b(fee|charges)\b[^.]{0,50}\b(rs\.?|rupees|rupay)\s*[\d,]+\b[^.]{0,60}\b(bhej|ada|jama|pay)\w*\b",
     "The message asks for an advance/processing fee before releasing money, a prize, a job or a parcel. Legitimate organisations deduct fees officially; they do not collect them on WhatsApp.",
     "Message paisay, inaam, nokri ya parcel se pehle advance/processing fee maangta hai. Asal idaray fee official tareeqay se kaat-te hain, WhatsApp par nahi mangwate."),
]

_NEGATION = re.compile(
    r"\b(never share|do not share|don't share|kabhi (share|na batayen|mat batayen)|share na karain|share na karein|"
    r"hum kabhi nahi maangte|we will never ask|never ask for your)\b", re.IGNORECASE)

# Legit transaction confirmations: money received/paid, balance, no action
# link and no credential request. These must stay Safe.
_LEGIT_TXN = re.compile(
    r"\b(received|wasool|mil gaye|credit(ed)?|debit(ed)?|paid|ada kar diya|bhej diye|transfer successful|"
    r"transaction (successful|complete)|balance is|baqaya balance)\b", re.IGNORECASE)
_ACTION_DEMAND = re.compile(
    r"\b(click|tap|link par|verify karain|verify karein|confirm karain|otp|pin|password|fee bhej|"
    r"abhi (call|bhej)|foran (call|bhej|verify))\w*\b", re.IGNORECASE)

_PHONE_RE = re.compile(r"^\+?[\d\s\-()]{4,18}$")
_URL_ONLY_RE = re.compile(r"^(https?://|www\.|bit\.ly/|tinyurl\.com/|t\.co/)\S+$", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(
    r"\b((?:[a-z0-9-]+\.)+(?:com|pk|net|org|xyz|top|buzz|click|online|site|live|support|info|co)"
    r"(?:/[^\s]*)?)\b", re.IGNORECASE)

VERDICTS = {
    "Safe": ("Safe", "Mehfooz lagta hai"),
    "Suspicious / Warning": ("Suspicious / Warning", "Mashkook hai — ehtiyaat karain"),
    "High Risk / Phishing": ("High Risk / Scam", "Zyada khatra — ye scam lagta hai"),
}


def _verdict(score):
    if score <= 30:
        return "Safe"
    if score <= 69:
        return "Suspicious / Warning"
    return "High Risk / Phishing"


def _actions(verdict, categories):
    if verdict == "Safe":
        en = ["No strong scam signs found, but stay alert.",
              "Never share OTP/PIN/password with anyone, even if they claim to be from a bank.",
              "For money matters, always use the official app or the number on your card."]
        ur = ["Koi mazboot scam nishani nahi mili, phir bhi hoshiyar rahain.",
              "OTP/PIN/password kabhi kisi ko na batayen, chahe wo bank se honay ka dawa kare.",
              "Paiso ke mamlay mein hamesha official app ya card par diya gaya number istemal karain."]
    elif verdict == "Suspicious / Warning":
        en = ["Do not click any link and do not reply yet.",
              "Verify through the official app or the helpline number on your card/bill — not the number in this message.",
              "Ask a family member to look at it before sending any money."]
        ur = ["Abhi koi link na kholain aur jawab na dain.",
              "Official app ya card/bill par diye gaye helpline number se tasdeeq karain — is message walay number se nahi.",
              "Paisay bhejne se pehle ghar ke kisi fard ko dikha kar mashwara karain."]
    else:
        en = ["Do NOT click the link, do NOT share OTP/PIN, and do NOT send money.",
              "Block and report this number in WhatsApp/SMS.",
              "Warn your family using the copy-warning button below.",
              "If you already sent money or shared a code, call your bank/wallet helpline immediately and ask to freeze the account."]
        ur = ["Link bilkul na kholain, OTP/PIN na batayen, aur paisay bilkul na bhejain.",
              "Is number ko WhatsApp/SMS mein block aur report karain.",
              "Neeche walay button se warning copy kar ke ghar walon ko bhejain.",
              "Agar paisay bhej diye hain ya code bata diya hai to foran bank/wallet helpline par call kar ke account freeze karwayen."]
    if "family" in categories:
        en.insert(0, "Call your family member on their known old number first — do not trust the new number.")
        ur.insert(0, "Pehle ghar walay ko un ke puranay maloom number par call karain — naye number par bharosa na karain.")
    return en, ur


def _phone_analysis(text):
    digits = re.sub(r"\D", "", text)
    indicators = []
    score = 35
    normalized = digits
    if normalized.startswith("92") and len(normalized) == 12:
        normalized = "0" + normalized[2:]
    if re.fullmatch(r"03\d{9}", normalized):
        kind_en, kind_ur = "a Pakistani mobile number format", "Pakistani mobile number jaisa format"
        score = 35
    elif normalized.startswith("0900"):
        kind_en, kind_ur = "a premium-rate style number", "premium-rate jaisa number"
        score = 60
    elif re.fullmatch(r"0\d{9,10}", normalized):
        kind_en, kind_ur = "a Pakistani landline-style format", "Pakistani landline jaisa format"
        score = 40
    elif len(digits) in (4, 5):
        kind_en, kind_ur = "a short code", "short code"
        score = 35
    elif digits.startswith("0900") or digits.startswith("900"):
        kind_en, kind_ur = "a premium-rate style number", "premium-rate jaisa number"
        score = 60
    elif len(digits) < 7 or len(digits) > 15:
        kind_en, kind_ur = "an invalid-length number", "ghalat lambai wala number"
        score = 55
    else:
        kind_en, kind_ur = "a non-Pakistani / unknown format number", "ghair-Pakistani / namaloom format wala number"
        score = 45
    if len(set(digits)) <= 2 and len(digits) >= 7:
        score = max(score, 55)
    indicators.append({
        "rule_id": "RULE-PK-PHONE-42", "type": "Phone Number Cannot Be Verified",
        "type_ur": "Number ki tasdeeq nahi ho sakti",
        "description": f"This looks like {kind_en}, but a number's format alone cannot prove who owns it. "
                       "Scammers use normal-looking numbers and fake caller names. Never trust a caller "
                       "asking for OTP/PIN or money — call back on the official number from your card/app.",
        "description_ur": f"Ye {kind_ur} lagta hai, lekin sirf format se ye sabit nahi hota ke number kis ka hai. "
                          "Scammer aam lagne walay number aur naqli naam istemal karte hain. OTP/PIN ya paisay "
                          "maangne walay par bharosa na karain — card/app par diye gaye official number par khud call karain.",
        "severity": "Medium", "weight": 25,
    })
    return score, indicators


def analyze_scam_input(text, user_id=None):
    """Analyze a pasted WhatsApp/SMS message, a link, or a phone number."""
    text = (text or "").strip()[:20000]
    indicators = []
    categories = set()
    links = []

    is_phone = bool(_PHONE_RE.match(text)) and len(re.sub(r"\D", "", text)) >= 4 \
        and not re.search(r"[A-Za-z]", text)
    is_link_only = bool(_URL_ONLY_RE.match(text))

    if is_phone:
        score, indicators = _phone_analysis(text)
        input_kind = "phone"
    else:
        input_kind = "link" if is_link_only else "message"
        negated = bool(_NEGATION.search(text))
        score = 0.0
        for rule_id, type_en, type_ur, severity, weight, pattern, desc_en, desc_ur in _PATTERNS:
            if rule_id == "RULE-PK-OTP-30" and negated:
                continue
            if re.search(pattern, text, re.IGNORECASE):
                indicators.append({
                    "rule_id": rule_id, "type": type_en, "type_ur": type_ur,
                    "description": desc_en, "description_ur": desc_ur,
                    "severity": severity, "weight": weight,
                })
                score += weight * 0.9
                categories.add(rule_id)
        if "RULE-PK-FAMILY-37" in categories:
            categories.add("family")

        # Existing deterministic content rules (credential/crypto/QR/BEC).
        content = analyze_content("", text, [])
        for ind in content.get("indicators", []):
            if any(i["rule_id"] == ind.get("rule_id") for i in indicators):
                continue
            ind = dict(ind)
            ind.setdefault("type_ur", ind.get("type", ""))
            ind.setdefault("description_ur", ind.get("description", ""))
            indicators.append(ind)
            score = max(score, float(content.get("score", 0)) * 0.9)

        # Links inside the message (or the link itself): reuse the
        # SSRF-safe link checker / unshortener.
        urls = extract_urls_from_text(text)
        if not urls:
            for m in _BARE_DOMAIN_RE.finditer(text):
                candidate = m.group(1).rstrip(".,);]")
                # Avoid treating plain words like "rs.500" as domains.
                if "." in candidate and not candidate.split(".")[0].isdigit():
                    urls.append("https://" + candidate)
        urls = list(dict.fromkeys(urls))[:10]
        if urls:
            parsed = ParsedEmail()
            parsed.body_text = text
            parsed.urls = [{"url": u, "anchor_text": u} for u in urls]
            link_results = analyze_links_and_attachments(parsed, user_id=user_id)
            links = link_results.get("links", [])
            for ind in link_results.get("indicators", []):
                ind = dict(ind)
                ind.setdefault("type_ur", ind.get("type", ""))
                ind.setdefault("description_ur", ind.get("description", ""))
                indicators.append(ind)
            if link_results.get("score"):
                score = max(score, float(link_results["score"]))
            # Brand name in text but link goes to a non-official domain.
            brand_mentioned = re.search(
                r"\b(jazz\s?cash|easy\s?paisa|naya\s?pay|sada\s?pay|hbl|ubl|mcb|meezan|bisp|ehsaas)\b",
                text, re.IGNORECASE)
            for link in links:
                domain = link.get("domain") or extract_domain_from_url(link.get("url", ""))
                if not domain:
                    continue
                official, _brand = is_official_brand_domain(domain)
                lookalike = check_lookalike_domain(domain) or {}
                if lookalike.get("is_lookalike"):
                    indicators.append({
                        "rule_id": "RULE-HDR-SPOOF-10", "type": "Lookalike Brand Domain",
                        "type_ur": "Brand jaisi naqli website",
                        "description": f"The link domain '{domain}' imitates a known brand. "
                                       "Real companies use their official domain only.",
                        "description_ur": f"Link wali website '{domain}' kisi mashhoor brand ki nakal lagti hai. "
                                          "Asal companies sirf apni official website istemal karti hain.",
                        "severity": "Critical", "weight": 40,
                    })
                    score = max(score, 80.0)
                elif brand_mentioned and not official and link.get("status") != "non_web":
                    indicators.append({
                        "rule_id": "RULE-PK-BRANDLINK-43", "type": "Brand Name, Unofficial Link",
                        "type_ur": "Brand ka naam, ghair-official link",
                        "description": f"The message uses a trusted brand name but the link goes to '{domain}', "
                                       "which is not that brand's official domain.",
                        "description_ur": f"Message mein mashhoor brand ka naam hai lekin link '{domain}' par jata hai, "
                                          "jo us brand ki official website nahi hai.",
                        "severity": "High", "weight": 35,
                    })
                    score = max(score, 70.0)


        # Single strong Pakistan scam patterns must not land in Safe/
        # low-Suspicious just because only one pattern fired.
        _floors = {
            "RULE-PK-OTP-30": 85, "RULE-PK-FAMILY-37": 75,
            "RULE-PK-INVEST-36": 80, "RULE-PK-PRIZE-33": 70,
            "RULE-PK-BILL-39": 60, "RULE-PK-SIM-38": 65,
            "RULE-PK-JOB-35": 60, "RULE-PK-PARCEL-34": 60,
            "RULE-PK-WALLET-31": 55, "RULE-PK-BANKBLOCK-32": 55,
        }
        for ind in indicators:
            if ind["rule_id"] in _floors:
                score = max(score, float(_floors[ind["rule_id"]]))

        # Legit transaction confirmation with no action demand and no
        # link: keep Safe even if a wallet/bank name appears.
        if (_LEGIT_TXN.search(text) and not _ACTION_DEMAND.search(text)
                and not urls and score < 70):
            indicators = [i for i in indicators
                          if i["rule_id"] not in ("RULE-PK-WALLET-31", "RULE-PK-BANKBLOCK-32")]
            score = min(score, 10.0)

        if is_link_only and not indicators:
            domain = extract_domain_from_url(urls[0]) if urls else ""
            official, brand = is_official_brand_domain(domain) if domain else (False, "")
            if official:
                score = min(score, 5.0)
                indicators.append({
                    "rule_id": "RULE-PK-OFFICIAL-44", "type": "Official Brand Domain",
                    "type_ur": "Official brand website",
                    "description": f"This link goes to the official {brand.title()} domain ({domain}). "
                                   "Still check the page asks only for what you expect.",
                    "description_ur": f"Ye link {brand.title()} ki official website ({domain}) par jata hai. "
                                      "Phir bhi dekhen ke page wahi maang raha hai jis ki aap ko tawaqqu hai.",
                    "severity": "Safe", "weight": 0,
                })
            else:
                score = max(score, 35.0)
                indicators.append({
                    "rule_id": "RULE-PK-UNKNOWNLINK-45", "type": "Unknown Link Destination",
                    "type_ur": "Namaloom link",
                    "description": "No known scam pattern was found, but this destination is not a verified "
                                   "official domain. Open it only if you were expecting it from a trusted sender.",
                    "description_ur": "Koi mashhoor scam nishani nahi mili, lekin ye website kisi verified official "
                                      "domain ki nahi hai. Sirf tab kholain jab aap ko kisi bharosay walay banday se is ki tawaqqu ho.",
                    "severity": "Medium", "weight": 15,
                })

    score = round(max(0.0, min(100.0, float(score))), 1)
    verdict = _verdict(score)
    verdict_en, verdict_ur = VERDICTS[verdict]
    actions_en, actions_ur = _actions(verdict, categories)
    top = indicators[0] if indicators else None
    share_ur = (
        f"⚠️ ShieldMail warning: Ye message/link {int(round(score))}% khatarnak lagta hai ({verdict_ur}). "
        + (f"Wajah: {top['type_ur']}. " if top else "")
        + "Link na kholain, OTP/PIN na batayen, paisay na bhejain. "
          "Pehle official app/number se tasdeeq karain. — ShieldMail AI"
    )
    share_en = (
        f"⚠️ ShieldMail warning: This message/link looks {int(round(score))}% dangerous ({verdict_en}). "
        + (f"Reason: {top['type']}. " if top else "")
        + "Do not open links, do not share OTP/PIN, do not send money. "
          "Verify first through the official app/number. — ShieldMail AI"
    )
    return {
        "input_kind": input_kind,
        "final_risk_score": score,
        "verdict": verdict,
        "verdict_en": verdict_en,
        "verdict_ur": verdict_ur,
        "indicators": indicators,
        "links": links,
        "actions_en": actions_en,
        "actions_ur": actions_ur,
        "share_text_ur": share_ur,
        "share_text_en": share_en,
        "scan_uid": str(_uuid.uuid4()),
        "scan_date": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
