import joblib
import os
import re
from urllib.parse import urlparse

# ---------------- LOAD MODEL ----------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

model = joblib.load(os.path.join(BASE_DIR, "model.pkl"))
vectorizer = joblib.load(os.path.join(BASE_DIR, "vectorizer.pkl"))

# ---------------- CONFIG ----------------

SUSPICIOUS_TLDS = ["ru", "xyz", "tk", "top", "gq", "cn"]
SHORTENERS = ["bit.ly", "tinyurl", "t.co", "goo.gl"]
BRANDS = ["paypal", "google", "amazon", "bank", "microsoft", "apple"]

# Domains that are known-legitimate senders — never penalise these
TRUSTED_DOMAINS = [
    "google.com", "accounts.google.com", "mail.google.com",
    "linkedin.com", "microsoft.com", "apple.com",
    "amazon.com", "paypal.com", "github.com",
    "youtube.com", "twitter.com", "facebook.com",
    "instagram.com", "netflix.com", "spotify.com",
    "agoda.com", "booking.com", "airbnb.com",
]

# ── TYPOSQUATTING CONFIG ──
# Known typo variants attackers use to impersonate brands
BRAND_TYPOS = {
    "google":    ["g00gle", "googie", "gooogle", "googl", "g0ogle",
                  "go0gle", "gogle", "goolge"],
    "microsoft": ["m1crosoft", "micros0ft", "microsooft", "mlcrosoft",
                  "microzoft", "microsft"],
    "paypal":    ["paypa1", "paypall", "paypa", "paypol"],
    "amazon":    ["amazom", "arnazon", "amaz0n", "amazone", "amason"],
    "apple":     ["appie", "app1e", "aple", "applle"],
    "linkedin":  ["linkedln", "linkdin", "linkendin", "linkedn"],
    "facebook":  ["faceb00k", "facebok", "facbook", "facebock"],
    "netflix":   ["netf1ix", "netfiix", "netflx", "netlfix"],
}

# Official base domains — used to detect brand-as-subdomain attacks
# e.g. google.com.security-verify.xyz
OFFICIAL_BASES = [
    "google.com", "microsoft.com", "apple.com", "paypal.com",
    "amazon.com", "linkedin.com", "facebook.com", "netflix.com",
]


# ---------------- TYPOSQUATTING & SPOOFING DETECTOR ----------------
def detect_typosquatting(domain):
    """
    Detects 4 attack patterns attackers use to impersonate real brands:

    1. Typo lookalikes     — googie.com, g00gle.com
    2. Brand as subdomain  — google.com.verify.xyz (real brand, fake TLD)
    3. Homoglyph attacks   — using 0 instead of o, l instead of I
    4. Brand + extra words — google-secure.com, paypal-alert.net
    """
    risk = 0
    reasons = []
    domain = domain.lower().strip().split(":")[0]  # remove port if any

    # ── Pattern 1: Known typo variants ──
    for brand, typos in BRAND_TYPOS.items():
        for typo in typos:
            if typo in domain:
                risk += 50
                reasons.append(
                    f"⚠️ Typosquatting: '{domain}' impersonates {brand}.com "
                    f"(uses '{typo}' instead of '{brand}')"
                )
                return min(risk, 80), reasons

    # ── Pattern 2: Real brand name used as subdomain of a fake domain ──
    # e.g. google.com.login-verify.xyz  or  secure.paypal.com.phish.ru
    for official in OFFICIAL_BASES:
        if official in domain and not (
            domain == official or domain.endswith("." + official)
        ):
            risk += 55
            reasons.append(
                f"⚠️ Brand-as-subdomain attack: '{domain}' contains '{official}' "
                f"but is NOT the real domain — this is a common phishing trick"
            )
            return min(risk, 80), reasons

    # ── Pattern 3: Homoglyph / character substitution ──
    # Attackers replace o→0, l→1, i→l to make domains look identical
    homoglyph_map = str.maketrans("01|", "oll")
    normalized_domain = domain.translate(homoglyph_map)

    for official in OFFICIAL_BASES:
        normalized_official = official.translate(homoglyph_map)
        if normalized_domain == normalized_official and domain != official:
            risk += 55
            reasons.append(
                f"⚠️ Homoglyph attack: '{domain}' mimics '{official}' "
                f"using visually similar characters (e.g. 0 instead of o)"
            )
            return min(risk, 80), reasons

    # ── Pattern 4: Brand name + hyphen/extra words ──
    # e.g. google-secure.com, paypal-login.net, amazon-support.xyz
    for brand in BRAND_TYPOS.keys():
        if brand in domain:
            is_trusted = any(
                domain == t or domain.endswith("." + t)
                for t in TRUSTED_DOMAINS
            )
            if not is_trusted:
                risk += 40
                reasons.append(
                    f"⚠️ Suspicious sender domain: '{domain}' contains brand name "
                    f"'{brand}' but is not the official domain"
                )
                break

    return min(risk, 80), reasons

# FIX #1: Split keywords into tiers by severity
URGENCY_KEYWORDS = [
    "urgent", "immediately", "act now", "action required",
    "your account will be", "limited time", "expires today"
]

VERIFY_KEYWORDS = [
    "verify", "confirm your", "validate", "authenticate",
    "suspended", "locked", "disabled", "unusual activity"
]

CREDENTIAL_KEYWORDS = [
    "password", "login", "sign in", "enter your", "username",
    "credit card", "ssn", "social security", "bank account"
]

GENERIC_KEYWORDS = [
    "click", "reset", "bank", "account", "free", "winner",
    "congratulations", "prize", "offer"
]

# ---------------- URL ANALYSIS ----------------
def analyze_urls(text):
    # Match both http:// URLs and plain domains like googie.com in body text
    urls = re.findall(r'https?://[^\s<>"]+', text)

    # Also catch plain-text domains without http (e.g. "visit googie.com/verify")
    plain_domains = re.findall(
        r'\b(?:www\.)?([a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}(?:/[^\s]*)?)\b', text
    )

    risk = 0
    reasons = []

    if len(urls) > 3:
        risk += 15
        reasons.append("Multiple external links detected")

    # Check proper URLs
    for url in urls:
        parsed = urlparse(url)
        domain = parsed.netloc.lower().split(":")[0]

        for short in SHORTENERS:
            if short in domain:
                risk += 25
                reasons.append(f"Shortened URL detected: {short}")

        if re.match(r"\d+\.\d+\.\d+\.\d+", domain):
            risk += 25
            reasons.append("IP-based URL detected (no domain)")

        if "." in domain:
            tld = domain.split(".")[-1]
            if tld in SUSPICIOUS_TLDS:
                risk += 15
                reasons.append(f"Suspicious TLD detected: .{tld}")

        # ✅ Run typosquatting check on every URL domain found in body
        if domain:
            typo_score, typo_reasons = detect_typosquatting(domain)
            if typo_score > 0:
                risk += typo_score
                reasons += typo_reasons

    # ✅ Also check plain-text domains mentioned in body (no http://)
    for plain in plain_domains:
        domain = plain.split("/")[0].lower()
        if domain and "." in domain:
            typo_score, typo_reasons = detect_typosquatting(domain)
            if typo_score > 0:
                risk += typo_score
                reasons += typo_reasons

    return min(risk, 100), reasons


# ---------------- DOMAIN ANALYSIS ----------------
def analyze_domain(sender):
    risk = 0
    reasons = []

    if sender and "@" in sender:
        # Extract domain from "Display Name <email@domain>" format
        match = re.search(r'@([\w.\-]+)', sender)
        domain = match.group(1).strip(">").lower() if match else ""

        if not domain:
            return 0, []

        # ✅ Trusted domains — skip all penalty checks entirely
        for trusted in TRUSTED_DOMAINS:
            if domain == trusted or domain.endswith("." + trusted):
                return 0, []

        # ✅ NEW: Typosquatting & brand spoofing detection
        typo_score, typo_reasons = detect_typosquatting(domain)
        risk += typo_score
        reasons += typo_reasons

        # Suspicious TLD
        if domain.endswith((".xyz", ".ru", ".tk")):
            risk += 15
            reasons.append(f"Suspicious sender domain TLD: {domain}")

        # Small bump for free mail providers
        FREE_MAIL = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com"]
        if domain in FREE_MAIL:
            risk += 5

    return min(risk, 80), reasons


# ---------------- HTML ANALYSIS ----------------
def analyze_html(body):
    risk = 0
    reasons = []
    body_lower = body.lower()

    if "<form" in body_lower:
        risk += 20
        reasons.append("HTML form detected in email body")

    if "display:none" in body_lower or "display: none" in body_lower:
        risk += 15
        reasons.append("Hidden HTML element detected")

    if body_lower.count("<a ") > 5:
        risk += 15
        reasons.append("Excessive anchor tags (link overload)")

    return min(risk, 40), reasons


# ---------------- HEADER / SENDER ANALYSIS ----------------
def analyze_headers(sender, receiver, subject=""):
    """
    FIX #3: Complete rewrite of header analysis.
    Original code penalised cross-domain (normal behaviour!) instead
    of same-address self-spoofing and free-mail security emails.
    """
    risk = 0
    reasons = []

    if not sender or not receiver:
        return risk, reasons

    # Extract raw email addresses from "Display Name <email@domain>" format
    def extract_email(addr):
        match = re.search(r'[\w.\-+]+@[\w.\-]+', addr)
        return match.group(0).lower() if match else addr.lower()

    def extract_domain(addr):
        email = extract_email(addr)
        return email.split("@")[-1] if "@" in email else ""

    sender_email = extract_email(sender)
    receiver_email = extract_email(receiver)
    sender_domain = extract_domain(sender)
    receiver_domain = extract_domain(receiver)

    # FIX #3a: Self-send detection (email sent to yourself)
    # This is a classic phishing technique — attacker sends from victim's own address
    if sender_email == receiver_email:
        risk += 50
        reasons.append("⚠️ Self-send detected: sender and receiver are the same address")

    # FIX #3b: Same domain but different addresses (internal spoofing attempt)
    elif sender_domain == receiver_domain and sender_domain in ["gmail.com", "yahoo.com", "hotmail.com"]:
        risk += 30
        reasons.append(f"⚠️ Sender and receiver share same free-mail domain — possible self-spoof")

    # FIX #3c: Security/urgent subject from a free email provider
    subject_lower = subject.lower() if subject else ""
    security_subjects = ["verify", "urgent", "suspended", "security alert", "password", "account"]
    FREE_MAIL = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com"]

    if sender_domain in FREE_MAIL and any(w in subject_lower for w in security_subjects):
        risk += 25
        reasons.append(f"⚠️ Security-themed email from personal email address ({sender_email})")

    return min(risk, 80), reasons


# ---------------- KEYWORD ANALYSIS ----------------
def analyze_keywords(text, subject=""):
    """
    Keywords must only fire on truly suspicious combinations.
    Generic words like 'account', 'click', 'login' appear in every
    legitimate marketing email — they need context to be meaningful.
    """
    risk = 0
    reasons = []

    full_text = text.lower()
    subject_text = subject.lower() if subject else ""

    # Tier 1: High-urgency phrases (multi-word = much more reliable signal)
    for word in URGENCY_KEYWORDS:
        if word in full_text:
            risk += 12
            reasons.append(f"High-urgency language: '{word}'")
        # Extra penalty only if urgency phrase is IN the subject line
        if subject_text and word in subject_text:
            risk += 8
            reasons.append(f"Urgency phrase in subject: '{word}'")

    # Tier 2: Verification actions — only count if also in subject
    # (these words alone in body are too common in legitimate emails)
    for word in VERIFY_KEYWORDS:
        in_body    = word in full_text
        in_subject = subject_text and word in subject_text
        if in_subject:
            risk += 12
            reasons.append(f"Account-action word in subject: '{word}'")
        elif in_body:
            risk += 4   # body-only: very small bump, not a reason by itself

    # Tier 3: Credential words — only meaningful in subject or combined
    for word in CREDENTIAL_KEYWORDS:
        if subject_text and word in subject_text:
            risk += 10
            reasons.append(f"Credential keyword in subject: '{word}'")
        elif word in full_text:
            risk += 2   # almost noise in body alone

    # Tier 4: REMOVED — 'account', 'click', 'offer' fire on every newsletter

    return min(risk, 60), reasons


# ---------------- MAIN ANALYSIS ENGINE ----------------
def analyze_email(body, sender=None, receiver=None, subject=""):
    """
    FIX #5: Pass subject separately so header and keyword analyzers
    can use it. Previously subject was buried in body text and
    couldn't be weighted differently.
    """
    reasons = []

    # ---------------- ML SCORE ----------------
    vector = vectorizer.transform([body])
    probs = model.predict_proba(vector)[0]
    phishing_percent = probs[1] * 100

    # ---------------- URL ----------------
    url_score, url_reasons = analyze_urls(body)
    reasons += url_reasons

    # ---------------- DOMAIN ----------------
    domain_score, domain_reasons = analyze_domain(sender)
    reasons += domain_reasons

    # ---------------- HTML ----------------
    html_score, html_reasons = analyze_html(body)
    reasons += html_reasons

    # ---------------- HEADER (now includes subject) ----------------
    header_score, header_reasons = analyze_headers(sender, receiver, subject)
    reasons += header_reasons

    # ---------------- KEYWORD (now includes subject) ----------------
    keyword_score, keyword_reasons = analyze_keywords(body, subject)
    reasons += keyword_reasons

    # ---------------- FINAL SCORE ----------------
    final_score = (
        (phishing_percent * 0.20) +   # ML: good but misses visual tricks
        (url_score        * 0.35) +   # URLs: HIGH — typosquatting detected here
        (domain_score     * 0.15) +   # Domain: sender address spoofing
        (html_score       * 0.08) +   # HTML: forms, hidden elements
        (header_score     * 0.12) +   # Headers: self-send detection
        (keyword_score    * 0.10)     # Keywords: urgency language
    )

    final_score = min(round(final_score, 2), 100)

    # ---------------- CLASSIFICATION ----------------
    # Raised thresholds — too many false SUSPICIOUS at 28
    if final_score >= 65:
        classification = "PHISHING"
        threat = "HIGH"

    elif final_score >= 45:
        classification = "PHISHING"
        threat = "MEDIUM"

    elif final_score >= 35:
        classification = "SUSPICIOUS"
        threat = "MEDIUM"

    elif final_score >= 22:
        classification = "SUSPICIOUS"
        threat = "LOW"

    else:
        classification = "LEGITIMATE"
        threat = "SAFE"

    # ---------------- EXPLANATION ----------------
    if classification in ("PHISHING", "SUSPICIOUS"):
        reasons.insert(0, f"Combined phishing risk score: {final_score}%")
    else:
        reasons.insert(0, f"No strong phishing signals — confidence: {round(100 - final_score, 2)}%")

    if len(reasons) == 1:
        reasons.append("No phishing indicators detected")

    # Deduplicate reasons while preserving order
    seen = set()
    unique_reasons = []
    for r in reasons:
        if r not in seen:
            seen.add(r)
            unique_reasons.append(r)

    return classification, final_score, threat, unique_reasons