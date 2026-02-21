import re
from urllib.parse import urlparse

SUSPICIOUS_TLDS = ["ru", "xyz", "tk", "top", "gq", "cn"]
SHORTENERS = ["bit.ly", "tinyurl", "t.co", "goo.gl"]

def analyze_urls(text):

    urls = re.findall(r'https?://[^\s]+', text)
    risk = 0
    reasons = []

    if len(urls) > 3:
        risk += 15
        reasons.append("Multiple external links detected")

    for url in urls:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        # Shortened URL
        for short in SHORTENERS:
            if short in domain:
                risk += 20
                reasons.append("Shortened URL detected")

        # IP-based URL
        if re.match(r"\d+\.\d+\.\d+\.\d+", domain):
            risk += 25
            reasons.append("IP-based URL detected")

        # Suspicious TLD
        if "." in domain:
            tld = domain.split(".")[-1]
            if tld in SUSPICIOUS_TLDS:
                risk += 15
                reasons.append(f"Suspicious TLD detected: .{tld}")

    return min(risk, 40), reasons