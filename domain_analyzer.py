import re

BRANDS = ["paypal", "google", "amazon", "bank", "microsoft"]

def analyze_domain(sender):

    risk = 0
    reasons = []

    if "@" in sender:
        domain = sender.split("@")[-1].lower()

        # Brand spoofing
        for brand in BRANDS:
            if brand in domain and not domain.endswith(".com"):
                risk += 20
                reasons.append(f"Possible spoofed brand domain: {domain}")

        # Suspicious TLD
        if domain.endswith((".xyz", ".ru", ".tk")):
            risk += 15
            reasons.append("Suspicious sender domain TLD")

    return min(risk, 30), reasons