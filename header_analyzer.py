def analyze_headers(sender, receiver):

    risk = 0
    reasons = []

    if sender and receiver:
        sender_domain = sender.split("@")[-1] if "@" in sender else ""
        receiver_domain = receiver.split("@")[-1] if "@" in receiver else ""

        if sender_domain != receiver_domain:
            risk += 5

    return risk, reasons