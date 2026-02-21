import os
os.environ['OAUTHLIB_INSECURE_TRANSPORT'] = '1'

from flask import Flask, render_template, redirect, session, request
from google.oauth2.credentials import Credentials
from gmail_service import create_flow, get_gmail_service
from risk_engine import analyze_email
import base64
import re
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

app = Flask(__name__)
app.secret_key = "supersecretkey"

# 🔥 GLOBAL CACHE
gmail_cache = []

# ─────────────────────────────────────────────
# ✅ FILL IN YOUR DETAILS HERE
# Go to myaccount.google.com/apppasswords
# Create App Password → App Name: PhishShield
# Paste the 16-digit password below
# ─────────────────────────────────────────────
ALERT_SENDER_EMAIL    = "sivaganeshpalacharla@gmail.com"    # your Gmail address
ALERT_SENDER_PASSWORD = "ynia lioa vuqi rqxk"  # 16-digit App Password


# ---------------- SEND PHISHING ALERT ----------------
def send_phishing_alert(to_email, phishing_subject, phishing_sender, score, reasons):
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = "🚨 PhishShield Alert: Phishing Email Detected"
        msg["From"]    = ALERT_SENDER_EMAIL
        msg["To"]      = to_email

        reasons_html = "".join(f"<li>{r}</li>" for r in reasons)
        reasons_text = "\n".join(f"- {r}" for r in reasons)

        html_body = f"""
        <div style="font-family:Segoe UI,sans-serif;background:#0f1117;color:#e2e8f0;
                    padding:32px;border-radius:12px;max-width:600px;margin:auto;">

          <div style="background:#ef444420;border:1px solid #ef4444;
                      border-radius:10px;padding:20px 24px;margin-bottom:24px;">
            <h2 style="color:#ef4444;margin:0 0 8px">🚨 Phishing Email Detected</h2>
            <p style="margin:0;color:#94a3b8;font-size:14px">
              PhishShield AI has identified a phishing attempt in your inbox.
            </p>
          </div>

          <table style="width:100%;border-collapse:collapse;margin-bottom:24px;">
            <tr style="border-bottom:1px solid #1e2535;">
              <td style="padding:12px 8px;color:#64748b;font-size:12px;
                         letter-spacing:1px;text-transform:uppercase;width:130px">From</td>
              <td style="padding:12px 8px;font-size:13px;font-weight:600;">{phishing_sender}</td>
            </tr>
            <tr style="border-bottom:1px solid #1e2535;">
              <td style="padding:12px 8px;color:#64748b;font-size:12px;
                         letter-spacing:1px;text-transform:uppercase;">Subject</td>
              <td style="padding:12px 8px;font-size:13px;font-weight:600;">{phishing_subject}</td>
            </tr>
            <tr>
              <td style="padding:12px 8px;color:#64748b;font-size:12px;
                         letter-spacing:1px;text-transform:uppercase;">Risk Score</td>
              <td style="padding:12px 8px;font-size:20px;font-weight:800;
                         color:#ef4444;">{score}%</td>
            </tr>
          </table>

          <div style="background:#111827;border-radius:8px;padding:16px 20px;margin-bottom:24px;">
            <p style="color:#64748b;font-size:11px;letter-spacing:1px;
                      text-transform:uppercase;margin:0 0 12px">Why It Was Flagged</p>
            <ul style="margin:0;padding-left:18px;color:#94a3b8;font-size:13px;line-height:2;">
              {reasons_html}
            </ul>
          </div>

          <div style="background:#f59e0b15;border:1px solid #f59e0b40;
                      border-radius:8px;padding:14px 18px;">
            <p style="margin:0;font-size:13px;color:#fcd34d;">
              ⚠️ <strong>Do not click any links</strong> in this email.
              Do not reply to the sender. Verify through official channels only.
            </p>
          </div>

          <p style="margin-top:24px;font-size:11px;color:#475569;text-align:center;">
            Sent by PhishShield AI • Real-time Gmail Security
          </p>
        </div>
        """

        text_body = f"""
PHISHING EMAIL DETECTED — PhishShield AI Alert

From:       {phishing_sender}
Subject:    {phishing_subject}
Risk Score: {score}%

Why it was flagged:
{reasons_text}

WARNING: Do not click any links. Do not reply to the sender.

— PhishShield AI
        """

        msg.attach(MIMEText(text_body, "plain"))
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(ALERT_SENDER_EMAIL, ALERT_SENDER_PASSWORD)
            server.sendmail(ALERT_SENDER_EMAIL, to_email, msg.as_string())

        print(f"[PhishShield] ✅ Alert sent to {to_email} for: {phishing_subject}")

    except Exception as e:
        print(f"[PhishShield] ❌ Failed to send alert: {e}")


# ---------------- LANDING PAGE ----------------
@app.route("/")
def home():
    return render_template("landing.html")


# ---------------- GMAIL LOGIN ----------------
@app.route("/gmail_login")
def gmail_login():
    flow = create_flow()
    auth_url, state = flow.authorization_url(
        access_type='offline',
        include_granted_scopes='true'
    )
    session['state'] = state
    return redirect(auth_url)


@app.route("/oauth2callback")
def oauth2callback():
    flow = create_flow()
    flow.fetch_token(authorization_response=request.url)
    credentials = flow.credentials
    session['credentials'] = {
        "token": credentials.token,
        "refresh_token": credentials.refresh_token,
        "token_uri": credentials.token_uri,
        "client_id": credentials.client_id,
        "client_secret": credentials.client_secret,
        "scopes": credentials.scopes
    }
    return redirect("/gmail_inbox")


# ---------------- BODY EXTRACTION (RECURSIVE) ----------------
def extract_body(payload):
    if not payload:
        return ""

    data = payload.get("body", {}).get("data")
    if data:
        return base64.urlsafe_b64decode(data).decode("utf-8", errors="ignore")

    if "parts" in payload:
        for part in payload["parts"]:
            mime = part.get("mimeType", "")
            if mime == "text/plain":
                data = part.get("body", {}).get("data")
                if data:
                    return base64.urlsafe_b64decode(data).decode("utf-8", errors="ignore")

        for part in payload["parts"]:
            mime = part.get("mimeType", "")
            if mime == "text/html":
                data = part.get("body", {}).get("data")
                if data:
                    html = base64.urlsafe_b64decode(data).decode("utf-8", errors="ignore")
                    href_links = re.findall(r'href=["\'](.*?)["\']', html)
                    text = re.sub('<[^<]+?>', '', html)
                    return text + " " + " ".join(href_links)

        for part in payload["parts"]:
            result = extract_body(part)
            if result:
                return result

    return ""


# ---------------- FETCH EMAILS ----------------
def fetch_emails(service, max_fetch=50):
    emails = []
    page_token = None

    while True:
        response = service.users().messages().list(
            userId='me',
            maxResults=50,
            pageToken=page_token
        ).execute()

        messages = response.get('messages', [])

        for msg in messages:
            msg_data = service.users().messages().get(
                userId='me',
                id=msg['id'],
                format='full'
            ).execute()

            headers = msg_data['payload']['headers']
            subject = sender = receiver = ""

            for header in headers:
                if header['name'] == 'Subject':
                    subject = header['value']
                if header['name'] == 'From':
                    sender = header['value']
                if header['name'] == 'To':
                    receiver = header['value']

            body = extract_body(msg_data.get("payload", {}))

            emails.append({
                "id": msg['id'],
                "sender": sender,
                "receiver": receiver,
                "subject": subject,
                "body": body
            })

            if len(emails) >= max_fetch:
                return emails

        page_token = response.get('nextPageToken')
        if not page_token:
            break

    return emails


# ---------------- GMAIL INBOX ----------------
@app.route("/gmail_inbox")
def gmail_inbox():
    global gmail_cache

    if 'credentials' not in session:
        return redirect("/gmail_login")

    # ✅ Serve from cache — no refetch needed
    if gmail_cache:
        analyzed_emails = gmail_cache
        high   = sum(1 for e in analyzed_emails if e["threat"] == "HIGH")
        medium = sum(1 for e in analyzed_emails if e["threat"] == "MEDIUM")
        low    = sum(1 for e in analyzed_emails if e["threat"] in ("LOW", "SAFE"))
        return render_template(
            "gmail_inbox.html",
            emails=analyzed_emails,
            high=high, medium=medium, low=low,
            total=len(analyzed_emails)
        )

    # First load — fetch from Gmail API
    credentials = Credentials(**session['credentials'])
    service = get_gmail_service(credentials)
    emails = fetch_emails(service)

    # Get logged-in user's email to send alert to
    user_info  = service.users().getProfile(userId='me').execute()
    user_email = user_info.get('emailAddress', '')

    analyzed_emails = []
    high = medium = low = 0

    for mail in emails:
        sender   = mail.get("sender", "Unknown")
        receiver = mail.get("receiver", "N/A")
        subject  = mail.get("subject", "No Subject")
        body     = mail.get("body", "")
        full_text = subject + " " + body

        classification, score, threat, reasons = analyze_email(
            full_text, sender, receiver, subject=subject
        )
        score = round(score, 2)

        if threat == "HIGH":
            high += 1
        elif threat == "MEDIUM":
            medium += 1
        else:
            low += 1

        # ✅ Send alert email when phishing is detected
        if classification == "PHISHING" and user_email:
            send_phishing_alert(
                to_email=user_email,
                phishing_subject=subject,
                phishing_sender=sender,
                score=score,
                reasons=reasons
            )

        analyzed_emails.append({
            "sender": sender,
            "receiver": receiver,
            "subject": subject,
            "body": body,
            "classification": classification,
            "threat": threat,
            "score": score,
            "reasons": reasons
        })

    gmail_cache = analyzed_emails

    return render_template(
        "gmail_inbox.html",
        emails=analyzed_emails,
        high=high, medium=medium, low=low,
        total=len(analyzed_emails)
    )


# ---------------- EMAIL DETAIL ----------------
@app.route("/gmail_email/<int:index>")
def gmail_email_detail(index):
    global gmail_cache

    if index < 0 or index >= len(gmail_cache):
        return "Email not found", 404

    email = gmail_cache[index]
    return render_template("gmail_email_detail.html", email=email)


# ---------------- SIGN OUT ----------------
@app.route("/logout")
def logout():
    global gmail_cache
    session.clear()
    gmail_cache = []
    return redirect("/")


if __name__ == "__main__":
    app.run(debug=True)