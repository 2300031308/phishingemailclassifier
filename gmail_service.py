import base64
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build

SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']

def create_flow():
    return Flow.from_client_secrets_file(
        'credentials.json',
        scopes=SCOPES,
        redirect_uri='http://127.0.0.1:5000/oauth2callback'
    )

def get_gmail_service(credentials):
    return build('gmail', 'v1', credentials=credentials)

def fetch_emails(service, max_fetch=200):

    emails = []
    page_token = None

    while True:
        response = service.users().messages().list(
            userId='me',
            maxResults=100,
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

            subject = ""
            sender = ""
            receiver = ""

            for header in headers:
                if header['name'] == 'Subject':
                    subject = header['value']
                if header['name'] == 'From':
                    sender = header['value']
                if header['name'] == 'To':
                    receiver = header['value']

            body = ""

            if 'parts' in msg_data['payload']:
                for part in msg_data['payload']['parts']:
                    if part['mimeType'] == 'text/plain':
                        body = part['body'].get('data', '')
                        break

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