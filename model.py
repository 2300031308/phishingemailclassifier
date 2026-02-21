import joblib
import re

model = joblib.load("model.pkl")
vectorizer = joblib.load("vectorizer.pkl")

def clean_text(text):
    text = str(text).lower()
    text = re.sub(r"http\S+", "", text)
    text = re.sub(r"[^a-zA-Z]", " ", text)
    return text

def predict_email(email):
    cleaned = clean_text(email)
    vector = vectorizer.transform([cleaned])
    prob = model.predict_proba(vector)[0]

    phishing_prob = prob[1] * 100
    legitimate_prob = prob[0] * 100

    return phishing_prob, legitimate_prob