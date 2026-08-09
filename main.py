from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from email import message_from_file
import re
import os
import base64
import socket
import requests
from dotenv import load_dotenv
from google import genai

load_dotenv()
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

gemini_client = genai.Client(api_key=GEMINI_API_KEY)

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def read_root():
    return {"message": "Phishing pipeline is alive"}

def check_url_with_virustotal(url: str):
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    headers = {"x-apikey": VT_API_KEY}
    response = requests.get(
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        headers=headers
    )
    if response.status_code == 200:
        data = response.json()
        return data["data"]["attributes"]["last_analysis_stats"]
    else:
        return {"error": f"URL not found in VirusTotal (status {response.status_code})"}

def get_gemini_summary(sender, subject, body, vt_results):
    prompt = f"""You are a phishing analysis assistant. Based on the data below, 
write a short 2-3 sentence risk assessment for a red team analyst.

Sender: {sender}
Subject: {subject}
Body: {body}
VirusTotal results: {vt_results}

Give a risk level (Low/Medium/High) and a brief reason."""

    response = gemini_client.models.generate_content(
        model="gemini-2.5-flash",
        contents=prompt
    )
    return response.text

def check_spam_score(raw_email: str):
    host = "127.0.0.1"
    port = 783

    request = (
        f"CHECK SPAMC/1.2\r\n"
        f"Content-length: {len(raw_email)}\r\n"
        f"\r\n"
        f"{raw_email}"
    )

    try:
        with socket.create_connection((host, port), timeout=90) as sock:
            sock.sendall(request.encode())
            response = sock.recv(4096).decode()
        return response.strip()
    except (socket.timeout, ConnectionRefusedError) as e:
        return f"SpamAssassin unavailable: {e}"

@app.get("/analyze-sample")
def analyze_sample():
    with open("sample.eml", "r") as f:
        raw_email = f.read()

    msg = message_from_file(open("sample.eml", "r"))
    sender = msg.get("From")
    subject = msg.get("Subject")
    body = msg.get_payload()
    urls = re.findall(r'https?://[^\s]+', body)

    url_results = {}
    for url in urls:
        url_results[url] = check_url_with_virustotal(url)

    spam_result = check_spam_score(raw_email)
    ai_summary = get_gemini_summary(sender, subject, body, url_results)

    return {
        "sender": sender,
        "subject": subject,
        "urls_found": urls,
        "virustotal_results": url_results,
        "spam_check": spam_result,
        "ai_summary": ai_summary
    }
