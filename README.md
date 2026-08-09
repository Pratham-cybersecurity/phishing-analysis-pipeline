# Phishing Analysis Pipeline

A full-stack tool that analyzes emails for phishing indicators — parsing headers and links, checking URLs against VirusTotal, scoring spam likelihood with SpamAssassin, and generating a plain-English risk assessment using Google's Gemini AI.

Built as a personal project to learn full-stack development and security tooling fundamentals.

## Features

- Parses raw `.eml` files to extract sender, subject, and embedded URLs
- Checks URLs against VirusTotal's 70+ antivirus engines
- Runs SpamAssassin (via Docker) for a spam-likelihood score
- Uses Gemini AI to generate a human-readable risk summary and verdict
- React dashboard to upload and analyze emails, or test against a sample
- Secrets managed via environment variables, never hardcoded

## Tech Stack

- **Backend:** Python, FastAPI
- **Frontend:** React (Vite)
- **Threat Intelligence:** VirusTotal API
- **Spam Detection:** SpamAssassin (Dockerized)
- **AI Analysis:** Google Gemini API

## How It Works

1. An `.eml` file is uploaded (or a sample is used)
2. The backend parses the email for sender, subject, and links
3. Each link is checked against VirusTotal
4. The full email is scored by SpamAssassin
5. Gemini reviews all findings and produces a risk-level summary
6. Results are displayed in a live dashboard

## Setup

### Backend
```bash
python3 -m venv venv
source venv/bin/activate
pip install fastapi uvicorn python-dotenv requests google-genai
```

Create a `.env` file:

VIRUSTOTAL_API_KEY=your_key_here
GEMINI_API_KEY=your_key_here

Run the SpamAssassin container:
```bash
docker run -d -p 783:783 --name spamassassin instantlinux/spamassassin
```

Start the backend:
```bash
uvicorn main:app --reload
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```

Visit `http://localhost:5173`.

## Notes

This is a personal learning project, not intended for production email security use. SpamAssassin scan times can be slow (up to 90s) depending on the container's network configuration.
