# CyberAegis 🛡️

**AI-Powered Email & Access Defense** — Practical 5: AI in Cybersecurity.

> *AI attacks bhi karta hai aur defend bhi.* CyberAegis shows **both sides** — Claude generates realistic phishing samples (attack) and the same model detects them (defense), all in one demo.

## Features

| # | Feature | File |
|---|---------|------|
| 1 | **Multi-provider IMAP** — Gmail / Outlook / Yahoo / iCloud / Zoho / AOL auto-detected from email domain | [email_fetcher.py](email_fetcher.py) |
| 2 | **Auto-scan on startup** — latest 10 inbox emails classified the moment you launch | [main.py](main.py) |
| 3 | **Confidence-threshold routing** — ≥90% SPAM auto-moved to Spam folder, 60–90% asks, <60% kept | [main.py](main.py) |
| 4 | **ATTACK vs DEFENSE demo** — Claude generates phishing, Claude detects it | [phishing_generator.py](phishing_generator.py) |
| 5 | **2FA / login-alert correlator** — catches account-takeover sequences (alert + reset mail in same window = CRITICAL) | [correlator.py](correlator.py) |
| 6 | **Fake vs Real Login detector** — geo, device, brute-force, impossible-travel anomalies | [login_detector.py](login_detector.py) |
| 7 | **Adversarial override log** — user corrections tracked in `overrides.jsonl`, accuracy stats on demand | [override_log.py](override_log.py) |
| 8 | **Credential-safe by design** — IMAP creds never leave your machine; email bodies are redacted before going to Claude | [email_fetcher.py](email_fetcher.py) |
| 9 | **Search & scan** — IMAP SEARCH by subject or sender | [email_fetcher.py](email_fetcher.py) |
| 10 | **Structured outputs** — Pydantic-validated JSON from Claude (`claude-opus-4-7`) | [spam_detector.py](spam_detector.py) |

## Setup

```bash
pip install -r requirements.txt
python main.py          # first launch triggers the setup wizard
```

The wizard will:
1. Ask you to pick an AI brain — **Claude 🐐 (default)** / GPT / Gemini
2. Ask for the matching API key
3. Ask for your email + App Password
4. Write `.env` and continue straight into the app

API-key sources:
- Claude → https://console.anthropic.com/
- OpenAI → https://platform.openai.com/api-keys
- Gemini → https://aistudio.google.com/app/apikey

To switch providers later: edit `LLM_PROVIDER=` in `.env` (or delete `.env` to re-run the wizard).

### Gmail App Password
1. Enable 2-Step Verification at `myaccount.google.com/security`
2. Create app password at `myaccount.google.com/apppasswords`
3. Paste the 16-char password into `.env`

**Outlook/Hotmail:** `account.live.com/proofs/AppPassword`
**Yahoo:** `login.yahoo.com → Account Security → Generate app password`

## Run

```bash
python main.py
```

On startup CyberAegis:
1. Connects to your inbox (auto-detects provider)
2. Fetches & displays the latest 10 emails
3. Auto-scans them through Claude with threshold-based routing
4. Drops into an interactive menu

## Security Model

| Data | Sent to Anthropic/Claude? | Sent to Email Provider? | Stored on disk? |
|------|:-:|:-:|:-:|
| Gmail address + App Password | ❌ Never | ✅ TLS to `imap.gmail.com:993` | `.env` only (`.gitignore`'d) |
| `ANTHROPIC_API_KEY` | ✅ (auth header) | ❌ | `.env` only |
| Email `From` / `Subject` / `Date` | ✅ (sanitized) | — | Not persisted |
| Email body | ✅ **only after redaction + truncation** | — | Not persisted |
| Verdict + confidence | ❌ | ❌ | `overrides.jsonl` (subject + sender only) |

`sanitize_for_ai()` in [email_fetcher.py](email_fetcher.py) redacts before every API call:
- OTP / verification codes
- `password:`, `token:`, `api_key:` values
- Credit card numbers, CVV, SSN, Aadhaar, bank accounts
- JWT tokens, reset-link query params

OTP-subject emails are truncated to a 400-char preview before being sent.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        CyberAegis                            │
├──────────────────┬──────────────────────┬───────────────────┤
│   ATTACK side    │    DEFENSE side      │   INTELLIGENCE    │
│                  │                      │                   │
│ phishing_        │ spam_detector.py     │ correlator.py     │
│  generator.py    │ login_detector.py    │ override_log.py   │
│                  │ email_fetcher.py     │                   │
│     ↓            │     ↓                │        ↓          │
│  Claude Opus 4.7 │  Claude Opus 4.7     │  Pattern matching │
│                  │  (structured JSON)   │  + stats          │
└──────────────────┴──────────────────────┴───────────────────┘
```

## Viva talking points

- **Why LLM over regex/Bayesian?** — Claude reads semantically; catches `paypa1.com` lookalike without a keyword list.
- **Why structured outputs?** — Pydantic `Literal` types guarantee valid enums → no parsing crashes in production.
- **Why sanitize before sending?** — Emails can carry OTPs, cards, Aadhaar. Redaction + truncation keeps third-party API exposure minimal.
- **Why the attack demo?** — Proves the dual-use nature of AI (the practical's core theme) in a single end-to-end run.
- **Why the correlator?** — Demonstrates defense-in-depth: two medium-severity events correlate into one critical incident that single detectors would miss.
