import os
import re
import json
from datetime import datetime
from typing import List, Optional
import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

app = FastAPI(title="Pause & Spot - Two-Layer Scam Shield API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Baza de date în memorie (pentru MVP / Hackathon) ---
TRUSTED_WHITELIST = {"+40 722 111 222", "Andrei (Son)", "Maria (Sister)"}
BLOCKED_NUMBERS = set()
BLOCKED_LOG = []
INBOX_MESSAGES = []


# --- Modele de date ---
class IncomingMessage(BaseModel):
    sender: str
    channel: str = "SMS"  # SMS, WhatsApp, Email
    text: str
    auto_shield_enabled: bool = True


class UnblockRequest(BaseModel):
    sender: str


class WhitelistRequest(BaseModel):
    sender: str


# --- Motorul Heuristic / Reguli Rapide (Pasul A) ---
URGENCY_PATTERNS = [
    r"\b(urgent|immediately|within \d+ (min|mins|minutes|hours)|today|suspended|blocked|expire|last chance|alert)\b",
    r"\b(urgent|imediat|suspendat|blocat|expir[aă]|în \d+ (min|minute|ore))\b",
]
FINANCIAL_PATTERNS = [
    r"\b(bank|card|iban|transfer|invoice|fee|pay|€|\$|eur|ron|account|password|pin|verify|confirm your identity)\b",
    r"\b(banc[aă]|card|transfer|factur[aă]|pl[aă]te[sș]te|cont|parol[aă]|verificare)\b",
]
SUSPICIOUS_LINK_PATTERNS = [
    r"(https?://\S+|www\.\S+|\b[a-z0-9-]+\.(xyz|info|top|click|site|online|club|vip)\b|bit\.ly/\S+)"
]
IMPERSONATION_PATTERNS = [
    r"\b(hi mom|hi dad|my phone fell|new number|temporary number|friend'?s number|broken phone)\b",
    r"\b(bun[aă] mam[aă]|bun[aă] tat[aă]|telefonul în ap[aă]|num[aă]r nou|telefon stricat)\b",
]
INVESTMENT_PATTERNS = [
    r"\b(guaranteed|turn €?\d+ into|only \d+ spots left|ai energy|crypto profit|double your money)\b",
]


def run_rule_engine(text: str):
    score = 0
    flags = []
    matched_phrases = []

    def check(patterns, points, label):
        nonlocal score
        for pattern in patterns:
            matches = re.findall(pattern, text, flags=re.IGNORECASE)
            if matches:
                score += points
                flags.append(label)
                for m in matches:
                    phrase = m[0] if isinstance(m, tuple) else m
                    if phrase and phrase.lower() not in [p.lower() for p in matched_phrases]:
                        matched_phrases.append(phrase)
                break

    check(URGENCY_PATTERNS, 28, "Urgency / Fear trap detected")
    check(FINANCIAL_PATTERNS, 25, "Financial or sensitive data request")
    check(SUSPICIOUS_LINK_PATTERNS, 40, "Suspicious or unofficial web link")
    check(IMPERSONATION_PATTERNS, 35, "Family impersonation pattern ('new number')")
    check(INVESTMENT_PATTERNS, 45, "Unrealistic profit / fake scarcity")

    score = min(score, 99)
    return score, flags, matched_phrases


# --- Clasificator AI Opțional (Pasul B - Gemini API dacă există cheie) ---
async def run_ai_classifier(text: str, channel: str):
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None

    prompt = (
        "You are a cybersecurity scam detector for adults aged 45-50+. "
        "Analyze the following message and return ONLY valid JSON with keys: "
        '"risk_score" (integer 0-100), "flags" (list of max 3 short plain-language red flags), '
        'and "matched_phrases" (list of exact suspicious substrings from the message).\n'
        f"Channel: {channel}\nMessage: {text}"
    )

    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-2.0-flash:generateContent?key={api_key}"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json"},
    }

    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.post(url, json=payload)
            if resp.status_code == 200:
                data = resp.json()
                raw = data["candidates"][0]["content"]["parts"][0]["text"]
                parsed = json.loads(raw)
                return (
                    int(parsed.get("risk_score", 0)),
                    parsed.get("flags", []),
                    parsed.get("matched_phrases", []),
                )
    except Exception:
        return None
    return None


# --- Endpoint-uri API ---
@app.get("/")
def serve_frontend():
    return FileResponse("index.html")


@app.post("/api/evaluate")
async def evaluate_message(msg: IncomingMessage):
    timestamp = datetime.now().strftime("%H:%M:%S")

    # 1. Verificare Whitelist (contacte sigure)
    if msg.sender in TRUSTED_WHITELIST:
        entry = {
            "sender": msg.sender,
            "channel": msg.channel,
            "text": msg.text,
            "risk_score": 0,
            "action": "ALLOW",
            "flags": ["Sender is in your Trusted Whitelist"],
            "matched_phrases": [],
            "engine": "Whitelist",
            "time": timestamp,
        }
        INBOX_MESSAGES.insert(0, entry)
        return entry

    # 2. Verificare dacă numărul este deja blocat
    if msg.sender in BLOCKED_NUMBERS and msg.auto_shield_enabled:
        entry = {
            "sender": msg.sender,
            "channel": msg.channel,
            "text": msg.text,
            "risk_score": 99,
            "action": "AUTO_BLOCK",
            "flags": ["Sender was previously blocked by Auto-Shield"],
            "matched_phrases": [],
            "engine": "Blacklist",
            "time": timestamp,
        }
        BLOCKED_LOG.insert(0, entry)
        return entry

    # 3. Motor Hibrid: Reguli + AI (dacă GEMINI_API_KEY este configurat)
    rule_score, rule_flags, rule_phrases = run_rule_engine(msg.text)
    ai_result = await run_ai_classifier(msg.text, msg.channel)

    if ai_result:
        ai_score, ai_flags, ai_phrases = ai_result
        final_score = max(rule_score, ai_score)
        final_flags = ai_flags if ai_flags else rule_flags
        final_phrases = ai_phrases if ai_phrases else rule_phrases
        engine_used = "Hybrid (Rules + Gemini AI)"
    else:
        final_score = rule_score
        final_flags = rule_flags
        final_phrases = rule_phrases
        engine_used = "Local Heuristic Engine"

    # 4. Decizia pe praguri (Thresholds)
    if final_score >= 85 and msg.auto_shield_enabled:
        action = "AUTO_BLOCK"
        BLOCKED_NUMBERS.add(msg.sender)
        result = {
            "sender": msg.sender,
            "channel": msg.channel,
            "text": msg.text,
            "risk_score": final_score,
            "action": action,
            "flags": final_flags,
            "matched_phrases": final_phrases,
            "engine": engine_used,
            "time": timestamp,
        }
        BLOCKED_LOG.insert(0, result)
    elif final_score >= 45:
        action = "TRIGGER_PAUSE_AND_SPOT"
        result = {
            "sender": msg.sender,
            "channel": msg.channel,
            "text": msg.text,
            "risk_score": final_score,
            "action": action,
            "flags": final_flags,
            "matched_phrases": final_phrases,
            "engine": engine_used,
            "time": timestamp,
        }
    else:
        action = "ALLOW"
        result = {
            "sender": msg.sender,
            "channel": msg.channel,
            "text": msg.text,
            "risk_score": final_score,
            "action": action,
            "flags": final_flags if final_flags else ["No scam patterns detected"],
            "matched_phrases": [],
            "engine": engine_used,
            "time": timestamp,
        }
        INBOX_MESSAGES.insert(0, result)

    return result


@app.get("/api/state")
def get_state():
    return {
        "blocked_log": BLOCKED_LOG,
        "blocked_numbers": list(BLOCKED_NUMBERS),
        "inbox": INBOX_MESSAGES,
        "whitelist": list(TRUSTED_WHITELIST),
    }


@app.post("/api/unblock")
def unblock_sender(req: UnblockRequest):
    BLOCKED_NUMBERS.discard(req.sender)
    global BLOCKED_LOG
    BLOCKED_LOG = [item for item in BLOCKED_LOG if item["sender"] != req.sender]
    return {"status": "unblocked", "sender": req.sender}


@app.post("/api/whitelist")
def add_to_whitelist(req: WhitelistRequest):
    TRUSTED_WHITELIST.add(req.sender)
    BLOCKED_NUMBERS.discard(req.sender)
    return {"status": "whitelisted", "whitelist": list(TRUSTED_WHITELIST)}