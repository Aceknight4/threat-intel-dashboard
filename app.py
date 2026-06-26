# ============================================================
# threat-intel-dashboard/app.py
# Project: AI Threat Intelligence Dashboard
# Author: Anel (Aceknight4)
# Description: Flask web app that accepts log file uploads,
#              runs AI threat analysis using local Qwen3.6,
#              and displays a visual threat dashboard.
# ============================================================

from flask import Flask, render_template, request, jsonify, send_file
import ollama
import os
import json
from datetime import datetime

app = Flask(__name__)

# ── CONFIGURATION ─────────────────────────────────────────────
MODEL_NAME   = "qwen3.6"
UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

SUSPICIOUS_KEYWORDS = [
    "warning", "error", "critical",
    "failed login", "malware", "port scan",
    "powershell", "encoded", "bypass",
    "outbound traffic", "locked", "unauthorized",
    "denied", "attack", "suspicious", "brute"
]
# ──────────────────────────────────────────────────────────────


def filter_suspicious(lines):
    """Filter log lines containing suspicious keywords."""
    suspicious = []
    for line in lines:
        line_lower = line.lower()
        for keyword in SUSPICIOUS_KEYWORDS:
            if keyword in line_lower:
                suspicious.append(line.strip())
                break
    return suspicious


def analyze_with_ai(log_entry):
    """Send one log entry to local AI and get structured assessment."""
    prompt = f"""
You are a senior SOC analyst. Analyze this security log entry.

LOG ENTRY:
{log_entry}

Respond ONLY in this exact JSON format, no extra text:
{{
  "threat_level": "LOW" or "MEDIUM" or "HIGH" or "CRITICAL",
  "threat_type": "short name e.g. Brute Force",
  "explanation": "1-2 sentences explaining what happened",
  "action": "1 sentence recommended response"
}}
"""
    response = ollama.chat(
        model=MODEL_NAME,
        messages=[{"role": "user", "content": prompt}]
    )
    
    # Parse the AI response as JSON
    raw = response["message"]["content"].strip()
    
    # Clean up common AI formatting issues
    if "```json" in raw:
        raw = raw.split("```json")[1].split("```")[0].strip()
    elif "```" in raw:
        raw = raw.split("```")[1].split("```")[0].strip()
    
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        # Fallback if AI doesn't return perfect JSON
        return {
            "threat_level": "UNKNOWN",
            "threat_type": "Parse Error",
            "explanation": raw[:200],
            "action": "Manual review required."
        }


# ── ROUTES ────────────────────────────────────────────────────

@app.route("/")
def index():
    """Home page — file upload form."""
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Receives uploaded log file, runs AI analysis,
    returns results to the dashboard page.
    """
    # Check a file was uploaded
    if "logfile" not in request.files:
        return "No file uploaded", 400

    file = request.files["logfile"]
    if file.filename == "":
        return "No file selected", 400

    # Save the uploaded file
    filepath = os.path.join(UPLOAD_FOLDER, "uploaded.log")
    file.save(filepath)

    # Read and filter the log
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()

    suspicious_lines = filter_suspicious(lines)

    if not suspicious_lines:
        return render_template(
            "results.html",
            findings=[],
            summary={"total": 0, "critical": 0, "high": 0,
                     "medium": 0, "low": 0},
            filename=file.filename,
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            total_lines=len(lines)
        )

    # Run AI analysis on each suspicious line
    findings = []
    for entry in suspicious_lines:
        assessment = analyze_with_ai(entry)
        findings.append({
            "log_entry": entry,
            "threat_level": assessment.get("threat_level", "UNKNOWN"),
            "threat_type": assessment.get("threat_type", "Unknown"),
            "explanation": assessment.get("explanation", ""),
            "action": assessment.get("action", "")
        })

    # Build summary counts
    summary = {
        "total": len(findings),
        "critical": sum(1 for f in findings if f["threat_level"] == "CRITICAL"),
        "high":     sum(1 for f in findings if f["threat_level"] == "HIGH"),
        "medium":   sum(1 for f in findings if f["threat_level"] == "MEDIUM"),
        "low":      sum(1 for f in findings if f["threat_level"] == "LOW"),
    }

    return render_template(
        "results.html",
        findings=findings,
        summary=summary,
        filename=file.filename,
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        total_lines=len(lines)
    )


if __name__ == "__main__":
    print("\n" + "="*50)
    print("  🔐 Threat Intel Dashboard")
    print("  Open: http://localhost:5000")
    print("="*50 + "\n")
    app.run(debug=True, port=5000)