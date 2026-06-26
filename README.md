# 🔐 Threat Intel Dashboard

> AI-powered web dashboard for security log analysis — upload any log file and get instant visual threat intelligence. 100% offline using Qwen3.6 via Ollama.

![Python](https://img.shields.io/badge/Python-3.13-blue?logo=python)
![Flask](https://img.shields.io/badge/Flask-3.1-black?logo=flask)
![AI](https://img.shields.io/badge/AI-Qwen3.6_Local-red)
![Status](https://img.shields.io/badge/Status-Live-brightgreen)

---

## 🧠 What This Does

Most AI security tools send your logs to the cloud — which is itself a security risk.  
This dashboard runs **100% locally** — your data never leaves your machine.

---

## 📊 Dashboard Features

- ✅ **Drag & drop** log file upload via browser
- ✅ **AI threat assessment** per suspicious entry (local Qwen3.6)
- ✅ **Visual pie chart** — threat level distribution
- ✅ **Color-coded cards** — CRITICAL / HIGH / MEDIUM / LOW
- ✅ **SOC-style analysis** — type, explanation, recommended action
- ✅ **Zero cloud dependency** — works fully offline

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.13 + Flask 3.1 |
| AI Engine | Ollama + Qwen3.6 (23B, local) |
| Frontend | HTML + Bootstrap 5 + Chart.js |
| Security | Privacy-first, offline inference |

---

## ⚙️ Setup

### Prerequisites
- [Ollama](https://ollama.com) installed and running
- Qwen3.6 pulled: `ollama pull qwen3.6`
- Python 3.10+

### Install & Run

```bash
git clone https://github.com/Aceknight4/threat-intel-dashboard.git
cd threat-intel-dashboard
pip install flask ollama
python app.py
```

Open browser: `http://localhost:5000`

---

## 🔍 Sample Detections

| Threat | Level | Description |
|---|---|---|
| Mimikatz / LSASS dump | 🔴 CRITICAL | Credential dumping on domain controller |
| Ransomware file encryption | 🔴 CRITICAL | 847 files encrypted |
| PowerShell encoded command | 🔴 CRITICAL | Fileless malware execution |
| Lateral movement via SMB | 🔴 CRITICAL | Active intrusion spreading |
| Reverse shell port 4444 | 🟠 HIGH | C2 connection established |
| Data exfiltration (2.3GB) | 🟠 HIGH | Active data theft |
| Suspicious DNS beacon | 🟡 MEDIUM | C2 callback to malware domain |

---

## 🗂️ Project Structure

threat-intel-dashboard/

├── templates/

│   ├── index.html        # Upload page

│   └── results.html      # Dashboard + pie chart

├── uploads/              # Temporary log storage

├── app.py                # Flask backend + AI analysis

├── .gitignore

└── README.md



---

## 👤 Author

**Anel — Aceknight4**  
B.Tech Network & Security | CUIB, Cameroon  
Targeting: SOC Analyst · Security Automation · AI Security Engineer

[![GitHub](https://img.shields.io/badge/GitHub-Aceknight4-black?logo=github)](https://github.com/Aceknight4)

---

## 🔗 Related Projects

- [local-ai-log-analyzer](https://github.com/Aceknight4/local-ai-log-analyzer) — CLI version of this tool