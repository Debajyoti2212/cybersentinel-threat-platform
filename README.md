<div align="center">

# 🛡️ CyberSentinel
### *A Software-Based Real-Time IP Threat Intelligence & Risk-Scoring Platform*

[![Course](https://img.shields.io/badge/CAP205-Next%20Gen%20Computing%20Project%201-1B365D?style=for-the-badge)](https://github.com/Debajyoti2212/cybersentinel-threat-platform)
[![Section](https://img.shields.io/badge/Section-D1P2512%20%7C%20Group--2-0F766E?style=for-the-badge)](https://github.com/Debajyoti2212/cybersentinel-threat-platform)
[![University](https://img.shields.io/badge/LPU-School%20of%20Computer%20Applications-EA580C?style=for-the-badge)](https://github.com/Debajyoti2212/cybersentinel-threat-platform)

<br/>

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.141.1-009688?style=flat-square&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-19.2.8-61DAFB?style=flat-square&logo=react&logoColor=black)
![Vite](https://img.shields.io/badge/Vite-8.2.2-646CFF?style=flat-square&logo=vite&logoColor=white)
![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-1.9.0-F7931E?style=flat-square&logo=scikitlearn&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-SQLAlchemy%202.0-003B57?style=flat-square&logo=sqlite&logoColor=white)
![Elasticsearch](https://img.shields.io/badge/ELK%20Stack-8.19.0-005571?style=flat-square&logo=elasticsearch&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white)

</div>

---

> [!NOTE]
> **Academic Project Context:** Developed under **CAP205 — Next Gen Computing Project 1** at **Lovely Professional University, Punjab** (BCA AI & ML, Section **D1P2512**, **Group-2**), under the supervision of **Dr. Wasiur Rhmann**.

## 📌 Overview

**CyberSentinel** is a modular full-stack cybersecurity triage prototype designed for contextual assessment of potentially malicious **IPv4** and **IPv6** addresses. Rather than relying on a single opaque score, it combines local IP structural validation, live external threat intelligence (**AbuseIPDB API v2**), geographic enrichment (**ipwho.is**), an explainable **0–100 heuristic risk-scoring engine**, a prototype **Random Forest ML classifier**, persistent **SQLite** case storage, and optional **Elasticsearch + Kibana (ELK)** log indexing.

---

## ✨ Key Capabilities

| Feature | Module | What It Does |
| :--- | :--- | :--- |
| 🔍 **Local IP Inspection** | [`analyzer.py`](backend/analyzer.py) | Validates IPv4/IPv6 syntax and detects private, loopback, reserved, and unspecified ranges before external calls. |
| 🌐 **Threat & Geo Enrichment** | [`threat_intelligence.py`](backend/threat_intelligence.py) | Queries **AbuseIPDB v2** (90-day abuse confidence, report count, ISP, Tor status) and **ipwho.is** (city, country, coordinates). |
| ⚖️ **Explainable Risk Engine** | [`risk_engine.py`](backend/risk_engine.py) | Computes a transparent **0–100** score with itemized point breakdown, severity band, and human-readable reasons. |
| 🤖 **Prototype ML Classifier** | [`ml_model.py`](backend/ml_model.py) | Trains a 150-tree **Random Forest** classifier on 1,200 synthetic samples to predict severity with confidence %. |
| 📊 **ML Lab Benchmarking** | [`ml_evaluation.py`](backend/ml_evaluation.py) | Evaluates an 80/20 stratified split (960 train / 240 test) reporting Accuracy, Precision, Recall, F1, and Confusion Matrix. |
| 🗄️ **Persistent Case Storage** | [`database.py`](backend/database.py), [`models.py`](backend/models.py) | Stores full evidence JSON, coordinates, analyst notes, and tags in SQLite with automatic column migration. |
| 📦 **Enterprise SIEM Indexing** | [`elasticsearch_client.py`](backend/elasticsearch_client.py) | Optionally ships analyzed threat records into Elasticsearch (`cybersentinel-threats`) for Kibana exploration. |
| 🖥️ **Interactive React Dashboard** | [`App.jsx`](frontend/src/App.jsx) | Multi-view SPA featuring **Overview**, **Scanner**, **History**, **IP Comparison**, **ML Lab**, **Customize**, and **Evidence Drawer**. |

---

## 🏗️ System Architecture & Workflow

```mermaid
flowchart LR
    U(["👤 Security Analyst"]) --> FE["⚛️ React 19 Dashboard<br/>Vite · Recharts · Axios<br/>(:5173)"]
    FE -->|REST JSON| API["⚡ FastAPI Backend<br/>main.py · Uvicorn<br/>(:8000)"]

    API --> LOC["🛡️ Local IP Analyzer<br/>analyzer.py"]
    API --> TI["🌐 Threat Intel & Geo<br/>AbuseIPDB v2 + ipwho.is"]
    LOC --> RISK["⚖️ Heuristic Risk Engine<br/>0–100 Score & Breakdown"]
    TI --> RISK
    RISK --> ML["🤖 Random Forest ML<br/>150 Trees · Severity + %"]

    API --> DB[("🗄️ SQLite + SQLAlchemy<br/>threat_intelligence.db")]
    API -.->|Optional SIEM| ES["📈 Elasticsearch & Kibana<br/>(:9200 / :5601)"]

    style U fill:#1B365D,color:#fff,stroke:#1B365D
    style FE fill:#0284C7,color:#fff,stroke:#0369A1
    style API fill:#0F766E,color:#fff,stroke:#115E59
    style RISK fill:#B45309,color:#fff,stroke:#92400E
    style ML fill:#6D28D9,color:#fff,stroke:#5B21B6
    style DB fill:#334155,color:#fff,stroke:#1E293B
    style ES fill:#475569,color:#fff,stroke:#334155
```

---

## ⚖️ Heuristic Risk-Scoring Formula (`risk_engine.py`)

Every analyzed IP receives a bounded **0–100** risk score built from four transparent signals:

| Factor | Max Points | Calculation Rule |
| :--- | :---: | :--- |
| **AbuseIPDB Confidence** | **70 pts** | `round(abuse_confidence_score × 0.70)` |
| **Tor Exit Node Status** | **15 pts** | `+15` if `is_tor == True`, otherwise `0` |
| **Abuse Report Volume** | **10 pts** | `≥ 100` reports → `+10` \| `≥ 20` → `+5` \| `> 0` → `+2` |
| **Local IP Analysis** | **5 pts** | `round(local_risk_score × 0.05)` |

- **Severity Bands:** `0–29` **Low** · `30–59` **Medium** · `60–79` **High** · `80–100` **Critical**
- **Classification:** `≥ 60` → `SUSPICIOUS` · `< 60` → `LOW_RISK`
- **Graceful Fallback:** If AbuseIPDB is unreachable or unconfigured, confidence drops from `90` to `60` and unavailable provider status is surfaced explicitly.

---

## 🔌 REST API Endpoints (`backend/main.py`)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Health greeting confirming CyberSentinel API is online. |
| `GET` | `/health` | Returns API and SQLite database connectivity status. |
| `POST` | `/analyze` | Runs full IP pipeline (validation, AbuseIPDB, geo, risk engine, ML, SQLite save, ES index). |
| `GET` | `/threats` | Lists all stored threat investigations ordered newest first. |
| `PATCH` | `/threats/{threat_id}/case` | Updates `analyst_notes` and deduplicated `tags` (up to 12) on a threat record. |
| `GET` | `/ml-metrics` | Evaluates Random Forest (80/20 split) and returns Accuracy, Precision, Recall, F1 & Confusion Matrix. |
| `GET` | `/analytics` | Returns aggregate scan counts, severity distribution, and risk-score statistics. |

---

## 📂 Repository Structure

```text
cyber-threat-platform/
├── .env.example                    # Template for required environment variables
├── .gitignore                      # Excludes .env, venv/, *.db, __pycache__/
├── README.md
├── backend/
│   ├── main.py                     # FastAPI server, CORS, orchestration & REST endpoints
│   ├── analyzer.py                 # Local IPv4/IPv6 syntax & scope checker
│   ├── threat_intelligence.py      # AbuseIPDB API v2 & ipwho.is HTTPX client
│   ├── risk_engine.py              # Multi-factor 0–100 heuristic risk scorer
│   ├── ml_model.py                 # Random Forest model & synthetic training generator
│   ├── ml_evaluation.py            # CLI evaluation script for ML metrics
│   ├── database.py                 # SQLAlchemy SQLite engine & auto column migration
│   ├── models.py                   # Threat ORM table schema
│   ├── elasticsearch_client.py     # Elasticsearch 8.x log indexer
│   └── requirements.txt            # Pinned Python dependencies
├── elk/
│   └── docker-compose.yml          # Single-node Elasticsearch + Kibana 8.19.0 setup
└── frontend/
    ├── package.json                # React 19, Vite 8, Recharts 3, Axios
    ├── vite.config.js
    └── src/
        ├── App.jsx                 # Dashboard, Scanner, History, Comparison, ML Lab & Drawer
        ├── App.css
        └── main.jsx
```

---

## 🚀 Getting Started

### 1️⃣ Configure Environment Variables
Create a `.env` file in `cyber-threat-platform/` using `.env.example`:

```env
ABUSEIPDB_API_KEY=your_actual_abuseipdb_api_key
```

> [!IMPORTANT]
> Never commit `.env` to version control. It is already ignored in `.gitignore`.

### 2️⃣ Start the Backend (FastAPI)
```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```
- Backend API: `http://127.0.0.1:8000`
- Interactive Swagger Docs: `http://127.0.0.1:8000/docs`

### 3️⃣ Start the Frontend (React + Vite)
```powershell
cd frontend
npm install
npm run dev
```
- Dashboard URL: `http://localhost:5173`

### 4️⃣ Optional: Start Elasticsearch & Kibana (ELK Stack)
```powershell
cd elk
docker compose up -d
```
- Elasticsearch: `http://localhost:9200`
- Kibana: `http://localhost:5601`

---

## 👥 Team & Contributions (Section `D1P2512` · Group-2)

| Member | Reg. No. | Role | Primary Responsibilities |
| :--- | :---: | :--- | :--- |
| **Debajyoti Burman** | `12503000` | **Backend Development & System Integration** | FastAPI REST APIs (`main.py`), AbuseIPDB & `ipwho.is` integration, risk engine & ML wiring, SQLite ORM & migrations, Elasticsearch indexing. |
| **Gurkiran Kaur** | `12504156` | **Frontend Development & UI/UX Design** | React dashboard views, scanner UI, history filters & comparison view, Recharts visualizations, API integration. |
| **Sachin Kesharwani** | `12515968` | **Risk Assessment & Database Management** | Risk-scoring logic design, severity band definitions, SQLite data modeling and verification. |
| **Nidhish Bhardwaj** | `12515272` | **Threat Intelligence & Testing** | External indicator interpretation, abuse report analysis, end-to-end functional testing and debugging. |
| **Monis Muzafar** | `12507627` | **Documentation, Research & Coordination** | Literature review, architecture documentation, conference paper preparation, milestone coordination. |

---

## ⚠️ Scope & Prototype Limitations

- **Analyst Triage Only:** Designed as an educational/triage prototype—does not perform automated firewall blocking, packet capture, or multi-tenant authentication.
- **Synthetic ML Training Data:** The Random Forest classifier (`ml_model.py`) trains on **1,200 synthetically generated samples** (`79.17%` test accuracy on 240 held-out samples in `ml_evaluation.py`) to demonstrate ML integration; real-world detection calibration requires a labeled production dataset.
- **Single Primary Reputation Source:** Inherits AbuseIPDB coverage, quotas, and shared-IP/VPN caveats.
