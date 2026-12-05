# CyberSentinel — Real-Time IP Threat Intelligence & Risk-Scoring Platform

**CAP205 — Next Gen Computing Project 1 (Group-2, Section D2512)**  
**School of Computer Applications, Lovely Professional University**

CyberSentinel is a full-stack academic prototype for on-demand IPv4/IPv6 threat intelligence enrichment, explainable multi-factor risk scoring, and analyst triage.

---

## Architecture Overview

- **Frontend (`frontend/`)**: React 19 + Vite + Recharts + Axios dashboard with Security Overview, IP Intelligence Scanner, Threat History & Comparison, Evidence Drawer, ML Lab, and Dashboard Customization.
- **Backend (`backend/`)**: Python + FastAPI + Uvicorn REST service (`main.py`) integrating:
  - `analyzer.py`: Local IPv4/IPv6 validation and scope classification (`ipaddress`)
  - `threat_intelligence.py`: Server-side AbuseIPDB API v2 reputation lookup and `ipwho.is` geolocation
  - `risk_engine.py`: Explainable 0–100 weighted heuristic risk scoring (`Low`, `Medium`, `High`, `Critical`)
  - `ml_model.py` & `ml_evaluation.py`: Prototype Scikit-Learn Random Forest classifier (150 trees, 1,200 synthetic samples)
  - `database.py` & `models.py`: SQLite (`threat_intelligence.db`) persistence via SQLAlchemy ORM with automatic column migration
  - `elasticsearch_client.py`: Optional SIEM log indexing into Elasticsearch
- **ELK Stack (`elk/`)**: Docker Compose setup for Elasticsearch 8.19.0 and Kibana 8.19.0.

---

## Local Setup & Run Instructions

### 1. Configure Environment Variables
Copy `.env.example` to `.env` in the project root (`cyber-threat-platform/.env`) and add your AbuseIPDB API key:

```env
ABUSEIPDB_API_KEY=your_actual_api_key
```

### 2. Start the Backend (FastAPI)
```bash
cd backend
python -m venv venv
# Windows PowerShell:
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```
API docs will be available at `http://127.0.0.1:8000/docs`.

### 3. Start the Frontend (React + Vite)
```bash
cd frontend
npm install
npm run dev
```
Dashboard will be available at `http://localhost:5173`.

### 4. Optional: Start Elasticsearch & Kibana
```bash
cd elk
docker compose up -d
```
- Elasticsearch: `http://localhost:9200`
- Kibana: `http://localhost:5601`

---

## Team (CAP205 — Group 2)
- **Debajyoti Burman (12503000)** — Backend Development & System Integration
- **Gurkiran Kaur (12504156)** — Frontend Development & UI/UX Design
- **Sachin Kesharwani (12515968)** — Risk Assessment & Database Management
- **Nidhish Bhardwaj (12515272)** — Threat Intelligence & Testing
- **Monis Muzafar (12507627)** — Documentation, Research & Project Coordination
