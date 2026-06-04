# AWS S3 OSINT Reconnaissance System

## About
A 7-stage hybrid OSINT + GenAI pipeline that, given only a domain name, discovers AWS S3 buckets associated with the target, probes them for public exposure, and uses Gemini to triage the sensitive content of any exposed buckets. Ships with a FastAPI backend, a React/Vite frontend dashboard, and an evaluation harness that benchmarks recall against a real-AWS ground-truth corpus.

## Founders
- Bar Alon
- Matan Micali

## System Architecture

```
                  +-------------------+
   target domain  |   FastAPI backend |   <-- React/Vite frontend (dashboard, live terminal)
   ------------>  |  (src/main.py)    |
                  +---------+---------+
                            |
                            v
   +------------------------------------------------------------+
   |               7-Stage Reconnaissance Pipeline              |
   |               (src/recon/recon_pipeline.py)                |
   +------------------------------------------------------------+
   | Stage 1  Active DNS enumeration  +  Chaos passive DNS      |
   | Stage 2  Favicon MMH3 hash       ->  Shodan origin IPs     |
   | Stage 3  crt.sh / wayback CT logs +  Permutation engine    |
   | Stage 4  Deterministic fuzzing   +  JS scraping            |
   | Stage 5  DNS resolution          +  CNAME hunting          |
   | Stage 6  S3 bucket probing       (200 / 403 / 404)         |
   | Stage 7  Hybrid Risk Analysis    (static triage + Gemini)  |
   +------------------------------------------------------------+
                            |
                            v
                  +-------------------+
                  | MongoDB (results, |
                  | ground truth,     |
                  | eval collections) |
                  +-------------------+
```

## Requirements
- Python 3.x
- Node.js
- MongoDB
- AWS credentials (for evaluation only)
- Gemini API key

## How to Run

### Backend
```bash
cd backend
py -3 -m pip install -r requirements.txt
py -3 -m uvicorn src.main:app --host 127.0.0.1 --port 8010
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```

To start backend and frontend together from the project root:
```bash
npm run install:all
npm run start
```

### Run Evaluation
From the [backend/](backend/) directory:
```bash
# Probe-mode evaluation against the 108-bucket ground-truth corpus
py -3 -m evaluation.run --dataset ground_truth --scan-kind probe

# Pipeline-mode evaluation (full 7-stage pipeline scans)
py -3 -m evaluation.run --dataset ground_truth --scan-kind pipeline

# Populate every evaluation collection (probe scans, baselines,
# reproducibility passes, AI triage audits)
py -3 -m evaluation.populate_all
```

## Tech Stack
- **Backend:** Python 3 + FastAPI + Uvicorn (async pipeline with httpx / aiohttp / aiodns)
- **Frontend:** React 19 + TypeScript + Vite (Recharts, react-simple-maps)
- **Database:** MongoDB (via Motor async driver)
- **AI:** Google Gemini (`google-genai` SDK) for risk triage and executive summaries
- **Cloud:** AWS S3 (target probing) + Terraform-provisioned ground-truth buckets for evaluation
