PHISHSHIELD 2.0 — UPDATED UI PACKAGE

The 2.0 backend, detection engines, ML models, database, API routes and original Flutter source are retained. A new HTML/CSS/JavaScript frontend is included in /frontend. It uses the dark SOC visual system and provides a persistent dark/light theme toggle.

RUN BACKEND (PowerShell):
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

RUN FRONTEND in a second terminal:
cd frontend
py -m http.server 5500
Open http://127.0.0.1:5500

API docs: http://127.0.0.1:8000/docs
Theme toggle is in the top-right and persists in browser local storage. The frontend does not open suspicious URLs.

Note: The HTML frontend is a browser implementation of the same SOC design language, not a pixel-identical Flutter renderer. Verify backend runtime and each workflow on the target laptop before the hackathon demo.
