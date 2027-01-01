# PhishShield 3.0 (FZ-1: Quishing-to-Incident Unified Threat Detection)

A hackathon-grade, offline-safe AI SOC prototype integrating **three detection models** from `c:\Users\User\Desktop\phishing` with **OpenCV/pyzbar QR decoding**, **Isolation Forest + impossible-travel log analytics**, **entity/time correlation**, a **FastAPI + SQLite** backend, and a dark **Flutter 3.x** SOC dashboard.

## Hard Safety Rules
- Zero outbound HTTP/DNS fetches on suspicious URLs (`ALLOW_LIVE_NETWORK_FETCH = False`).
- Shortener "unshortening" uses ONLY the local inert fixture `backend/fixtures/redirect_map.json`.
- QR decoding runs purely offline on image bytes (with automatic OpenCV `QRCodeDetector` fallback when native `libzbar` DLL isn't installed on Windows).
- Landing-page "sandbox" evidence is a static, network-disabled heuristic card.

## Integrated Models (with Drop-in Real-Weight Slots)
1. **Model 1 — Binary Malicious URL MLP** (`malicious-url-detection-using-mlp-99-6-accuracy.ipynb`): 16 lexical features, `32→16→8→1` MLP. Drop real `url.h5` into `backend/ml/artifacts/url.h5` to swap automatically.
2. **Model 2 — 4-Class QR/URL Threat MLP** (`qr-code-malicious-url-detection.ipynb`): 19 lexical features, `StandardScaler + 128→64→4` MLP (`benign`, `defacement`, `phishing`, `malware`). Drop `qr_url_mlp.keras` into `backend/ml/artifacts/`.
3. **Model 3 — Message Spam/Phishing NLP** (`nlp-meets-sms-distilbert-for-spam-detection.ipynb`): Unicode TF-IDF + LogisticRegression (English + Hindi/Marathi Devanagari). Drop fine-tuned Hugging Face `./best_model` into `backend/ml/artifacts/distilbert_spam/` to swap automatically.

> **Benchmark transparency:** Because no raw Kaggle CSVs or exported weight files were present in `c:\Users\User\Desktop\phishing`, prototype models are trained on seeded synthetic + rule-derived datasets and **explicitly labeled everywhere as "Internal Synthetic Benchmark (20% stratified holdout)"**. Drop an organizer CSV into `backend/fixtures/organizer_test_set/` and re-run `python ml/train.py`.

## Quick Start

### 1. Backend (Python 3.11+ / FastAPI)
```bash
cd backend
pip install -r requirements.txt
python fixtures/generate_fixtures.py
python ml/train.py
uvicorn app.main:app --reload
```
- OpenAPI docs: `http://127.0.0.1:8000/docs`
- Health check: `http://127.0.0.1:8000/health`
- Run tests: `python -m pytest -v`

### 2. Frontend (Flutter 3.x / Dart 3)
```bash
cd flutter_app
flutter pub get
flutter run -d chrome     # or -d windows / -d android (set API URL to http://10.0.2.2:8000 on Android emulator)
```

## Documentation
- [Architecture & Pipeline](docs/architecture.md)
- [Log Generation Methodology](docs/log_generation.md)
- [2-Minute Judge Demo Script](docs/demo_script.md)
- [Dataset & Model Card](backend/ml/artifacts/dataset_card.md)
