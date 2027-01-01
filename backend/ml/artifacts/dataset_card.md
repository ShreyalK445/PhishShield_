# Firewall Zero — Dataset & Model Card

> Generated: 2026-12-30T11:15:29+00:00
> Benchmark Label: **Internal Synthetic Benchmark (20% stratified holdout)**

## 1. Integrated Models (from `c:\Users\User\Desktop\phishing`)

| Model | Source Notebook | Architecture | Features | Drop-in Real Weights Path |
| --- | --- | --- | --- | --- |
| Model 1 | `malicious-url-detection-using-mlp-99-6-accuracy.ipynb` | MLP `32 → 16 → 8 → 1` (binary) | 16 lexical URL features | `backend/ml/artifacts/url.h5` |
| Model 2 | `qr-code-malicious-url-detection.ipynb` | StandardScaler + MLP `128 → 64 → 4` | 19 lexical URL features (`benign`, `defacement`, `phishing`, `malware`) | `backend/ml/artifacts/qr_url_mlp.keras` |
| Model 3 | `nlp-meets-sms-distilbert-for-spam-detection.ipynb` | Unicode TF-IDF + LogisticRegression (DistilBERT-compatible interface) | Word + char n-grams (English + Hindi/Marathi Devanagari) | `backend/ml/artifacts/distilbert_spam/` |

## 2. Dataset Provenance

- **Status:** Synthetic + rule-derived prototype datasets (no raw CSVs/weights supplied).
- **URL dataset size:** 1040 rows (balanced 4-class: benign / defacement / phishing / malware).
- **Message dataset size:** 378 rows (balanced ham/spam including Hindi/Marathi Devanagari samples and borderline noise).
- **Split:** Stratified 80% train / 20% holdout (`random_state=42`).
- **License / Ethics:** Synthesized locally using inert fictional domains; zero live malicious URLs crawled or visited.

## 3. Evaluation Summary (Internal Synthetic Benchmark (20% stratified holdout))

- **Combined Precision:** 1.0000
- **Combined Recall:** 1.0000
- **Combined F1:** 1.0000
- **False Positive Rate (FPR):** 0.0000
- **ROC AUC:** 1.0000
- **Correlation Scenario Accuracy:** 1.0000 (6 scenarios)

## 4. Limitations

- Prototype metrics reflect an internal synthetic holdout, NOT a real-world PhishTank/UCI/organizer benchmark.
- Regional (Hindi/Marathi) coverage uses Devanagari unicode tokenization and keyword cues; swap in a fine-tuned multilingual transformer (`distilbert_spam/` or IndicBERT) for production recall.
