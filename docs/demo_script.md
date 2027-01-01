# Firewall Zero — 2-Minute Judge Walkthrough (`FZ-1`)

## Before You Start
1. Start backend: `cd backend && uvicorn app.main:app --reload`
2. Start Flutter app: `cd flutter_app && flutter run -d chrome` (or `-d windows` / Android emulator)

## Script (~2 minutes)

1. **Problem framing (15s) — Dashboard**
   - Point out the 3 integrated models active in the backend: Binary URL MLP (16 features), 4-Class QR/URL MLP (19 features), and Message NLP (English + Hindi/Marathi Devanagari, DistilBERT drop-in slot).
   - Emphasize **hard safety**: the green `INERT — not visited` badge proves zero live HTTP/DNS fetches ever happen.

2. **One-click Demo (30s) — Click `Run Demo`**
   - Firewall Zero automatically loads `phishing_quishing.eml`, decodes the locally generated QR code **offline**, resolves the shortener ONLY via `redirect_map.json`, scores it across all 3 models, scans `auth_logs.csv` with Isolation Forest + impossible-travel rules, and correlates everything into **1 unified incident**.

3. **Hero Screen (30s) — Incidents**
   - Show the banner: **"3 alerts consolidated into 1 incident"**.
   - Walk through the chronological timeline: `email received → QR decoded offline → destination scored → credential window (simulated) → anomalous login (Pune → Frankfurt) → incident opened`.
   - Click **Export HTML Report** to demonstrate the ready-to-share SOC report.

4. **Deep Evidence (20s) — Analysis & Anomalies**
   - Open **Analysis** to show the QR thumbnail, defanged URL, animated risk gauge, **3-Model Breakdown**, and static network-disabled sandbox evidence card.
   - Open **Anomalies** to highlight the **Impossible Travel** visualization (distance, minutes, km/h > 900 km/h).

5. **Honest Metrics & Feedback Loop (25s) — Metrics & Feedback**
   - Show real measured p50/p95 latency (< 2s per alert), confusion matrix, and explicitly point out the **"Internal Synthetic Benchmark"** badge (organizer test set drop-in ready).
   - Mention the analyst feedback loop (**Confirm Phish / False Positive → Retrain Now**) and optional **Run HI/MR Demo** button for Marathi/Hindi quishing.
