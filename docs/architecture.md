# Firewall Zero — System Architecture (FZ-1)

## Pipeline Overview

```mermaid
flowchart LR
  subgraph IN["INPUTS"]
    I1["Email (.eml) / Raw Text"]
    I2["QR Code Image"]
    I3["Auth Logs (CSV/JSON)"]
  end

  subgraph PRE["PRE-PROCESS"]
    P1["MIME parse · Text cleanup · URL extract"]
    P2["Offline QR decode (OpenCV / pyzbar)"]
    P3["URL structural parse · Local redirect map"]
    P4["Log normalization"]
  end

  subgraph DET["DETECTION (3 Integrated Models + Anomaly)"]
    D1["Model 1: Binary URL MLP (16 feats)"]
    D2["Model 2: 4-Class QR/URL MLP (19 feats)"]
    D3["Model 3: Message NLP (TF-IDF / DistilBERT slot)"]
    D4["Isolation Forest + Rules (>900 km/h)"]
  end

  subgraph COR["CORRELATION"]
    C1["Entity (recipient ↔ user) + 72h Window"]
    C2["Risk Aggregation · Timeline Builder"]
    C3["3 Raw Alerts → 1 Unified Incident"]
  end

  subgraph OUT["OUTPUT"]
    O1["Flutter AI SOC Dashboard"]
    O2["Evidence & Severity"]
    O3["JSON / HTML Incident Report"]
  end

  I1 --> P1 --> P3
  I1 --> P2 --> P3
  I2 --> P2
  I3 --> P4
  P1 --> D3
  P3 --> D1 & D2
  P4 --> D4
  D1 & D2 & D3 & D4 --> C1 --> C2 --> C3 --> O1 & O2 & O3
```

## Integration of the Three Notebook Models

| # | Notebook in `c:\Users\User\Desktop\phishing` | Adapted FZ-1 Role | Runtime & Drop-in Upgrade Path |
| --- | --- | --- | --- |
| 1 | `malicious-url-detection-using-mlp-99-6-accuracy.ipynb` | Binary malicious URL scorer on exact 16 lexical features (`32→16→8→1`) | Active: `sklearn` MLP (`model1_url_mlp.joblib`) · Drop-in: `artifacts/url.h5` |
| 2 | `qr-code-malicious-url-detection.ipynb` | 4-class URL threat scorer (`benign`, `defacement`, `phishing`, `malware`) on exact 19 features (`StandardScaler + 128→64→4`) paired with offline OpenCV/`pyzbar` QR decoding | Active: `sklearn` MLP (`model2_qr_4class_mlp.joblib`) · Drop-in: `artifacts/qr_url_mlp.keras` |
| 3 | `nlp-meets-sms-distilbert-for-spam-detection.ipynb` | Message spam/urgency phishing classifier (English + Hindi/Marathi Devanagari unicode tokenization) | Active: Unicode TF-IDF + LogReg (`model3_nlp_spam.joblib`) · Drop-in: `artifacts/distilbert_spam/` |

## Hard Safety Architecture

- `app/core/safety.py` enforces `ALLOW_LIVE_NETWORK_FETCH = False`.
- URL "unshortening" resolves exclusively against `backend/fixtures/redirect_map.json`.
- QR decoding runs purely on in-memory bytes via OpenCV/pyzbar.
- Landing-page "sandbox" evidence is a static, network-disabled heuristic card.
- `tests/test_pipeline.py::test_no_outbound_network_calls_during_scan` monkeypatches `socket.create_connection` and `socket.getaddrinfo` to prove zero outbound traffic occurs.
