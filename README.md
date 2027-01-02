# PhishShield

**AI/ML-Assisted Phishing Detection and Cybersecurity Monitoring
Prototype**\
**Challenge:** INCURSION 2027 · FZ-1 --- Firewall Zero\
**Team:** TechNova

PhishShield is a locally executable cybersecurity monitoring prototype
that brings several phishing and authentication-security checks into one
browser-based dashboard. It inspects message text, URLs and QR-code
payloads, analyses uploaded authentication logs, stores scan evidence in
SQLite, and groups records that share indicators for human review.

The application is designed to help an individual user or an IT/support
analyst understand why an input may be suspicious. It provides risk
scores, risk bands, explanatory reasons and indicators. It is an
investigation aid---not an automatic blocking system or a production
security service.

------------------------------------------------------------------------

## Contents

-   [What it does](#what-it-does)
-   [Architecture](#architecture)
-   [Technology stack](#technology-stack)
-   [Project structure](#project-structure)
-   [Requirements](#requirements)
-   [Run locally on Windows](#run-locally-on-windows)
-   [Using the dashboard](#using-the-dashboard)
-   [Attack-chain demonstration](#attack-chain-demonstration)
-   [API reference](#api-reference)
-   [Model and evaluation](#model-and-evaluation)
-   [Troubleshooting](#troubleshooting)
-   [Security, privacy and
    limitations](#security-privacy-and-limitations)
-   [Future work](#future-work)
-   [Team](#team)

------------------------------------------------------------------------

## What it does

### 1. Phishing-message screening

The user submits message text. The backend checks for selected urgency,
account-verification and credential-related phrases, including a limited
set of English, Hindi and Marathi terms. URLs found in the message are
also inspected. The current message detector is **rule/keyword-based**,
not a trained multilingual NLP model.

### 2. URL risk inspection

The user submits a URL for inspection. PhishShield does not open or
visit the destination. It checks URL structure for indicators such as
non-HTTPS schemes, known shorteners, unusually long hostnames, multiple
hyphens/subdomains, encoded-looking components and account-verification
wording. A bundled character n-gram / Logistic Regression classifier can
add a model-based malicious probability when its artifact loads
successfully.

### 3. QR-code / quishing inspection

The web interface can decode an uploaded or selected QR image in
browsers that support the `BarcodeDetector` API. The decoded payload is
sent to the backend for inspection; the destination is **not
automatically opened**. The user can also enter a decoded payload
manually if browser QR decoding is unavailable. The attack-chain
workflow can separately decode QR images embedded in an `.eml` file
using OpenCV.

### 4. Authentication-log anomaly analysis

The user uploads a CSV authentication log. The backend checks supported
patterns such as repeated failed attempts, unusual access times and
other rule-based indicators. An Isolation Forest routine is available
when the log contains at least eight distinct source IP addresses;
otherwise, rule-based checks are used. This is a prototype analysis of
the supplied log fields, not a live identity-provider integration.

### 5. Incident correlation and attack-chain review

Evidence records can be grouped when they share indicators such as a
domain, URL, IP address or username. The dedicated attack-chain workflow
accepts an email file and authentication logs and checks whether a
suspicious email/QR lure and a subsequent anomalous login may be
related. This is a heuristic association for analyst review; it does not
prove that a person scanned a QR code or clicked a link.

### 6. Evidence and dashboard

Scan evidence and incident records are stored in a local SQLite database
created automatically in `backend/data/`. The dashboard provides
summary, evidence and incident views. The frontend includes light/dark
appearance controls, with the selected theme saved in the browser.

------------------------------------------------------------------------

## Architecture

``` text
User / Analyst
      |
      v
HTML + CSS + JavaScript Dashboard
      |  HTTP requests (JSON / multipart uploads)
      v
Python Flask REST API
      |
      +--> Message screening (keyword/rule based)
      |
      +--> URL inspection (heuristics + trained URL classifier)
      |
      +--> QR payload inspection
      |
      +--> Authentication CSV analysis
      |
      v
Local SQLite evidence store
      |
      v
Shared-indicator correlation
      |
      v
Dashboard: evidence, incidents and attack-chain review
```

The frontend is a static HTML/CSS/JavaScript application. It does not
require React, Vite, Node.js or a frontend build step. The Flask API
runs locally and the browser communicates with it at
`http://127.0.0.1:5000/api`.

------------------------------------------------------------------------

## Technology stack

  -----------------------------------------------------------------------
  Component               Technology              Purpose
  ----------------------- ----------------------- -----------------------
  Frontend                HTML5, CSS3, JavaScript Dashboard, forms,
                                                  results, navigation and
                                                  themes

  Backend                 Python, Flask           API routes and analysis
                                                  orchestration

  API support             Flask-CORS              Browser-to-local-API
                                                  requests

  URL model               scikit-learn, TF-IDF    URL classification
                          character n-grams,      
                          Logistic Regression     

  Log anomaly routine     scikit-learn Isolation  Optional source-IP
                          Forest                  behaviour anomaly
                                                  analysis

  QR processing           Browser                 QR decoding in
                          `BarcodeDetector`,      supported browser /
                          OpenCV, NumPy           email workflow

  Model persistence       joblib                  Loading the bundled URL
                                                  model

  Evidence storage        SQLite                  Local scan evidence and
                                                  incident records

  Data handling           Python CSV / standard   Message, URL and
                          library                 authentication-log
                                                  processing

  Development             VS Code, Git, GitHub    Editing and source
                                                  control
  -----------------------------------------------------------------------

The exact Python package requirements are listed in
`backend/requirements.txt`.

------------------------------------------------------------------------

## Project structure

``` text
PhishShield_Complete_Project/
│
├── frontend/
│   ├── index.html              # Dashboard structure
│   ├── style.css               # Layout, responsive styles and themes
│   ├── script.js               # UI behaviour and Flask API calls
│   └── README.txt              # Frontend-specific run notes
│
├── backend/
│   ├── app.py                  # Flask application and API endpoints
│   ├── ml.py                   # URL model loading and anomaly routine
│   ├── chain.py                # Email-to-login attack-chain analysis
│   ├── url_model.joblib        # Bundled trained URL classifier
│   └── requirements.txt        # Python dependencies
│
├── sample-data/
│   ├── authentication_logs.csv # Sample authentication log
│   ├── chain_logs.csv          # Synthetic attack-chain log
│   ├── quishing.eml            # Synthetic email with QR image
│   └── hindi_marathi_messages.txt
│
├── docs/
│   ├── ARCHITECTURE.md
│   └── TESTING.md
│
├── train.py                    # Optional URL model training script
├── evaluate.py                 # Evaluation helper for labelled CSV input
├── eval_chain.py               # Synthetic chain scenario evaluation
├── make_demo.py                # Prepares the attack-chain demo scenario
├── start_frontend.bat          # Opens the frontend
├── METRICS.md                  # Evaluation snapshot and caveats
├── PROJECT_OVERVIEW.txt
├── JUDGE_QA.md
└── README.md
```

The SQLite database is generated at runtime under `backend/data/`. It is
not required to be present in the repository.

------------------------------------------------------------------------

## Requirements

-   Windows 10/11 (the commands below use PowerShell).
-   Python 3.10 or later recommended.
-   VS Code (recommended).
-   A modern browser such as Chrome or Edge.
-   VS Code **Live Server** extension (recommended for serving the
    frontend).
-   Internet access only for the initial Python package installation.
    Normal local demo use does not require live threat-intelligence
    services.

Check Python:

``` powershell
py --version
```

If `py` is not recognised, install Python from the official Python
website and enable the Python Launcher / PATH option during
installation.

------------------------------------------------------------------------

## Run locally on Windows

### Step 1 --- Extract and open the project

Extract the project ZIP. In VS Code, open the folder that contains
`frontend`, `backend`, `sample-data` and `README.md`.

### Step 2 --- Open a terminal in the backend folder

``` powershell
cd backend
```

If the terminal is not already at the project root, use the full path to
your extracted project, for example:

``` powershell
cd "C:\path\to\PhishShield_Complete_Project\backend"
```

### Step 3 --- Create a virtual environment

``` powershell
py -m venv .venv
```

### Step 4 --- Activate the virtual environment

``` powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, you can run the environment's Python
directly instead; see the alternative commands below.

### Step 5 --- Install dependencies

``` powershell
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
```

### Step 6 --- Start the Flask backend

``` powershell
py app.py
```

The terminal should display the local API address:

``` text
http://127.0.0.1:5000
```

Keep this terminal open while using the dashboard.

### Step 7 --- Start the frontend

Open a **second VS Code terminal** at the project root, then:

``` powershell
cd frontend
```

Right-click `index.html` and choose **Open with Live Server**.
Alternatively, use the included `start_frontend.bat` file from the
project root to open the page directly; Live Server is preferred for
local development.

### Step 8 --- Confirm the connection

The dashboard should show that the API is connected. You can also open
this URL in your browser:

``` text
http://127.0.0.1:5000/api/health
```

A successful response contains a JSON status of `ok` and identifies
SQLite as the storage backend.

### Alternative when PowerShell activation is blocked

From the `backend` folder:

``` powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

### Quick-start batch file

The `backend/run_backend.bat` helper creates a virtual environment if
one does not exist, installs the requirements and starts Flask. Run it
from File Explorer or a terminal. The first run requires package
installation and may take a few minutes.

------------------------------------------------------------------------

## Using the dashboard

1.  Start the Flask backend and open the frontend.
2.  Confirm that the API connection indicator is active.
3.  Choose the relevant tool from the dashboard navigation.
4.  Enter message text or a URL, provide a QR payload/image, or upload
    an authentication-log CSV.
5.  Review the returned risk level, score, reasons and indicators.
6.  Open the evidence or incidents view to review stored records and
    possible relationships.
7.  Use the appearance control to switch between light and dark themes.

### Sample inputs

-   Authentication logs: `sample-data/authentication_logs.csv`
-   Attack-chain email: `sample-data/quishing.eml`
-   Attack-chain login data: `sample-data/chain_logs.csv`
-   Message examples: `sample-data/hindi_marathi_messages.txt`

Use only the supplied synthetic examples or other data you are
authorised to analyse. Do not upload real credentials, private messages
or sensitive institutional logs to a public demonstration.

------------------------------------------------------------------------

## Attack-chain demonstration

The project includes a synthetic email-to-login scenario for the FZ-1
demonstration.

1.  From the project root, run:

    ``` powershell
    py make_demo.py
    ```

2.  Start the backend as described above.

3.  Open the dashboard and select **Attack chain**.

4.  Upload `sample-data/quishing.eml` as the email file.

5.  Upload `sample-data/chain_logs.csv` as the login-log file.

6.  Review the returned timeline, explanation and incident verdict.

The chain workflow checks the email text and any QR image embedded in
the email, then compares the recipient with supported anomalous login
events in the provided time window. QR destinations are inspected as
text; the application does not visit them.

The sample data is synthetic and is intended only for demonstration. A
possible relationship is not proof that the recipient scanned the QR
code or visited the destination.

------------------------------------------------------------------------

## API reference

Base URL:

``` text
http://127.0.0.1:5000/api
```

  Method   Endpoint                 Purpose
  -------- ------------------------ --------------------------------------------
  GET      `/health`                Backend and storage health
  GET      `/dashboard`             Dashboard summary counts
  GET      `/evidence`              Stored evidence records
  GET      `/incidents`             Stored incident records
  POST     `/analyze/message`       Analyse message text
  POST     `/analyze/url`           Inspect a URL
  POST     `/analyze/qr`            Inspect a QR payload
  POST     `/analyze/logs`          Analyse an uploaded authentication CSV
  POST     `/incidents/correlate`   Re-run shared-indicator correlation
  POST     `/analyze/chain`         Analyse an email and associated login logs
  GET      `/report`                Download a Markdown evidence report

### Example JSON requests

Message:

``` json
{
  "text": "Urgent: verify your account and share your OTP immediately."
}
```

URL:

``` json
{
  "url": "https://secure-bank-login.example.top/verify"
}
```

QR payload:

``` json
{
  "payload": "https://secure-bank-login.example.top/verify"
}
```

The message, URL and QR endpoints return a `result` object containing
fields such as `risk_score`, `risk_level`, `summary`, `reasons`,
`indicators` and `details`.

### Authentication-log CSV format

The `/analyze/logs` endpoint expects a multipart file upload using the
field name `file`. The CSV must include these column headers:

``` csv
timestamp,username,src_ip,event,status
```

Additional fields may be used by particular analysis workflows. The
attack-chain sample includes `lat` and `lon` columns for simulated
location comparison:

``` csv
timestamp,username,src_ip,event,status,lat,lon
```

### Attack-chain upload

The `/analyze/chain` endpoint expects a multipart request with two file
fields:

-   `email` --- an `.eml` email file.
-   `logs` --- a CSV authentication log.

The endpoint returns an incident verdict, explanation, score and ordered
timeline.

------------------------------------------------------------------------

## Model and evaluation

The bundled `backend/url_model.joblib` file is the URL classifier used
by the prototype. It uses character n-gram text features with Logistic
Regression. If the model artifact cannot be loaded in a particular
environment, the URL inspector can still use its structural rules; the
model can be rebuilt with the training script.

To retrain the URL classifier from the project root:

``` powershell
py train.py
```

The training script downloads its public URL dataset if `data/urls.csv`
is not already present. Therefore, retraining requires internet access.
It writes the trained artifact to `backend/url_model.joblib` and updates
`METRICS.md`.

To run the synthetic email-to-login scenario evaluation:

``` powershell
py eval_chain.py
```

The supplied `METRICS.md` reports URL-classifier results on a
held-out-domain split and a separate hand-written correlation check.
These figures apply only to the stated URL dataset and synthetic
scenarios. They are **not** an overall PhishShield accuracy score and
must not be interpreted as performance for every module. Review
`METRICS.md` for dataset details and limitations before quoting any
numbers.

------------------------------------------------------------------------

## Troubleshooting

### `py` is not recognised

Install Python and its Windows launcher, then reopen the terminal.
Verify with `py --version`.

### `pip` is not recognised

Use the Python module form instead:

``` powershell
py -m pip install -r requirements.txt
```

### PowerShell does not allow virtual-environment activation

Use the direct interpreter commands in the alternative setup section.
You do not need to change the machine-wide execution policy.

### Dashboard says API disconnected

-   Confirm that the backend terminal is still running.
-   Confirm that Flask started on port `5000`.
-   Open `http://127.0.0.1:5000/api/health`.
-   Confirm `API_BASE` in `frontend/script.js` is
    `http://127.0.0.1:5000/api`.
-   If port 5000 is already in use, stop the other process or resolve
    the port conflict before restarting PhishShield.

### QR image decoding is unavailable

Browser QR decoding depends on `BarcodeDetector` support. Try a
supported current browser or paste the decoded payload into the QR
inspection input. The backend inspects the payload; it does not need to
open the QR destination.

### Model loading warning or model unavailable

The rule-based URL checks remain available. Check that
`backend/url_model.joblib` exists. If necessary, install the listed
requirements and run `py train.py` from the project root (internet
access is needed to fetch the training dataset when it is not already
present).

### Reset local demonstration data

Stop the Flask server, then delete:

``` text
backend/data/phishshield.db
```

The database will be recreated automatically on the next backend start.
This permanently removes locally stored demo evidence and incidents.

------------------------------------------------------------------------

## Security, privacy and limitations

-   This is a **local demonstration prototype**, not a production
    security product.
-   The Flask service is configured for local use at `127.0.0.1`; it is
    not intended to be exposed directly to the public internet.
-   The prototype does not provide user authentication or role-based
    access control. Do not expose the service or upload sensitive
    records.
-   CORS is permissive in the current demonstration configuration and
    should be restricted before any broader deployment.
-   Local SQLite evidence is not encrypted by the application. Protect
    the computer and its files.
-   Message screening uses selected keywords and rules; it is not a full
    multilingual NLP model.
-   URL classification is based on an older public dataset and has not
    been evaluated on the event organisers' test set.
-   QR decoding depends on browser support for `BarcodeDetector` in the
    frontend.
-   Authentication-log analysis is limited to the fields and patterns
    implemented in the prototype.
-   Incident correlation is heuristic and can miss relationships or
    create false associations. VPN use and incomplete telemetry can
    affect interpretation.
-   The prototype has no live threat-intelligence feed, browser
    sandboxing or SIEM integration.
-   It recommends investigation; it does not automatically block
    messages, accounts, URLs or network traffic.
-   Demo fixtures are synthetic and should not be described as real
    institutional incident data.

Use the results as triage signals. Verify findings through trusted
channels and independent security procedures before taking action.

------------------------------------------------------------------------

## Future work

-   Evaluate each module with representative labelled datasets and
    report module-specific metrics.
-   Improve multilingual message screening with broader language
    coverage and a suitably trained model.
-   Improve incident correlation using additional authorised proxy/DNS
    telemetry, configurable time windows and VPN allow-lists.
-   Add authentication, role-based access, restricted CORS, encrypted
    storage, audit logging and data-retention controls.
-   Integrate trusted threat-intelligence sources and standard
    security-monitoring tools where appropriate.
-   Extend safe QR inspection to more document and image workflows.

------------------------------------------------------------------------

------------------------------------------------------------------------

## Responsible-use notice

PhishShield is intended for educational, demonstration and authorised
defensive-security analysis. Only inspect messages, URLs, QR codes and
authentication logs that you own or are authorised to analyse. Do not
use the prototype to access, disrupt or interfere with systems or
accounts.
