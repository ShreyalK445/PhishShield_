"""Central configuration for PhishShield backend."""
from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parents[2]  # firewall_zero/backend
REPO_ROOT = BASE_DIR.parent                      # firewall_zero

APP_NAME = "PhishShield API"
APP_VERSION = "3.0.0"
APP_ENV = os.getenv("FZ_ENV", "prototype")

# Paths
DATA_DIR = BASE_DIR / "data"
ML_DIR = BASE_DIR / "ml"
ARTIFACTS_DIR = ML_DIR / "artifacts"
SYNTHETIC_DATA_DIR = ML_DIR / "datasets"
FIXTURES_DIR = BASE_DIR / "fixtures"
ORGANIZER_TEST_DIR = FIXTURES_DIR / "organizer_test_set"
REDIRECT_MAP_PATH = FIXTURES_DIR / "redirect_map.json"

DB_PATH = Path(os.getenv("FZ_DB_PATH", str(DATA_DIR / "firewall_zero.db")))
DATABASE_URL = f"sqlite:///{DB_PATH.as_posix()}"

# Ensure writable runtime directories exist
for _d in (DATA_DIR, ARTIFACTS_DIR, SYNTHETIC_DATA_DIR, FIXTURES_DIR, ORGANIZER_TEST_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# Detection / correlation knobs
CORRELATION_WINDOW_HOURS = int(os.getenv("FZ_CORRELATION_WINDOW_HOURS", "72"))
IMPOSSIBLE_TRAVEL_KMH = float(os.getenv("FZ_IMPOSSIBLE_TRAVEL_KMH", "900.0"))
PHISHING_ALERT_THRESHOLD = float(os.getenv("FZ_PHISHING_THRESHOLD", "0.50"))
RANDOM_SEED = int(os.getenv("FZ_SEED", "42"))

# Drop-in external weight slots from the three Kaggle notebooks
MODEL1_KERAS_PATH = ARTIFACTS_DIR / "url.h5"                     # Notebook 1: 16-feat binary URL MLP
MODEL2_KERAS_PATH = ARTIFACTS_DIR / "qr_url_mlp.keras"           # Notebook 2: 19-feat 4-class URL MLP
MODEL3_DISTILBERT_DIR = ARTIFACTS_DIR / "distilbert_spam"        # Notebook 3: DistilBERT ./best_model

# Hard safety flag — NEVER perform outbound fetches on suspicious URLs
ALLOW_LIVE_NETWORK_FETCH = False

# CORS for Flutter Web / Desktop / Android emulator
CORS_ORIGINS = [
    "*",
]
