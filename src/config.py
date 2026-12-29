import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


def _require(name):
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(
            f"Thieu bien moi truong: {name}. "
            "Hay bo sung khai bao trong .env."
        )
    return value


# PostgreSQL
DB_CONFIG = {
    "dbname": _require("DB_NAME"),
    "user": _require("DB_USER"),
    "password": _require("DB_PASSWORD"),
    "host": os.getenv("DB_HOST") or "localhost",
    "port": os.getenv("DB_PORT") or "5432",
}

# Telegram bot config
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()

# Samba file server config
SAMBA_SHARE_DIR = _require("SAMBA_SHARE_DIR")
SAMBA_OWNER = _require("SAMBA_OWNER")

MODEL_PATH = str(PROJECT_ROOT / (os.getenv("MODEL_PATH") or "models/xgboost_trained_v1.pkl"))
