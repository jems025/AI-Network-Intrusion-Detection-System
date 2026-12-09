import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-change-me")
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL", f"sqlite:///{ROOT / 'nids.db'}")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    API_KEY = os.getenv("NIDS_API_KEY", "change-this-api-key")
    ADMIN_USER = os.getenv("ADMIN_USER", "admin")
    ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123")
    MONITOR_TIMEOUT = int(os.getenv("MONITOR_TIMEOUT", "30"))   # seconds without heartbeat = offline
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
