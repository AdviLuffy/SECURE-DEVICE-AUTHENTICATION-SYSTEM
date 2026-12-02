"""Admin-key hygiene (audit item 8 / S5).

- The backend refuses to start if ADMIN_API_KEY is missing, too short, or a published default.
- config.py has no hard-coded admin-key fallback, and SECRET_KEY (unused) is gone.
- A default/weak configured key never authenticates, even if startup checks were bypassed.
"""

import importlib.util
import secrets
import sys
from pathlib import Path

import dotenv
import pytest
from fastapi.testclient import TestClient

import app.config as config
from app.main import app

BACKEND = Path(__file__).resolve().parent.parent
OLD_DEFAULT = "dev-admin-auth-key-change-me"

BAD_KEYS = {
    "missing": None,
    "empty": "",
    "whitespace": "   ",
    "published_default": OLD_DEFAULT,
    "too_short": "x" * 31,
}


def _start_app_with_key(monkeypatch, key):
    monkeypatch.setattr(config.settings, "admin_api_key", key)
    with TestClient(app):  # entering the context runs the lifespan (startup)
        pass


@pytest.mark.parametrize("label", sorted(BAD_KEYS))
def test_item8_startup_refused_for_bad_admin_key(monkeypatch, label):
    with pytest.raises(RuntimeError) as exc:
        _start_app_with_key(monkeypatch, BAD_KEYS[label])
    msg = str(exc.value)
    assert msg.startswith("Refusing to start: ADMIN_API_KEY")
    assert "token_urlsafe" in msg  # tells the operator how to fix it
    if BAD_KEYS[label] and BAD_KEYS[label].strip():
        assert BAD_KEYS[label] not in msg  # never echo the key value


def test_item8_startup_allowed_with_strong_key(monkeypatch):
    _start_app_with_key(monkeypatch, secrets.token_urlsafe(32))


def test_item8_default_key_never_authenticates(monkeypatch):
    # Even without the startup check (TestClient without lifespan), a default key is useless.
    monkeypatch.setattr(config.settings, "admin_api_key", OLD_DEFAULT)
    client = TestClient(app)
    resp = client.post(
        "/api/devices/register",
        headers={"X-Admin-API-Key": OLD_DEFAULT},
        json={"device_id": "EVIL-DEV-1", "name": "x", "public_key_hex": "0" * 64,
              "expected_firmware_hash": "0" * 96},
    )
    assert resp.status_code == 403


def test_item8_non_ascii_admin_header_does_not_crash():
    client = TestClient(app)
    resp = client.post(
        "/api/devices/register",
        headers={"X-Admin-API-Key": "kéy".encode("utf-8")},  # raw non-ASCII bytes
        json={"device_id": "EVIL-DEV-2", "name": "x", "public_key_hex": "0" * 64,
              "expected_firmware_hash": "0" * 96},
    )
    assert resp.status_code == 403


def test_item8_config_has_no_admin_key_fallback(monkeypatch):
    # Load a fresh copy of config.py with no ADMIN_API_KEY in the environment and
    # .env loading disabled; the setting must be None, not a hard-coded default.
    monkeypatch.delenv("ADMIN_API_KEY", raising=False)
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **k: False)
    spec = importlib.util.spec_from_file_location("_fresh_config", BACKEND / "app" / "config.py")
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    sys.modules.pop("_fresh_config", None)
    assert fresh.settings.admin_api_key is None


def test_item8_secret_key_removed():
    assert not hasattr(config.settings, "secret_key")
    example = (BACKEND / ".env.example").read_text(encoding="utf-8")
    assert "SECRET_KEY" not in example


def test_item8_env_example_has_no_usable_admin_key():
    example = (BACKEND / ".env.example").read_text(encoding="utf-8")
    line = next(l for l in example.splitlines() if l.startswith("ADMIN_API_KEY="))
    value = line.split("=", 1)[1]
    assert config.admin_api_key_problem(value) is not None
    assert OLD_DEFAULT not in example
