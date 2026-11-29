"""Guard tests: the suite must never use the real backend/secure_auth.db (audit item 4 / S11)."""

from pathlib import Path

from conftest import REAL_DB_PATH
from app.config import settings
from app.audit_log import audit_logger
from app.device_registry import device_registry
from app.replay_protection import replay_manager
from app.sensor_service import sensor_service


def test_item4_settings_point_at_temporary_database():
    assert Path(settings.db_path).resolve() != REAL_DB_PATH


def test_item4_all_service_singletons_use_temporary_database():
    for service in (audit_logger, device_registry, replay_manager, sensor_service):
        assert Path(service.db_path).resolve() == Path(settings.db_path).resolve()
        assert Path(service.db_path).resolve() != REAL_DB_PATH
