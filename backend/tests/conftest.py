"""Test-suite isolation: run every test against a throwaway SQLite database.

pytest imports this file before any test module, so DB_PATH is set before
app.config (and the module-level service singletons) are first imported.
The real backend/secure_auth.db is never opened by the tests.
"""

import atexit
import os
import secrets
import shutil
import tempfile
from pathlib import Path

_TEST_DB_DIR = tempfile.mkdtemp(prefix="secure_auth_tests_")
os.environ["DB_PATH"] = str(Path(_TEST_DB_DIR) / "test_secure_auth.db")

# Random per-run admin key, so tests never depend on (or reveal) backend/.env.
# load_dotenv() does not override variables that are already set.
os.environ["ADMIN_API_KEY"] = secrets.token_urlsafe(32)
atexit.register(shutil.rmtree, _TEST_DB_DIR, ignore_errors=True)

REAL_DB_PATH = (Path(__file__).resolve().parent.parent / "secure_auth.db").resolve()
