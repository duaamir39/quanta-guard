import base64
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from dotenv import dotenv_values
from sqlalchemy import text
from sqlalchemy.engine import make_url

BACKEND_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BACKEND_DIR / ".env"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def _resolve_test_database_url() -> str:
    env_values = dotenv_values(ENV_FILE) if ENV_FILE.exists() else {}

    test_db_url = os.environ.get("TEST_DATABASE_URL") or env_values.get("TEST_DATABASE_URL")
    if not test_db_url:
        raise RuntimeError(
            "TEST_DATABASE_URL must be set (in the environment or backend/.env) "
            "to run tests against a separate test database."
        )

    main_db_url = os.environ.get("DATABASE_URL") or env_values.get("DATABASE_URL")
    test_parsed = make_url(test_db_url)

    if not test_parsed.database:
        raise RuntimeError("TEST_DATABASE_URL must include a database name.")

    if test_parsed.database == "quanta_guard_db":
        raise RuntimeError(
            "Refusing to run tests against quanta_guard_db. "
            "Configure TEST_DATABASE_URL to point to a separate test database."
        )

    if main_db_url:
        main_parsed = make_url(main_db_url)
        if test_parsed.database == main_parsed.database and (
            test_parsed.host,
            test_parsed.port,
        ) == (
            main_parsed.host,
            main_parsed.port,
        ):
            raise RuntimeError(
                "TEST_DATABASE_URL must point to a different database than DATABASE_URL."
            )

    return test_db_url


# Configure DATABASE_URL before any test module imports app.core.database,
# so both FastAPI TestClient and direct SessionLocal() calls use the test DB.
TEST_DATABASE_URL = _resolve_test_database_url()
os.environ["DATABASE_URL"] = TEST_DATABASE_URL
os.environ.setdefault("TEST_DATABASE_URL", TEST_DATABASE_URL)

# Generate ephemeral test service identity keys outside git (in a temp directory).
_TEST_KEY_DIR = tempfile.TemporaryDirectory(prefix="qg-test-keys-")
_TEST_PRIV_PATH = Path(_TEST_KEY_DIR.name) / "service_mldsa65.sk"
_TEST_PUB_PATH = Path(_TEST_KEY_DIR.name) / "service_mldsa65.pk"

from app.services.signature import generate_keypair as _gen_sig_keypair  # noqa: E402

_pub_bytes, _priv_bytes = _gen_sig_keypair()
_fd = os.open(_TEST_PRIV_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(_fd, "wb") as _f:
    _f.write(_priv_bytes)
_TEST_PUB_PATH.write_bytes(_pub_bytes)
os.chmod(_TEST_PUB_PATH, 0o644)

os.environ["SERVICE_IDENTITY_PRIVATE_KEY_PATH"] = str(_TEST_PRIV_PATH)
os.environ["SERVICE_IDENTITY_PUBLIC_KEY_PATH"] = str(_TEST_PUB_PATH)
os.environ["CHALLENGE_ENCRYPTION_KEY"] = base64.b64encode(os.urandom(32)).decode("ascii")

from app.core.database import engine, settings  # noqa: E402
from app.services.identity import reset_identity_cache  # noqa: E402

reset_identity_cache()


@pytest.fixture(scope="session", autouse=True)
def setup_test_database():
    expected_db = make_url(TEST_DATABASE_URL).database
    actual_db = make_url(settings.database_url).database
    assert actual_db == expected_db, (
        f"Expected tests to bind to {expected_db!r}, got {actual_db!r}."
    )

    with engine.connect() as conn:
        connected_db = conn.execute(text("SELECT current_database()")).scalar()
    assert connected_db == expected_db, (
        f"Expected database connection to {expected_db!r}, got {connected_db!r}."
    )

    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=BACKEND_DIR,
        env={**os.environ, "DATABASE_URL": TEST_DATABASE_URL},
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "Failed to run Alembic migrations on the test database.\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )

    yield

    reset_identity_cache()
    engine.dispose()
    _TEST_KEY_DIR.cleanup()
