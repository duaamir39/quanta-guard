# Quanta Guard

Quanta Guard is a post-quantum device-admission framework for Software-Defined Networking (SDN).

**Scope:** Quanta Guard targets the Ryu controller adapter and mock adapter only. It does **not** claim to secure native OpenFlow TLS.

## Tech Stack

- **Backend:** FastAPI, SQLAlchemy, PostgreSQL, Alembic
- **Post-Quantum & Classical Crypto:** `liboqs-python` (`ML-DSA-65`, `ML-KEM-768`), `cryptography` (HKDF-SHA256, AES-GCM)
- **Testing:** `pytest`, `httpx2`

## Prerequisites

- Python 3.12 environment for the backend at `~/qg-env` (note: `~/ryu-env` is reserved for Ryu only)
- PostgreSQL running locally
- `liboqs` installed and accessible to `liboqs-python`

## Database Setup

Create the application database, test database, and user (run as a PostgreSQL superuser):

```bash
sudo -u postgres psql -c "CREATE USER quanta_user WITH PASSWORD 'YOUR_PASSWORD';"
sudo -u postgres psql -c "CREATE DATABASE quanta_guard_db OWNER quanta_user;"
sudo -u postgres psql -c "CREATE DATABASE quanta_guard_test_db OWNER quanta_user;"
sudo -u postgres psql -d quanta_guard_db -c "GRANT ALL ON SCHEMA public TO quanta_user;"
sudo -u postgres psql -d quanta_guard_test_db -c "GRANT ALL ON SCHEMA public TO quanta_user;"
```

If `quanta_user` and `quanta_guard_db` already exist, run only the `quanta_guard_test_db` creation and grant commands.

## Configuration

Copy the example environment file and fill in your values (never commit `backend/.env`, tokens, or private keys):

```bash
cd ~/quanta-guard/backend
cp .env.example .env
```

Required variables in `backend/.env`:

- `DATABASE_URL`: PostgreSQL connection string for `quanta_guard_db`
- `ADMIN_API_TOKEN`: Secret token required by admin endpoints via `X-Admin-Token`

Optional variable (required to run tests):

- `TEST_DATABASE_URL`: PostgreSQL connection string for `quanta_guard_test_db`

## Install Dependencies

To sync dependencies with `uv` (or verify against `~/qg-env`):

```bash
cd ~/quanta-guard/backend
~/qg-env/bin/python -c "import fastapi, sqlalchemy, alembic, oqs, cryptography; print('OK')"
```

If setting up a fresh backend environment from `pyproject.toml` / `uv.lock`, use `uv sync` with Python 3.12 and install `liboqs` native libraries.

## Run Database Migrations

From `~/quanta-guard/backend`:

```bash
cd ~/quanta-guard/backend
~/qg-env/bin/alembic upgrade head
```

## Run the API Server

From `~/quanta-guard/backend`:

```bash
cd ~/quanta-guard/backend
~/qg-env/bin/uvicorn app.main:app --reload
```

Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

## Run Tests

Tests run strictly against `TEST_DATABASE_URL` (`backend/tests/conftest.py` refuses to run if `TEST_DATABASE_URL` is unset or points to `quanta_guard_db` / `DATABASE_URL`) and automatically apply Alembic migrations on the test database before executing:

```bash
cd ~/quanta-guard/backend
~/qg-env/bin/pytest -v
```
