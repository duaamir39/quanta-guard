from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy import text
from app.core.database import engine
from app.api.routes import enrollment, devices, auth_logs, authentication, authorization, policies
from app.services.identity import get_service_identity


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Fail closed on startup if identity keys or challenge encryption key are missing/invalid.
    get_service_identity()
    yield


app = FastAPI(
    title="Quanta Guard API",
    description="Post-Quantum SDN Device Admission Framework",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/")
def root():
    return {
        "project": "Quanta Guard",
        "status": "running",
        "message": "Quanta Guard API is operational",
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}
@app.get("/health/database")
def database_health_check():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))

        return {"database": "connected"}

    except Exception:
        return {"database": "disconnected"}
app.include_router(
    enrollment.router,
    prefix="/api/v1/enrollment",
    tags=["Device Enrollment"],
)

app.include_router(
    devices.router,
    prefix="/api/v1/devices",
    tags=["Devices"],
)

app.include_router(
    auth_logs.router,
    prefix="/api/v1/auth-logs",
    tags=["Authentication Logs"],
)

app.include_router(
    authentication.router,
    prefix="/api/v1/auth",
    tags=["Device Authentication"],
)

app.include_router(
    authorization.router,
    prefix="/api/v1/authorization",
    tags=["Device Authorization"],
)
app.include_router(
    policies.router,
    prefix="/api/v1/policies",
    tags=["Policy Management"],
)