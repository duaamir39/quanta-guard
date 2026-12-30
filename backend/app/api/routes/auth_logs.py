from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import verify_admin_token
from app.models import AuthLog
from app.schemas import AuthLogResponse

router = APIRouter()


@router.get("/", response_model=list[AuthLogResponse])
def list_auth_logs(
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    return (
        db.query(AuthLog)
        .order_by(AuthLog.created_at.desc())
        .all()
    )