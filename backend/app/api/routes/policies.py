from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import verify_admin_token
from app.models import AccessPolicy
from app.schemas.policy import (
    PolicyCreate,
    PolicyUpdate,
    PolicyStatusUpdate,
    PolicyResponse,
)

router = APIRouter()


@router.post("/", response_model=PolicyResponse, status_code=201)
def create_policy(
    request: PolicyCreate,
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    existing = db.query(AccessPolicy).filter(
        AccessPolicy.role == request.role
    ).first()

    if existing:
        raise HTTPException(status_code=409, detail="Policy role already exists")

    policy = AccessPolicy(**request.model_dump())
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return policy


@router.get("/", response_model=list[PolicyResponse])
def list_policies(
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    return db.query(AccessPolicy).order_by(AccessPolicy.id).all()


@router.put("/{policy_id}", response_model=PolicyResponse)
def update_policy(
    policy_id: int,
    request: PolicyUpdate,
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    policy = db.query(AccessPolicy).filter(
        AccessPolicy.id == policy_id
    ).first()

    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")

    updates = request.model_dump(exclude_unset=True)

    if "allowed_networks" in updates and updates["allowed_networks"] is not None:
        for network in updates["allowed_networks"]:
            from ipaddress import ip_network
            try:
                ip_network(network, strict=False)
            except ValueError:
                raise HTTPException(status_code=422, detail=f"Invalid network: {network}")

    if "allowed_ports" in updates and updates["allowed_ports"] is not None:
        if any(port < 1 or port > 65535 for port in updates["allowed_ports"]):
            raise HTTPException(status_code=422, detail="Invalid port number")

    for key, value in updates.items():
        setattr(policy, key, value)

    db.commit()
    db.refresh(policy)
    return policy


@router.patch("/{policy_id}/status", response_model=PolicyResponse)
def update_policy_status(
    policy_id: int,
    request: PolicyStatusUpdate,
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    policy = db.query(AccessPolicy).filter(
        AccessPolicy.id == policy_id
    ).first()

    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")

    policy.is_active = request.is_active
    db.commit()
    db.refresh(policy)
    return policy
