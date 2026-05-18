from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_analysis_db
from app.schemas.auth import (
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse,
)
from app.schemas.api import StandardResponse
from app.services.auth_service import (
    authenticate_user,
    create_access_token,
    get_current_user,
    register_user,
)
from app.models.user import User

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=StandardResponse[UserResponse], status_code=201)
async def register(
    body: RegisterRequest,
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse[UserResponse]:
    user = await register_user(
        email=body.email,
        display_name=body.display_name,
        password=body.password,
        db=db,
    )
    return StandardResponse(
        success=True,
        data=UserResponse(
            id=user.id,
            email=user.email,
            display_name=user.display_name,
            is_active=user.is_active,
            created_at=user.created_at,
        ),
    )


@router.post("/login", response_model=StandardResponse[TokenResponse])
async def login(
    body: LoginRequest,
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse[TokenResponse]:
    user = await authenticate_user(
        email=body.email,
        password=body.password,
        db=db,
    )
    token = create_access_token({"sub": str(user.id)})
    return StandardResponse(
        success=True,
        data=TokenResponse(access_token=token),
    )


@router.get("/me", response_model=StandardResponse[UserResponse])
async def get_me(
    current_user: User = Depends(get_current_user),
) -> StandardResponse[UserResponse]:
    return StandardResponse(
        success=True,
        data=UserResponse(
            id=current_user.id,
            email=current_user.email,
            display_name=current_user.display_name,
            is_active=current_user.is_active,
            created_at=current_user.created_at,
        ),
    )
