from fastapi import APIRouter, status, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from typing import Annotated
from argon2 import PasswordHasher
from datetime import datetime, timedelta, timezone
import asyncpg
import jwt

from app.db.connection import get_db
from app.core.config import settings
from app.auth.schemas import LoginRequest, Token
from app.main import templates

auth_router = APIRouter(
    prefix="/auth",
    tags=["auth"],
)


ph = PasswordHasher()


@auth_router.post(
    "/login",
    response_class=HTMLResponse,
    status_code=status.HTTP_200_OK,
    summary="User login",
)
async def login(
    request: Request,
    LoginRequest: LoginRequest,
    db: Annotated[
        asyncpg.Connection,
        Depends(get_db),
    ],
):
    try:
        db_user = await db.fetchrow(
            "SELECT name, password, role FROM users WHERE user_email = $1",
            LoginRequest.user_email,
        )

        if db_user is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found",
            )

        ph.verify(db_user["password"], LoginRequest.password)

        if ph.check_needs_rehash(db_user["password"]):
            new_hash = ph.hash(LoginRequest.password)
            await db.execute(
                "UPDATE users SET password = $1 WHERE user_email = $2",
                new_hash,
                LoginRequest.user_email,
            )

        to_encode = Token(
            user_name=db_user["name"],
            user_role=db_user["role"],
            exp=datetime.now(timezone.utc)
            + timedelta(settings.access_token_expire_minutes),
        )

        encoded_jwt = jwt.encode(
            to_encode.model_dump(),
            settings.jwt_secret_key,
            settings.algorithm,
        )

        return templates.TemplateResponse(
            request=request,
            name="home.html",
            context={
                "user_name": to_encode.user_name,
                "access_token": encoded_jwt,
            },
        )

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error logging in user",
        ) from e
