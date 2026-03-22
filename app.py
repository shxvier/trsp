from __future__ import annotations

import re
import time
import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from itsdangerous import BadSignature, Signer
from pydantic import BaseModel, EmailStr, Field, ValidationError, field_validator

app = FastAPI(title="Контрольная работа №2", version="1.0.0")


# ---------------------------
# Задание 3.1: create_user
# ---------------------------
class UserCreate(BaseModel):
    name: str = Field(min_length=1)
    email: EmailStr
    age: int | None = Field(default=None, gt=0)
    is_subscribed: bool | None = None


@app.post("/create_user", response_model=UserCreate)
def create_user(user: UserCreate) -> UserCreate:
    return user


# ---------------------------
# Задание 3.2: products API
# ---------------------------
class Product(BaseModel):
    product_id: int
    name: str
    category: str
    price: float


SAMPLE_PRODUCTS: list[Product] = [
    Product(product_id=123, name="Smartphone", category="Electronics", price=599.99),
    Product(product_id=456, name="Phone Case", category="Accessories", price=19.99),
    Product(product_id=789, name="Iphone", category="Electronics", price=1299.99),
    Product(product_id=101, name="Headphones", category="Accessories", price=99.99),
    Product(product_id=202, name="Smartwatch", category="Electronics", price=299.99),
]


@app.get("/products/search", response_model=list[Product])
def search_products(
    keyword: str = Query(..., min_length=1),
    category: str | None = Query(default=None),
    limit: int = Query(default=10, ge=1),
) -> list[Product]:
    normalized_keyword = keyword.strip().lower()
    filtered = [
        product
        for product in SAMPLE_PRODUCTS
        if normalized_keyword in product.name.lower()
        and (category is None or product.category.lower() == category.lower())
    ]
    return filtered[:limit]


@app.get("/product/{product_id}", response_model=Product)
def get_product(product_id: int) -> Product:
    for product in SAMPLE_PRODUCTS:
        if product.product_id == product_id:
            return product
    raise HTTPException(status_code=404, detail="Product not found")


# ------------------------------------
# Задания 5.1-5.3: cookie auth + sign
# ------------------------------------
SESSION_COOKIE_NAME = "session_token"
SESSION_MAX_AGE_SECONDS = 300
SESSION_REFRESH_AFTER_SECONDS = 180
SECRET_KEY = "kr2-secret-key-change-in-production"
USER_ID_FALLBACK_RE = re.compile(r"^[A-Za-z0-9]{8,}$")

signer = Signer(SECRET_KEY)

USERS_DB: dict[str, dict[str, Any]] = {
    "user123": {
        "password": "password123",
        "profile": {
            "username": "user123",
            "email": "user123@example.com",
            "full_name": "User 123",
            "role": "student",
        },
    }
}

# user_id -> session data
ACTIVE_SESSIONS: dict[str, dict[str, Any]] = {}


class LoginPayload(BaseModel):
    username: str = Field(min_length=1)
    password: str = Field(min_length=1)


class SessionValidationError(Exception):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def _is_valid_user_id(user_id: str) -> bool:
    try:
        uuid.UUID(user_id)
        return True
    except ValueError:
        return bool(USER_ID_FALLBACK_RE.fullmatch(user_id))


def _build_session_token(user_id: str, last_activity_ts: int) -> str:
    payload = f"{user_id}.{last_activity_ts}"
    return signer.sign(payload.encode("utf-8")).decode("utf-8")


def _parse_session_token(session_token: str) -> tuple[str, int]:
    try:
        unsigned = signer.unsign(session_token).decode("utf-8")
    except BadSignature as exc:
        raise SessionValidationError("invalid") from exc

    parts = unsigned.rsplit(".", 1)
    if len(parts) != 2:
        raise SessionValidationError("invalid")

    user_id, timestamp_raw = parts
    if not _is_valid_user_id(user_id):
        raise SessionValidationError("invalid")

    try:
        last_activity_ts = int(timestamp_raw)
    except ValueError as exc:
        raise SessionValidationError("invalid") from exc

    if last_activity_ts < 0:
        raise SessionValidationError("invalid")

    return user_id, last_activity_ts


def _set_session_cookie(response: Response, user_id: str, last_activity_ts: int) -> None:
    token = _build_session_token(user_id=user_id, last_activity_ts=last_activity_ts)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=False,
        max_age=SESSION_MAX_AGE_SECONDS,
    )


def _auth_error(message: str) -> JSONResponse:
    return JSONResponse(status_code=401, content={"message": message})


async def _extract_login_payload(request: Request) -> LoginPayload:
    data: dict[str, Any] = {}

    try:
        json_data = await request.json()
        if isinstance(json_data, dict):
            data = json_data
    except Exception:
        pass

    if not data:
        try:
            form_data = await request.form()
            data = dict(form_data)
        except Exception:
            data = {}

    try:
        return LoginPayload(**data)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail="username and password are required") from exc


def _validate_session(session_token: str | None) -> tuple[str, dict[str, Any], bool]:
    if not session_token:
        raise SessionValidationError("missing")

    user_id, last_activity_ts = _parse_session_token(session_token)
    session_data = ACTIVE_SESSIONS.get(user_id)
    if not session_data:
        raise SessionValidationError("invalid")

    # Токен должен совпадать с последней серверной активностью.
    if int(session_data["last_activity_ts"]) != last_activity_ts:
        raise SessionValidationError("invalid")

    now_ts = int(time.time())
    if last_activity_ts > now_ts:
        raise SessionValidationError("invalid")

    elapsed = now_ts - last_activity_ts
    if elapsed > SESSION_MAX_AGE_SECONDS:
        ACTIVE_SESSIONS.pop(user_id, None)
        raise SessionValidationError("expired")

    should_refresh = SESSION_REFRESH_AFTER_SECONDS <= elapsed < SESSION_MAX_AGE_SECONDS
    return user_id, session_data["profile"], should_refresh


@app.post("/login", response_model=None)
async def login(request: Request, response: Response) -> Any:
    payload = await _extract_login_payload(request)
    user_record = USERS_DB.get(payload.username)

    if not user_record or user_record["password"] != payload.password:
        return _auth_error("Unauthorized")

    user_id = str(uuid.uuid4())
    now_ts = int(time.time())
    ACTIVE_SESSIONS[user_id] = {
        "username": payload.username,
        "profile": user_record["profile"],
        "last_activity_ts": now_ts,
    }
    _set_session_cookie(response=response, user_id=user_id, last_activity_ts=now_ts)
    return {"message": "Login successful"}


@app.get("/user", response_model=None)
def get_user(
    response: Response,
    session_token: Annotated[str | None, Cookie(alias=SESSION_COOKIE_NAME)] = None,
) -> Any:
    try:
        user_id, profile, should_refresh = _validate_session(session_token)
    except SessionValidationError:
        return _auth_error("Unauthorized")

    if should_refresh:
        now_ts = int(time.time())
        ACTIVE_SESSIONS[user_id]["last_activity_ts"] = now_ts
        _set_session_cookie(response=response, user_id=user_id, last_activity_ts=now_ts)

    return profile


@app.get("/profile", response_model=None)
def get_profile(
    response: Response,
    session_token: Annotated[str | None, Cookie(alias=SESSION_COOKIE_NAME)] = None,
) -> Any:
    try:
        user_id, profile, should_refresh = _validate_session(session_token)
    except SessionValidationError as exc:
        if exc.reason == "expired":
            return _auth_error("Session expired")
        return _auth_error("Invalid session")

    if should_refresh:
        now_ts = int(time.time())
        ACTIVE_SESSIONS[user_id]["last_activity_ts"] = now_ts
        _set_session_cookie(response=response, user_id=user_id, last_activity_ts=now_ts)

    return profile


# --------------------------------
# Задания 5.4-5.5: request headers
# --------------------------------
ACCEPT_LANGUAGE_RE = re.compile(
    r"^[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})?"
    r"(?:\s*;\s*q=(?:0(?:\.\d{1,3})?|1(?:\.0{1,3})?))?"
    r"(?:\s*,\s*[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})?"
    r"(?:\s*;\s*q=(?:0(?:\.\d{1,3})?|1(?:\.0{1,3})?))?)*$"
)


class CommonHeaders(BaseModel):
    user_agent: str = Field(min_length=1)
    accept_language: str = Field(min_length=1)

    @field_validator("accept_language")
    @classmethod
    def validate_accept_language(cls, value: str) -> str:
        if not ACCEPT_LANGUAGE_RE.fullmatch(value.strip()):
            raise ValueError("Invalid Accept-Language header format")
        return value


def get_common_headers(
    user_agent: Annotated[str | None, Header(alias="User-Agent")] = None,
    accept_language: Annotated[str | None, Header(alias="Accept-Language")] = None,
) -> CommonHeaders:
    if not user_agent or not accept_language:
        raise HTTPException(
            status_code=400,
            detail='Both "User-Agent" and "Accept-Language" headers are required',
        )

    try:
        return CommonHeaders(user_agent=user_agent, accept_language=accept_language)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail='Invalid "Accept-Language" header format') from exc


@app.get("/headers")
def read_headers(headers: Annotated[CommonHeaders, Depends(get_common_headers)]) -> dict[str, str]:
    return {"User-Agent": headers.user_agent, "Accept-Language": headers.accept_language}


@app.get("/info")
def read_info(
    response: Response,
    headers: Annotated[CommonHeaders, Depends(get_common_headers)],
) -> dict[str, Any]:
    response.headers["X-Server-Time"] = datetime.now().isoformat(timespec="seconds")
    return {
        "message": "Добро пожаловать! Ваши заголовки успешно обработаны.",
        "headers": {"User-Agent": headers.user_agent, "Accept-Language": headers.accept_language},
    }
