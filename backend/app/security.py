import os
from datetime import datetime, timedelta, timezone
from pwdlib import PasswordHash
import jwt

_password_hash = PasswordHash.recommended()
_ALGORITHM = "HS256"

def verify_password(password: str, encoded: str) -> bool:
    try:
        return _password_hash.verify(password, encoded)
    except Exception:
        return False

def hash_password(password: str) -> str:
    return _password_hash.hash(password)

def issue_token(username: str, role: str = "admin") -> str:
    secret = os.getenv("JWT_SECRET", "")
    if len(secret) < 32:
        raise RuntimeError("JWT_SECRET must contain at least 32 characters")
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {"sub": username, "role": role, "iat": now, "exp": now + timedelta(hours=8)},
        secret,
        algorithm=_ALGORITHM,
    )

def decode_token(token: str) -> dict | None:
    secret = os.getenv("JWT_SECRET", "")
    if not token or len(secret) < 32:
        return None
    try:
        claims = jwt.decode(token, secret, algorithms=[_ALGORITHM])
        return claims if isinstance(claims.get("sub"), str) else None
    except jwt.PyJWTError:
        return None
