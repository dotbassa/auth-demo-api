from pydantic import BaseModel, ConfigDict, Field, EmailStr, field_validator
from datetime import datetime
import re


class LoginRequest(BaseModel):
    user_email: EmailStr = Field(
        ...,
        max_length=128,
        min_length=5,
        example="user@mail.com",
        description="User's email address",
    )
    password: str = Field(
        ...,
        description="User's password",
    )

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        validate_assignment=True,
        from_attributes=True,
    )

    @field_validator("password")
    def validate_password(cls, v: str) -> str:

        v = v.strip()

        if len(v) < 12:
            raise ValueError("Password must be at least 12 characters long")
        elif len(v) > 128:
            raise ValueError("Password must be at most 128 characters long")

        case_insensitive_forbidden_patterns = [
            # SQL injection patterns
            r"(\bOR\b|\bAND\b).*[=<>]",  # OR 1=1, AND 1=1
            r"[;'\"]\s*(DROP|DELETE|INSERT|UPDATE|SELECT|UNION|EXEC|EXECUTE)",  # SQL keywords
            r"--",  # SQL comments
            r"/\*.*\*/",  # SQL block comments
            r"xp_",  # Extended stored procedures
            r"\bEXEC\b",  # EXEC statements
            # XML/XSS patterns
            r"<\s*script",  # <script>
            r"<\s*/?\s*(iframe|object|embed|applet)",  # Dangerous HTML tags
            r"javascript\s*:",  # javascript:
            r"on\w+\s*=",  # onclick=, onerror=, etc.
            r"<!\[CDATA\[",  # CDATA sections
            r"&\s*#",  # HTML entities
            r"eval\s*\(",  # eval() function
            r"expression\s*\(",  # CSS expression()
        ]

        for p in case_insensitive_forbidden_patterns:
            if re.search(p, v, re.IGNORECASE):
                raise ValueError("Password contains forbidden patterns")

        case_sensitive_forbidden_patterns = [
            r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]",  # Control characters
            r"\.\./|\.\.\\",  # Directory traversal patterns
        ]

        for p in case_sensitive_forbidden_patterns:
            if re.search(p, v):
                raise ValueError("Password contains forbidden patterns")

        return v


class Token(BaseModel):
    user_name: str = Field(
        ...,
        description="User's name",
    )
    user_role: str = Field(
        ...,
        description="User's role",
    )
    exp: datetime = Field(
        ...,
        description="Expiration time of the token",
    )

    model_config = ConfigDict(
        extra="ignore",
        from_attributes=True,
    )
