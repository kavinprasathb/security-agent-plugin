"""
Input Validation and Sanitization Module

Provides comprehensive input validation using Pydantic with
custom validators and sanitization functions.

Features:
- Type-safe validation with Pydantic
- Custom sanitization functions
- XSS and injection prevention
- Common validation patterns
- FastAPI/Flask integration

Usage:
    from input_validator import UserCreate, sanitize_html

    # Validate user input
    user = UserCreate(email='user@example.com', password='SecurePass123!')

    # Sanitize HTML
    clean = sanitize_html('<script>alert("xss")</script>Hello')
"""

import re
import html
import unicodedata
from typing import Optional, List, Any, Dict
from datetime import datetime
from pydantic import (
    BaseModel,
    EmailStr,
    Field,
    field_validator,
    model_validator,
    ConfigDict
)
from enum import Enum

# ============================================================
# SANITIZATION FUNCTIONS
# ============================================================

def sanitize_html(text: str) -> str:
    """
    Remove all HTML tags and escape special characters.
    Use for plain text fields where no HTML is allowed.
    """
    if not isinstance(text, str):
        return str(text)

    # Remove HTML tags
    clean = re.sub(r'<[^>]+>', '', text)
    # Escape HTML entities
    clean = html.escape(clean)
    # Remove null bytes
    clean = clean.replace('\x00', '')
    return clean


def sanitize_html_allow_basic(text: str) -> str:
    """
    Allow basic formatting tags only.
    Suitable for rich text fields with limited formatting.
    """
    if not isinstance(text, str):
        return str(text)

    # Allowed tags
    allowed_tags = ['b', 'i', 'u', 'strong', 'em', 'p', 'br', 'ul', 'ol', 'li']
    allowed_pattern = '|'.join(allowed_tags)

    # Remove all tags except allowed
    clean = re.sub(
        rf'<(?!/?((?:{allowed_pattern})\b)[^>]*>)[^>]+>',
        '',
        text,
        flags=re.IGNORECASE
    )

    # Remove dangerous attributes from allowed tags
    clean = re.sub(r'\s+(on\w+|style|class|id)=["\'][^"\']*["\']', '', clean, flags=re.IGNORECASE)

    return clean


def sanitize_sql_identifier(text: str) -> str:
    """
    Sanitize SQL identifiers (table names, column names).
    Only allows alphanumeric and underscore.
    """
    if not isinstance(text, str):
        return ''
    return re.sub(r'[^a-zA-Z0-9_]', '', text)


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename to prevent path traversal.
    Removes path components and dangerous characters.
    """
    if not isinstance(filename, str):
        return ''

    # Remove path components
    filename = filename.replace('\\', '/').split('/')[-1]
    # Remove null bytes
    filename = filename.replace('\x00', '')
    # Remove parent directory references
    filename = filename.replace('..', '')
    # Remove leading dots
    filename = filename.lstrip('.')
    # Keep only safe characters
    filename = re.sub(r'[<>:"|?*]', '', filename)
    # Limit length
    return filename[:255]


def sanitize_mongo_input(data: Any) -> Any:
    """
    Remove MongoDB operators from input to prevent NoSQL injection.
    """
    if isinstance(data, dict):
        return {
            k: sanitize_mongo_input(v)
            for k, v in data.items()
            if not k.startswith('$')
        }
    elif isinstance(data, list):
        return [sanitize_mongo_input(item) for item in data]
    return data


def normalize_unicode(text: str) -> str:
    """
    Normalize Unicode to prevent homograph attacks.
    Converts to NFKC form and removes control characters.
    """
    if not isinstance(text, str):
        return str(text)

    # Normalize to NFKC
    normalized = unicodedata.normalize('NFKC', text)
    # Remove control characters
    normalized = ''.join(c for c in normalized if unicodedata.category(c) != 'Cc')
    return normalized


def strip_null_bytes(text: str) -> str:
    """Remove null bytes from string"""
    return text.replace('\x00', '') if isinstance(text, str) else text


# ============================================================
# CUSTOM TYPES
# ============================================================

class SanitizedStr(str):
    """String that has been sanitized"""

    @classmethod
    def __get_pydantic_core_schema__(cls, source, handler):
        from pydantic_core import core_schema
        return core_schema.no_info_after_validator_function(
            cls.validate,
            core_schema.str_schema()
        )

    @classmethod
    def validate(cls, v):
        return cls(sanitize_html(normalize_unicode(strip_null_bytes(v))))


# ============================================================
# VALIDATION MODELS
# ============================================================

class StrictModel(BaseModel):
    """Base model with strict validation"""
    model_config = ConfigDict(
        str_strip_whitespace=True,
        str_min_length=0,
        extra='forbid',  # Don't allow extra fields
    )


class UserRole(str, Enum):
    """User role enumeration"""
    USER = 'user'
    ADMIN = 'admin'
    MODERATOR = 'moderator'


class UserCreate(StrictModel):
    """User registration validation"""

    email: EmailStr = Field(..., max_length=255)
    username: str = Field(
        ...,
        min_length=3,
        max_length=30,
        pattern=r'^[a-zA-Z0-9_]+$',
        description="Username can only contain letters, numbers, and underscores"
    )
    password: str = Field(..., min_length=8, max_length=128)
    name: Optional[str] = Field(None, max_length=100)

    @field_validator('username')
    @classmethod
    def username_lowercase(cls, v: str) -> str:
        return v.lower()

    @field_validator('password')
    @classmethod
    def password_strength(cls, v: str) -> str:
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'[0-9]', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[^A-Za-z0-9]', v):
            raise ValueError('Password must contain at least one special character')
        return v

    @field_validator('name')
    @classmethod
    def sanitize_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return sanitize_html(v)


class UserLogin(StrictModel):
    """User login validation"""

    email: EmailStr
    password: str = Field(..., min_length=1)


class UserUpdate(StrictModel):
    """User profile update validation"""

    name: Optional[str] = Field(None, max_length=100)
    bio: Optional[str] = Field(None, max_length=500)
    website: Optional[str] = Field(None, max_length=200)

    @field_validator('name', 'bio')
    @classmethod
    def sanitize_fields(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return sanitize_html(v)

    @field_validator('website')
    @classmethod
    def validate_url(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        # Only allow http/https URLs
        if not re.match(r'^https?://', v, re.IGNORECASE):
            raise ValueError('URL must start with http:// or https://')
        return v


class PasswordChange(StrictModel):
    """Password change validation"""

    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=8, max_length=128)
    confirm_password: str

    @field_validator('new_password')
    @classmethod
    def password_strength(cls, v: str) -> str:
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'[0-9]', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[^A-Za-z0-9]', v):
            raise ValueError('Password must contain at least one special character')
        return v

    @model_validator(mode='after')
    def passwords_match(self):
        if self.new_password != self.confirm_password:
            raise ValueError('Passwords do not match')
        return self


class PaginationParams(StrictModel):
    """Pagination parameters"""

    page: int = Field(1, ge=1, le=10000)
    limit: int = Field(20, ge=1, le=100)
    sort: Optional[str] = Field(None, max_length=50)
    order: Optional[str] = Field('asc', pattern=r'^(asc|desc)$')

    @field_validator('sort')
    @classmethod
    def validate_sort(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        # Only allow alphanumeric and underscore
        return sanitize_sql_identifier(v)


class SearchQuery(StrictModel):
    """Search query validation"""

    q: str = Field(..., min_length=1, max_length=200)
    page: int = Field(1, ge=1)
    limit: int = Field(20, ge=1, le=100)

    @field_validator('q')
    @classmethod
    def sanitize_query(cls, v: str) -> str:
        return sanitize_html(normalize_unicode(v))


class FileUpload(StrictModel):
    """File upload metadata validation"""

    filename: str = Field(..., max_length=255)
    content_type: str = Field(..., max_length=100)
    size: int = Field(..., ge=0, le=10 * 1024 * 1024)  # 10MB max

    @field_validator('filename')
    @classmethod
    def sanitize_filename_field(cls, v: str) -> str:
        return sanitize_filename(v)

    @field_validator('content_type')
    @classmethod
    def validate_content_type(cls, v: str) -> str:
        allowed_types = [
            'image/jpeg', 'image/png', 'image/gif', 'image/webp',
            'application/pdf',
            'text/plain', 'text/csv',
        ]
        if v not in allowed_types:
            raise ValueError(f'Content type not allowed: {v}')
        return v


class ContactForm(StrictModel):
    """Contact form validation"""

    name: str = Field(..., min_length=1, max_length=100)
    email: EmailStr
    subject: str = Field(..., min_length=1, max_length=200)
    message: str = Field(..., min_length=10, max_length=5000)

    @field_validator('name', 'subject', 'message')
    @classmethod
    def sanitize_fields(cls, v: str) -> str:
        return sanitize_html(v)


class APIKeyRequest(StrictModel):
    """API key validation"""

    api_key: str = Field(..., min_length=32, max_length=64)

    @field_validator('api_key')
    @classmethod
    def validate_api_key_format(cls, v: str) -> str:
        # Only allow alphanumeric, dash, underscore
        if not re.match(r'^[a-zA-Z0-9_-]+$', v):
            raise ValueError('Invalid API key format')
        return v


# ============================================================
# FASTAPI DEPENDENCIES
# ============================================================

def validate_id(id: str) -> str:
    """Validate UUID or MongoDB ObjectId"""
    # UUID pattern
    uuid_pattern = r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    # MongoDB ObjectId pattern
    objectid_pattern = r'^[0-9a-f]{24}$'

    if not (re.match(uuid_pattern, id, re.IGNORECASE) or
            re.match(objectid_pattern, id, re.IGNORECASE)):
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail='Invalid ID format')

    return id


def validate_safe_string(value: str, max_length: int = 255) -> str:
    """Validate and sanitize a string"""
    value = strip_null_bytes(value)
    value = sanitize_html(value)
    value = normalize_unicode(value)

    if len(value) > max_length:
        from fastapi import HTTPException
        raise HTTPException(
            status_code=400,
            detail=f'Value exceeds maximum length of {max_length}'
        )

    return value


# ============================================================
# DANGEROUS PATTERN DETECTION
# ============================================================

DANGEROUS_PATTERNS = [
    (r'<script', 'Potential XSS: script tag'),
    (r'javascript:', 'Potential XSS: javascript protocol'),
    (r'on\w+\s*=', 'Potential XSS: event handler'),
    (r'\$\{.*\}', 'Potential template injection'),
    (r'\{\{.*\}\}', 'Potential template injection'),
    (r'\beval\s*\(', 'Potential code injection'),
    (r'\bunion\s+select', 'Potential SQL injection'),
    (r'\$where', 'Potential NoSQL injection'),
    (r'\$gt|\$lt|\$ne|\$in', 'Potential NoSQL injection'),
    (r';\s*drop\s+table', 'Potential SQL injection'),
    (r'--\s*$', 'Potential SQL comment injection'),
]


def detect_dangerous_patterns(value: str) -> List[str]:
    """
    Detect potentially dangerous patterns in input.
    Returns list of detected issues.
    """
    issues = []
    for pattern, description in DANGEROUS_PATTERNS:
        if re.search(pattern, value, re.IGNORECASE):
            issues.append(description)
    return issues


def is_safe_input(value: str) -> bool:
    """Check if input contains no dangerous patterns"""
    return len(detect_dangerous_patterns(value)) == 0


# ============================================================
# VALIDATION UTILITIES
# ============================================================

def validate_or_raise(model_class: type, data: Dict[str, Any]) -> BaseModel:
    """
    Validate data against a Pydantic model, raising HTTPException on failure.
    For use with FastAPI.
    """
    try:
        return model_class(**data)
    except Exception as e:
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail=str(e))


def validate_or_none(model_class: type, data: Dict[str, Any]) -> Optional[BaseModel]:
    """
    Validate data against a Pydantic model, returning None on failure.
    """
    try:
        return model_class(**data)
    except Exception:
        return None


# ============================================================
# EXPORTS
# ============================================================

__all__ = [
    # Sanitization functions
    'sanitize_html',
    'sanitize_html_allow_basic',
    'sanitize_sql_identifier',
    'sanitize_filename',
    'sanitize_mongo_input',
    'normalize_unicode',
    'strip_null_bytes',

    # Custom types
    'SanitizedStr',

    # Validation models
    'StrictModel',
    'UserRole',
    'UserCreate',
    'UserLogin',
    'UserUpdate',
    'PasswordChange',
    'PaginationParams',
    'SearchQuery',
    'FileUpload',
    'ContactForm',
    'APIKeyRequest',

    # FastAPI dependencies
    'validate_id',
    'validate_safe_string',

    # Pattern detection
    'detect_dangerous_patterns',
    'is_safe_input',

    # Utilities
    'validate_or_raise',
    'validate_or_none',
]
