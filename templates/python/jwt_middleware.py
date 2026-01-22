"""
JWT Authentication Module for Python

Secure JWT implementation for Flask and FastAPI with:
- Algorithm specification (prevents confusion attacks)
- Token refresh with rotation
- Token blacklisting
- Role-based access control

Usage:
    # FastAPI
    from jwt_middleware import JWTAuth, require_auth

    jwt_auth = JWTAuth(secret=os.environ['JWT_SECRET'])

    @app.get('/protected')
    @require_auth
    async def protected(user: dict = Depends(get_current_user)):
        return {'user': user}

    # Flask
    from jwt_middleware import FlaskJWTAuth

    jwt_auth = FlaskJWTAuth(app)

    @app.route('/protected')
    @jwt_auth.require_auth
    def protected():
        return {'user': g.current_user}
"""

import os
import time
import uuid
import hashlib
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List, Set, Callable
from dataclasses import dataclass, field
from functools import wraps

import jwt
from jwt.exceptions import ExpiredSignatureError, InvalidTokenError

# ============================================================
# CONFIGURATION
# ============================================================

@dataclass
class JWTConfig:
    """JWT configuration with secure defaults"""

    access_secret: str = field(default_factory=lambda: os.environ.get('JWT_ACCESS_SECRET', ''))
    refresh_secret: str = field(default_factory=lambda: os.environ.get('JWT_REFRESH_SECRET', ''))
    algorithm: str = 'HS256'
    access_token_expires: int = 900  # 15 minutes
    refresh_token_expires: int = 604800  # 7 days
    issuer: str = 'your-app'
    audience: str = 'your-api'

    def __post_init__(self):
        if not self.access_secret:
            raise ValueError('JWT_ACCESS_SECRET must be set')
        if not self.refresh_secret:
            self.refresh_secret = self.access_secret + '_refresh'


# ============================================================
# TOKEN BLACKLIST
# ============================================================

class TokenBlacklist:
    """
    In-memory token blacklist.
    In production, use Redis or a database.
    """

    def __init__(self):
        self._blacklist: Set[str] = set()
        self._user_tokens: Dict[str, List[str]] = {}

    def add(self, token_id: str) -> None:
        """Add token to blacklist"""
        self._blacklist.add(token_id)

    def is_blacklisted(self, token_id: str) -> bool:
        """Check if token is blacklisted"""
        return token_id in self._blacklist

    def blacklist_all_user_tokens(self, user_id: str) -> None:
        """Blacklist all tokens for a user"""
        tokens = self._user_tokens.get(user_id, [])
        for token_id in tokens:
            self._blacklist.add(token_id)
        self._user_tokens[user_id] = []

    def track_user_token(self, user_id: str, token_id: str) -> None:
        """Track token for user"""
        if user_id not in self._user_tokens:
            self._user_tokens[user_id] = []
        self._user_tokens[user_id].append(token_id)


# ============================================================
# JWT AUTH SERVICE
# ============================================================

@dataclass
class TokenPair:
    """Access and refresh token pair"""
    access_token: str
    refresh_token: str
    token_type: str = 'Bearer'
    expires_in: int = 900


class JWTAuth:
    """
    JWT Authentication service.

    Usage:
        jwt_auth = JWTAuth(config=JWTConfig(access_secret='your-secret'))

        # Generate tokens
        tokens = jwt_auth.create_tokens(user_id='123', email='user@example.com')

        # Verify token
        payload = jwt_auth.verify_access_token(token)
    """

    def __init__(self, config: Optional[JWTConfig] = None, secret: Optional[str] = None):
        if config:
            self.config = config
        elif secret:
            self.config = JWTConfig(access_secret=secret)
        else:
            self.config = JWTConfig()

        self.blacklist = TokenBlacklist()

    def _generate_token_id(self) -> str:
        """Generate unique token ID"""
        return str(uuid.uuid4())

    def create_access_token(
        self,
        user_id: str,
        email: Optional[str] = None,
        roles: Optional[List[str]] = None,
        extra_claims: Optional[Dict[str, Any]] = None
    ) -> str:
        """Create access token"""
        now = datetime.utcnow()
        payload = {
            'sub': user_id,
            'type': 'access',
            'iat': now,
            'exp': now + timedelta(seconds=self.config.access_token_expires),
            'iss': self.config.issuer,
            'aud': self.config.audience,
            'jti': self._generate_token_id(),
        }

        if email:
            payload['email'] = email
        if roles:
            payload['roles'] = roles
        if extra_claims:
            payload.update(extra_claims)

        return jwt.encode(
            payload,
            self.config.access_secret,
            algorithm=self.config.algorithm
        )

    def create_refresh_token(
        self,
        user_id: str,
        email: Optional[str] = None
    ) -> tuple[str, str]:
        """Create refresh token. Returns (token, token_id)"""
        now = datetime.utcnow()
        token_id = self._generate_token_id()

        payload = {
            'sub': user_id,
            'type': 'refresh',
            'iat': now,
            'exp': now + timedelta(seconds=self.config.refresh_token_expires),
            'iss': self.config.issuer,
            'aud': self.config.audience,
            'jti': token_id,
        }

        if email:
            payload['email'] = email

        token = jwt.encode(
            payload,
            self.config.refresh_secret,
            algorithm=self.config.algorithm
        )

        # Track token for user
        self.blacklist.track_user_token(user_id, token_id)

        return token, token_id

    def create_tokens(
        self,
        user_id: str,
        email: Optional[str] = None,
        roles: Optional[List[str]] = None
    ) -> TokenPair:
        """Create access and refresh token pair"""
        access_token = self.create_access_token(user_id, email, roles)
        refresh_token, _ = self.create_refresh_token(user_id, email)

        return TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=self.config.access_token_expires
        )

    def verify_access_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Verify access token and return payload"""
        try:
            payload = jwt.decode(
                token,
                self.config.access_secret,
                algorithms=[self.config.algorithm],  # CRITICAL: Specify algorithm
                issuer=self.config.issuer,
                audience=self.config.audience,
            )

            # Verify token type
            if payload.get('type') != 'access':
                return None

            # Check blacklist
            if self.blacklist.is_blacklisted(payload.get('jti', '')):
                return None

            return payload

        except (ExpiredSignatureError, InvalidTokenError):
            return None

    def verify_refresh_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Verify refresh token and return payload"""
        try:
            payload = jwt.decode(
                token,
                self.config.refresh_secret,
                algorithms=[self.config.algorithm],
                issuer=self.config.issuer,
                audience=self.config.audience,
            )

            # Verify token type
            if payload.get('type') != 'refresh':
                return None

            # Check blacklist
            if self.blacklist.is_blacklisted(payload.get('jti', '')):
                return None

            return payload

        except (ExpiredSignatureError, InvalidTokenError):
            return None

    def refresh_tokens(self, refresh_token: str) -> Optional[TokenPair]:
        """
        Refresh tokens using refresh token.
        Implements token rotation (old refresh token is blacklisted).
        """
        payload = self.verify_refresh_token(refresh_token)
        if not payload:
            return None

        # Blacklist old refresh token
        self.blacklist.add(payload.get('jti', ''))

        # Create new tokens
        return self.create_tokens(
            user_id=payload['sub'],
            email=payload.get('email')
        )

    def revoke_token(self, token_id: str) -> None:
        """Revoke a specific token"""
        self.blacklist.add(token_id)

    def revoke_all_user_tokens(self, user_id: str) -> None:
        """Revoke all tokens for a user"""
        self.blacklist.blacklist_all_user_tokens(user_id)


# ============================================================
# FASTAPI INTEGRATION
# ============================================================

# Global instance for dependency injection
_jwt_auth: Optional[JWTAuth] = None


def init_jwt_auth(config: Optional[JWTConfig] = None, secret: Optional[str] = None) -> JWTAuth:
    """Initialize JWT auth for FastAPI"""
    global _jwt_auth
    _jwt_auth = JWTAuth(config=config, secret=secret)
    return _jwt_auth


def get_jwt_auth() -> JWTAuth:
    """Get JWT auth instance"""
    if _jwt_auth is None:
        raise RuntimeError('JWT auth not initialized. Call init_jwt_auth() first.')
    return _jwt_auth


async def get_current_user(
    authorization: str = None
) -> Optional[Dict[str, Any]]:
    """FastAPI dependency to get current user from token"""
    from fastapi import HTTPException, Header

    if authorization is None:
        raise HTTPException(status_code=401, detail='Authorization header required')

    if not authorization.startswith('Bearer '):
        raise HTTPException(status_code=401, detail='Invalid authorization header')

    token = authorization[7:]
    jwt_auth = get_jwt_auth()
    payload = jwt_auth.verify_access_token(token)

    if not payload:
        raise HTTPException(status_code=401, detail='Invalid or expired token')

    return {
        'id': payload['sub'],
        'email': payload.get('email'),
        'roles': payload.get('roles', []),
    }


async def get_optional_user(
    authorization: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """FastAPI dependency for optional authentication"""
    if not authorization:
        return None

    try:
        return await get_current_user(authorization)
    except:
        return None


def require_roles(*required_roles: str):
    """FastAPI dependency for role-based access"""
    async def check_roles(user: Dict = None) -> Dict:
        from fastapi import HTTPException, Depends

        if user is None:
            user = await get_current_user()

        user_roles = user.get('roles', [])
        if not any(role in user_roles for role in required_roles):
            raise HTTPException(
                status_code=403,
                detail=f'Required roles: {", ".join(required_roles)}'
            )
        return user

    return check_roles


# ============================================================
# FLASK INTEGRATION
# ============================================================

class FlaskJWTAuth:
    """
    JWT Authentication for Flask.

    Usage:
        app = Flask(__name__)
        jwt_auth = FlaskJWTAuth(app, secret='your-secret')

        @app.route('/protected')
        @jwt_auth.require_auth
        def protected():
            return {'user': g.current_user}
    """

    def __init__(self, app=None, config: Optional[JWTConfig] = None, secret: Optional[str] = None):
        self.auth = JWTAuth(config=config, secret=secret)

        if app:
            self.init_app(app)

    def init_app(self, app):
        """Initialize with Flask app"""
        app.extensions['jwt_auth'] = self

    def _get_token_from_request(self):
        """Extract token from request"""
        from flask import request

        # Check Authorization header
        auth_header = request.headers.get('Authorization', '')
        if auth_header.startswith('Bearer '):
            return auth_header[7:]

        # Check cookies
        return request.cookies.get('access_token')

    def require_auth(self, f):
        """Decorator to require authentication"""
        @wraps(f)
        def decorated(*args, **kwargs):
            from flask import g, jsonify

            token = self._get_token_from_request()
            if not token:
                return jsonify({'error': 'Authentication required'}), 401

            payload = self.auth.verify_access_token(token)
            if not payload:
                return jsonify({'error': 'Invalid or expired token'}), 401

            g.current_user = {
                'id': payload['sub'],
                'email': payload.get('email'),
                'roles': payload.get('roles', []),
            }

            return f(*args, **kwargs)

        return decorated

    def optional_auth(self, f):
        """Decorator for optional authentication"""
        @wraps(f)
        def decorated(*args, **kwargs):
            from flask import g

            token = self._get_token_from_request()
            if token:
                payload = self.auth.verify_access_token(token)
                if payload:
                    g.current_user = {
                        'id': payload['sub'],
                        'email': payload.get('email'),
                        'roles': payload.get('roles', []),
                    }
                else:
                    g.current_user = None
            else:
                g.current_user = None

            return f(*args, **kwargs)

        return decorated

    def require_roles(self, *required_roles: str):
        """Decorator for role-based access"""
        def decorator(f):
            @wraps(f)
            @self.require_auth
            def decorated(*args, **kwargs):
                from flask import g, jsonify

                user_roles = g.current_user.get('roles', [])
                if not any(role in user_roles for role in required_roles):
                    return jsonify({
                        'error': 'Insufficient permissions',
                        'required_roles': list(required_roles)
                    }), 403

                return f(*args, **kwargs)

            return decorated

        return decorator


# ============================================================
# ROUTE HANDLERS
# ============================================================

async def handle_login(user_id: str, email: str, roles: List[str] = None) -> Dict:
    """Handle login and return tokens"""
    jwt_auth = get_jwt_auth()
    tokens = jwt_auth.create_tokens(user_id, email, roles)

    return {
        'access_token': tokens.access_token,
        'refresh_token': tokens.refresh_token,
        'token_type': tokens.token_type,
        'expires_in': tokens.expires_in,
    }


async def handle_refresh(refresh_token: str) -> Optional[Dict]:
    """Handle token refresh"""
    jwt_auth = get_jwt_auth()
    tokens = jwt_auth.refresh_tokens(refresh_token)

    if not tokens:
        return None

    return {
        'access_token': tokens.access_token,
        'refresh_token': tokens.refresh_token,
        'token_type': tokens.token_type,
        'expires_in': tokens.expires_in,
    }


async def handle_logout(user_id: str, token_id: Optional[str] = None) -> None:
    """Handle logout"""
    jwt_auth = get_jwt_auth()

    if token_id:
        jwt_auth.revoke_token(token_id)
    else:
        jwt_auth.revoke_all_user_tokens(user_id)


# ============================================================
# EXPORTS
# ============================================================

__all__ = [
    # Configuration
    'JWTConfig',
    'TokenPair',

    # Core
    'JWTAuth',
    'TokenBlacklist',

    # FastAPI
    'init_jwt_auth',
    'get_jwt_auth',
    'get_current_user',
    'get_optional_user',
    'require_roles',

    # Flask
    'FlaskJWTAuth',

    # Route handlers
    'handle_login',
    'handle_refresh',
    'handle_logout',
]
