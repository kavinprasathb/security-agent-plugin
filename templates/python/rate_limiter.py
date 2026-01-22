"""
Rate Limiting for Flask and FastAPI

Provides both Redis-based (distributed) and in-memory rate limiting
for Python web applications.

Features:
- Sliding window algorithm
- Multiple backend support (Redis, memory)
- Decorator-based API
- Custom key generation
- Multiple rate limit tiers

Usage:
    # Flask
    from rate_limiter import RateLimiter, rate_limit
    limiter = RateLimiter(app)

    @app.route('/api/resource')
    @rate_limit(requests=100, window=60)
    def resource():
        return {'data': 'value'}

    # FastAPI
    from rate_limiter import RateLimitMiddleware
    app.add_middleware(RateLimitMiddleware, requests=100, window=60)
"""

import time
import hashlib
from functools import wraps
from typing import Optional, Callable, Dict, Any
from dataclasses import dataclass
from collections import defaultdict
import asyncio

# ============================================================
# DATA STRUCTURES
# ============================================================

@dataclass
class RateLimitInfo:
    """Rate limit status information"""
    allowed: bool
    limit: int
    remaining: int
    reset_time: int
    retry_after: Optional[int] = None


# ============================================================
# IN-MEMORY BACKEND
# ============================================================

class MemoryBackend:
    """
    In-memory rate limiting backend.
    Suitable for single-instance deployments or development.
    """

    def __init__(self):
        self._storage: Dict[str, list] = defaultdict(list)
        self._lock = asyncio.Lock() if asyncio.get_event_loop().is_running() else None

    def _cleanup(self, key: str, window: int) -> None:
        """Remove expired entries"""
        cutoff = time.time() - window
        self._storage[key] = [t for t in self._storage[key] if t > cutoff]

    def check_rate_limit(
        self,
        key: str,
        limit: int,
        window: int
    ) -> RateLimitInfo:
        """Check and update rate limit"""
        now = time.time()
        self._cleanup(key, window)

        current_count = len(self._storage[key])
        reset_time = int(now + window)

        if current_count >= limit:
            oldest = min(self._storage[key]) if self._storage[key] else now
            retry_after = int(oldest + window - now)
            return RateLimitInfo(
                allowed=False,
                limit=limit,
                remaining=0,
                reset_time=reset_time,
                retry_after=max(1, retry_after)
            )

        self._storage[key].append(now)
        return RateLimitInfo(
            allowed=True,
            limit=limit,
            remaining=limit - current_count - 1,
            reset_time=reset_time
        )

    async def check_rate_limit_async(
        self,
        key: str,
        limit: int,
        window: int
    ) -> RateLimitInfo:
        """Async version of check_rate_limit"""
        if self._lock is None:
            self._lock = asyncio.Lock()

        async with self._lock:
            return self.check_rate_limit(key, limit, window)


# ============================================================
# REDIS BACKEND
# ============================================================

class RedisBackend:
    """
    Redis-based rate limiting backend.
    Recommended for production and distributed systems.
    """

    def __init__(self, redis_client, prefix: str = "ratelimit:"):
        self.redis = redis_client
        self.prefix = prefix

    def _get_key(self, key: str) -> str:
        return f"{self.prefix}{key}"

    def check_rate_limit(
        self,
        key: str,
        limit: int,
        window: int
    ) -> RateLimitInfo:
        """Check and update rate limit using sliding window"""
        redis_key = self._get_key(key)
        now = time.time()
        cutoff = now - window

        pipe = self.redis.pipeline()
        # Remove old entries
        pipe.zremrangebyscore(redis_key, 0, cutoff)
        # Count current entries
        pipe.zcard(redis_key)
        # Add new entry
        pipe.zadd(redis_key, {f"{now}:{id(now)}": now})
        # Set expiry
        pipe.expire(redis_key, window)

        results = pipe.execute()
        current_count = results[1]

        reset_time = int(now + window)

        if current_count >= limit:
            # Get oldest entry to calculate retry_after
            oldest = self.redis.zrange(redis_key, 0, 0, withscores=True)
            retry_after = int(oldest[0][1] + window - now) if oldest else window
            return RateLimitInfo(
                allowed=False,
                limit=limit,
                remaining=0,
                reset_time=reset_time,
                retry_after=max(1, retry_after)
            )

        return RateLimitInfo(
            allowed=True,
            limit=limit,
            remaining=limit - current_count - 1,
            reset_time=reset_time
        )

    async def check_rate_limit_async(
        self,
        key: str,
        limit: int,
        window: int
    ) -> RateLimitInfo:
        """Async version using aioredis"""
        # Implementation similar to sync version but with await
        redis_key = self._get_key(key)
        now = time.time()
        cutoff = now - window

        async with self.redis.pipeline(transaction=True) as pipe:
            await pipe.zremrangebyscore(redis_key, 0, cutoff)
            await pipe.zcard(redis_key)
            await pipe.zadd(redis_key, {f"{now}:{id(now)}": now})
            await pipe.expire(redis_key, window)
            results = await pipe.execute()

        current_count = results[1]
        reset_time = int(now + window)

        if current_count >= limit:
            oldest = await self.redis.zrange(redis_key, 0, 0, withscores=True)
            retry_after = int(oldest[0][1] + window - now) if oldest else window
            return RateLimitInfo(
                allowed=False,
                limit=limit,
                remaining=0,
                reset_time=reset_time,
                retry_after=max(1, retry_after)
            )

        return RateLimitInfo(
            allowed=True,
            limit=limit,
            remaining=limit - current_count - 1,
            reset_time=reset_time
        )


# ============================================================
# FLASK RATE LIMITER
# ============================================================

class FlaskRateLimiter:
    """
    Rate limiter for Flask applications.

    Usage:
        limiter = FlaskRateLimiter(app)

        @app.route('/api/resource')
        @limiter.limit(100, 60)  # 100 requests per 60 seconds
        def resource():
            return {'data': 'value'}
    """

    def __init__(
        self,
        app=None,
        backend=None,
        key_func: Optional[Callable] = None,
        default_limit: int = 100,
        default_window: int = 60
    ):
        self.backend = backend or MemoryBackend()
        self.key_func = key_func or self._default_key_func
        self.default_limit = default_limit
        self.default_window = default_window

        if app is not None:
            self.init_app(app)

    def init_app(self, app):
        """Initialize with Flask app"""
        app.extensions['rate_limiter'] = self

    @staticmethod
    def _default_key_func() -> str:
        """Default key function using IP address"""
        from flask import request
        forwarded = request.headers.get('X-Forwarded-For', '')
        if forwarded:
            return forwarded.split(',')[0].strip()
        return request.remote_addr or 'unknown'

    def limit(
        self,
        requests: Optional[int] = None,
        window: Optional[int] = None,
        key_func: Optional[Callable] = None,
        skip_func: Optional[Callable] = None
    ):
        """Decorator to rate limit a route"""
        def decorator(f):
            @wraps(f)
            def wrapped(*args, **kwargs):
                from flask import request, jsonify, make_response

                # Check if should skip
                if skip_func and skip_func():
                    return f(*args, **kwargs)

                # Get rate limit key
                key = (key_func or self.key_func)()
                limit_requests = requests or self.default_limit
                limit_window = window or self.default_window

                # Check rate limit
                info = self.backend.check_rate_limit(
                    key, limit_requests, limit_window
                )

                # Set rate limit headers
                headers = {
                    'X-RateLimit-Limit': str(info.limit),
                    'X-RateLimit-Remaining': str(info.remaining),
                    'X-RateLimit-Reset': str(info.reset_time),
                }

                if not info.allowed:
                    headers['Retry-After'] = str(info.retry_after)
                    response = make_response(
                        jsonify({
                            'error': 'Rate limit exceeded',
                            'retry_after': info.retry_after
                        }),
                        429
                    )
                    response.headers.update(headers)
                    return response

                # Process request
                response = make_response(f(*args, **kwargs))
                response.headers.update(headers)
                return response

            return wrapped
        return decorator


# ============================================================
# FASTAPI RATE LIMITER
# ============================================================

class FastAPIRateLimiter:
    """
    Rate limiter for FastAPI applications.

    Usage:
        limiter = FastAPIRateLimiter()

        @app.get('/api/resource')
        @limiter.limit(100, 60)
        async def resource():
            return {'data': 'value'}
    """

    def __init__(
        self,
        backend=None,
        key_func: Optional[Callable] = None,
        default_limit: int = 100,
        default_window: int = 60
    ):
        self.backend = backend or MemoryBackend()
        self.key_func = key_func
        self.default_limit = default_limit
        self.default_window = default_window

    @staticmethod
    def _default_key_func(request) -> str:
        """Default key function using IP address"""
        forwarded = request.headers.get('x-forwarded-for', '')
        if forwarded:
            return forwarded.split(',')[0].strip()
        return request.client.host if request.client else 'unknown'

    def limit(
        self,
        requests: Optional[int] = None,
        window: Optional[int] = None,
        key_func: Optional[Callable] = None
    ):
        """Decorator to rate limit an endpoint"""
        def decorator(f):
            @wraps(f)
            async def wrapped(*args, **kwargs):
                from fastapi import Request, HTTPException
                from fastapi.responses import JSONResponse

                # Find request in args/kwargs
                request = None
                for arg in args:
                    if isinstance(arg, Request):
                        request = arg
                        break
                if request is None:
                    request = kwargs.get('request')

                if request is None:
                    # No request object, skip rate limiting
                    return await f(*args, **kwargs)

                # Get rate limit key
                get_key = key_func or self.key_func or self._default_key_func
                key = get_key(request) if callable(get_key) else str(get_key)

                limit_requests = requests or self.default_limit
                limit_window = window or self.default_window

                # Check rate limit
                info = await self.backend.check_rate_limit_async(
                    key, limit_requests, limit_window
                )

                if not info.allowed:
                    raise HTTPException(
                        status_code=429,
                        detail={
                            'error': 'Rate limit exceeded',
                            'retry_after': info.retry_after
                        },
                        headers={
                            'X-RateLimit-Limit': str(info.limit),
                            'X-RateLimit-Remaining': '0',
                            'X-RateLimit-Reset': str(info.reset_time),
                            'Retry-After': str(info.retry_after),
                        }
                    )

                # Process request
                response = await f(*args, **kwargs)
                return response

            return wrapped
        return decorator


# ============================================================
# FASTAPI MIDDLEWARE
# ============================================================

class RateLimitMiddleware:
    """
    FastAPI/Starlette middleware for global rate limiting.

    Usage:
        app.add_middleware(
            RateLimitMiddleware,
            requests=100,
            window=60,
            backend=RedisBackend(redis_client)
        )
    """

    def __init__(
        self,
        app,
        requests: int = 100,
        window: int = 60,
        backend=None,
        key_func: Optional[Callable] = None,
        exclude_paths: Optional[list] = None
    ):
        self.app = app
        self.requests = requests
        self.window = window
        self.backend = backend or MemoryBackend()
        self.key_func = key_func
        self.exclude_paths = exclude_paths or ['/health', '/metrics']

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            await self.app(scope, receive, send)
            return

        from starlette.requests import Request
        from starlette.responses import JSONResponse

        request = Request(scope, receive)

        # Skip excluded paths
        if request.url.path in self.exclude_paths:
            await self.app(scope, receive, send)
            return

        # Get rate limit key
        if self.key_func:
            key = self.key_func(request)
        else:
            forwarded = request.headers.get('x-forwarded-for', '')
            if forwarded:
                key = forwarded.split(',')[0].strip()
            else:
                key = request.client.host if request.client else 'unknown'

        # Check rate limit
        info = await self.backend.check_rate_limit_async(
            key, self.requests, self.window
        )

        if not info.allowed:
            response = JSONResponse(
                content={
                    'error': 'Rate limit exceeded',
                    'retry_after': info.retry_after
                },
                status_code=429,
                headers={
                    'X-RateLimit-Limit': str(info.limit),
                    'X-RateLimit-Remaining': '0',
                    'X-RateLimit-Reset': str(info.reset_time),
                    'Retry-After': str(info.retry_after),
                }
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)


# ============================================================
# PRE-CONFIGURED LIMITERS
# ============================================================

def create_auth_limiter(backend=None):
    """
    Create a strict rate limiter for authentication endpoints.
    5 requests per 15 minutes.
    """
    return FastAPIRateLimiter(
        backend=backend or MemoryBackend(),
        default_limit=5,
        default_window=900  # 15 minutes
    )


def create_api_limiter(backend=None):
    """
    Create a general API rate limiter.
    100 requests per minute.
    """
    return FastAPIRateLimiter(
        backend=backend or MemoryBackend(),
        default_limit=100,
        default_window=60
    )


def create_upload_limiter(backend=None):
    """
    Create a rate limiter for file uploads.
    10 requests per hour.
    """
    return FastAPIRateLimiter(
        backend=backend or MemoryBackend(),
        default_limit=10,
        default_window=3600
    )


# ============================================================
# EXPORTS
# ============================================================

__all__ = [
    'RateLimitInfo',
    'MemoryBackend',
    'RedisBackend',
    'FlaskRateLimiter',
    'FastAPIRateLimiter',
    'RateLimitMiddleware',
    'create_auth_limiter',
    'create_api_limiter',
    'create_upload_limiter',
]
