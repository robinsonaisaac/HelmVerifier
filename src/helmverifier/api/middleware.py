"""
Security middleware for the HelmVerifier API.

Provides security controls including rate limiting, request validation,
and attack prevention.
"""

import time
import hashlib
from collections import defaultdict, deque
from typing import Dict, Any, Optional
from datetime import datetime, timedelta

from fastapi import Request, Response, HTTPException
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from ..utils.logging import get_security_logger
from ..utils.metrics import get_metrics_collector

security_logger = get_security_logger(__name__)
metrics_collector = get_metrics_collector()


class SecurityMiddleware(BaseHTTPMiddleware):
    """Security middleware for request validation and protection."""

    def __init__(self, app):
        super().__init__(app)
        self.blocked_ips = set()
        self.suspicious_patterns = [
            # SQL injection patterns
            r"union\s+select",
            r"drop\s+table",
            r"insert\s+into",
            # XSS patterns
            r"<script",
            r"javascript:",
            r"onerror=",
            # Path traversal
            r"\.\.\/",
            r"\.\.\\",
            # Command injection
            r";\s*cat\s",
            r";\s*ls\s",
            r";\s*pwd",
        ]

    async def dispatch(self, request: Request, call_next):
        """Process request through security checks."""

        start_time = time.time()

        try:
            # Extract client information
            client_ip = self._get_client_ip(request)
            user_agent = request.headers.get("user-agent", "")

            # Check if IP is blocked
            if client_ip in self.blocked_ips:
                security_logger.log_security_event(
                    event_type="blocked_ip_access",
                    severity="WARNING",
                    details={"ip": client_ip, "path": str(request.url.path)},
                )

                metrics_collector.record_security_event("blocked_ip", "WARNING")

                return JSONResponse(status_code=403, content={"detail": "Access denied"})

            # Validate request headers
            if not self._validate_headers(request):
                security_logger.log_security_event(
                    event_type="invalid_headers",
                    severity="WARNING",
                    details={"ip": client_ip, "path": str(request.url.path)},
                )

                return JSONResponse(status_code=400, content={"detail": "Invalid request headers"})

            # Check for suspicious patterns in URL and headers
            if self._detect_suspicious_patterns(request):
                security_logger.log_security_event(
                    event_type="suspicious_request_pattern",
                    severity="HIGH",
                    details={
                        "ip": client_ip,
                        "path": str(request.url.path),
                        "user_agent": user_agent[:100],  # Truncate
                    },
                )

                metrics_collector.record_security_event("suspicious_pattern", "HIGH")

                # Add to temporary block list for repeated offenses
                self._add_to_watchlist(client_ip)

                return JSONResponse(status_code=400, content={"detail": "Request blocked"})

            # Process the request
            response = await call_next(request)

            # Add security headers
            self._add_security_headers(response)

            # Log successful request
            processing_time = time.time() - start_time

            if str(request.url.path).startswith("/api/v1/verify"):
                security_logger.log_audit_event(
                    action="verification_request",
                    resource="verification_api",
                    user_id=client_ip,  # Use IP as user ID for now
                    outcome="SUCCESS",
                    additional_info={
                        "processing_time_ms": processing_time * 1000,
                        "status_code": response.status_code,
                    },
                )

            return response

        except HTTPException:
            raise
        except Exception as e:
            # Log security-related errors
            security_logger.log_security_event(
                event_type="security_middleware_error",
                severity="ERROR",
                details={"error": str(e), "path": str(request.url.path)},
            )

            # Return generic error to avoid information disclosure
            return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    def _get_client_ip(self, request: Request) -> str:
        """Extract client IP address from request."""

        # Check for forwarded headers (in case of proxy/load balancer)
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()

        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip

        # Fallback to direct connection
        return request.client.host if request.client else "unknown"

    def _validate_headers(self, request: Request) -> bool:
        """Validate request headers for security issues."""

        # Check Content-Length for POST requests
        if request.method in ["POST", "PUT", "PATCH"]:
            content_length = request.headers.get("content-length")
            if content_length:
                try:
                    length = int(content_length)
                    if length > 100 * 1024 * 1024:  # 100MB limit
                        return False
                except ValueError:
                    return False

        # Check for suspicious User-Agent patterns
        user_agent = request.headers.get("user-agent", "").lower()
        suspicious_agents = [
            "sqlmap",
            "nmap",
            "nikto",
            "whatweb",
            "curl",  # Be cautious with curl for automated attacks
            "wget",
        ]

        for agent in suspicious_agents:
            if agent in user_agent:
                return False

        # Check for host header injection
        host_header = request.headers.get("host", "")
        if len(host_header) > 255 or "\n" in host_header or "\r" in host_header:
            return False

        return True

    def _detect_suspicious_patterns(self, request: Request) -> bool:
        """Detect suspicious patterns in request."""

        import re

        # Check URL path
        path = str(request.url.path).lower()
        query = str(request.url.query).lower()

        # Check against known attack patterns
        for pattern in self.suspicious_patterns:
            if re.search(pattern, path, re.IGNORECASE) or re.search(pattern, query, re.IGNORECASE):
                return True

        # Check headers for injection attempts
        for header_name, header_value in request.headers.items():
            header_value_lower = header_value.lower()
            for pattern in self.suspicious_patterns:
                if re.search(pattern, header_value_lower, re.IGNORECASE):
                    return True

        return False

    def _add_to_watchlist(self, client_ip: str) -> None:
        """Add IP to watchlist for monitoring."""

        # In a production system, this would integrate with a proper
        # threat intelligence system or WAF

        # For now, just log the event
        security_logger.log_security_event(
            event_type="ip_added_to_watchlist", severity="MEDIUM", details={"ip": client_ip}
        )

    def _add_security_headers(self, response: Response) -> None:
        """Add security headers to response."""

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Rate limiting middleware to prevent abuse."""

    def __init__(self, app, rate_limit_per_minute: int = 60, burst_limit: int = 10):
        super().__init__(app)
        self.rate_limit_per_minute = rate_limit_per_minute
        self.burst_limit = burst_limit

        # In-memory rate limit tracking (use Redis in production)
        self.request_counts: Dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self.burst_counts: Dict[str, int] = defaultdict(int)
        self.last_cleanup = time.time()

    async def dispatch(self, request: Request, call_next):
        """Apply rate limiting to requests."""

        client_ip = self._get_client_ip(request)
        current_time = time.time()

        # Cleanup old entries periodically
        if current_time - self.last_cleanup > 60:  # Every minute
            self._cleanup_old_entries()
            self.last_cleanup = current_time

        # Check rate limits
        if not self._check_rate_limit(client_ip, current_time):
            security_logger.log_security_event(
                event_type="rate_limit_exceeded",
                severity="MEDIUM",
                details={"ip": client_ip, "path": str(request.url.path)},
            )

            metrics_collector.record_security_event("rate_limit", "MEDIUM")

            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded", "retry_after": 60},
                headers={"Retry-After": "60"},
            )

        # Record the request
        self.request_counts[client_ip].append(current_time)

        return await call_next(request)

    def _get_client_ip(self, request: Request) -> str:
        """Extract client IP (same as SecurityMiddleware)."""
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()

        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip

        return request.client.host if request.client else "unknown"

    def _check_rate_limit(self, client_ip: str, current_time: float) -> bool:
        """Check if client is within rate limits."""

        requests = self.request_counts[client_ip]

        # Remove requests older than 1 minute
        minute_ago = current_time - 60
        while requests and requests[0] < minute_ago:
            requests.popleft()

        # Check per-minute limit
        if len(requests) >= self.rate_limit_per_minute:
            return False

        # Check burst limit (requests in last 10 seconds)
        ten_seconds_ago = current_time - 10
        recent_requests = sum(1 for req_time in requests if req_time > ten_seconds_ago)

        if recent_requests >= self.burst_limit:
            return False

        return True

    def _cleanup_old_entries(self) -> None:
        """Clean up old rate limit entries."""

        current_time = time.time()
        hour_ago = current_time - 3600

        # Clean up entries older than 1 hour
        for ip in list(self.request_counts.keys()):
            requests = self.request_counts[ip]

            # Remove old requests
            while requests and requests[0] < hour_ago:
                requests.popleft()

            # Remove empty entries
            if not requests:
                del self.request_counts[ip]
