"""
FastAPI dependencies for authentication and authorization.

Provides dependency injection for API key validation and user context.
"""

import hashlib
from typing import Dict, Any, Optional
from fastapi import HTTPException, Depends, Request, Header

from ..core.config import get_config
from ..utils.logging import get_security_logger

config = get_config()
security_logger = get_security_logger(__name__)


async def verify_api_key(
    x_api_key: Optional[str] = Header(None), authorization: Optional[str] = Header(None)
) -> str:
    """Verify API key from headers."""

    # In demo mode, skip API key verification
    if config.demo.demo_mode:
        return "demo-api-key"

    api_key = None

    # Check X-API-Key header
    if x_api_key:
        api_key = x_api_key

    # Check Authorization header (Bearer token format)
    elif authorization and authorization.startswith("Bearer "):
        api_key = authorization[7:]  # Remove "Bearer " prefix

    if not api_key:
        security_logger.log_security_event(
            event_type="missing_api_key", severity="WARNING", details={"endpoint": "verification"}
        )

        raise HTTPException(
            status_code=401, detail="API key required", headers={"WWW-Authenticate": "Bearer"}
        )

    # Validate API key format (basic validation)
    if len(api_key) < 20:
        security_logger.log_security_event(
            event_type="invalid_api_key_format",
            severity="WARNING",
            details={"key_length": len(api_key)},
        )

        raise HTTPException(status_code=401, detail="Invalid API key format")

    # In a production system, this would validate against a database
    # For now, we'll use a simple hash-based validation
    valid_api_keys = {
        # Demo API keys (hash of "demo-key-12345")
        "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8": {
            "user_id": "demo-user",
            "permissions": ["verify", "demo"],
            "organization": "demo-org",
        }
    }

    # Hash the provided key for comparison
    api_key_hash = hashlib.sha256(api_key.encode()).hexdigest()

    if api_key_hash not in valid_api_keys:
        security_logger.log_security_event(
            event_type="invalid_api_key",
            severity="WARNING",
            details={"key_hash": api_key_hash[:16] + "..."},
        )

        raise HTTPException(status_code=401, detail="Invalid API key")

    security_logger.log_audit_event(
        action="api_key_validated",
        resource="api_authentication",
        user_id=valid_api_keys[api_key_hash]["user_id"],
        outcome="SUCCESS",
    )

    return api_key


async def get_current_user(
    request: Request, api_key: str = Depends(verify_api_key)
) -> Dict[str, Any]:
    """Get current user information from validated API key."""

    # In demo mode, return demo user
    if config.demo.demo_mode:
        return {
            "user_id": "demo-user",
            "organization": "demo-org",
            "permissions": ["verify", "demo"],
            "api_key_hash": "demo",
            "client_ip": _get_client_ip(request),
        }

    # Hash API key to look up user info
    api_key_hash = hashlib.sha256(api_key.encode()).hexdigest()

    # User database (in production, this would be from a real database)
    users = {
        "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8": {
            "user_id": "demo-user",
            "organization": "demo-org",
            "permissions": ["verify", "demo"],
            "rate_limit_tier": "standard",
        }
    }

    user_info = users.get(api_key_hash)
    if not user_info:
        # This shouldn't happen if verify_api_key passed
        raise HTTPException(status_code=401, detail="User not found")

    # Add request context
    user_info["api_key_hash"] = api_key_hash[:16] + "..."  # Truncated for logging
    user_info["client_ip"] = _get_client_ip(request)

    return user_info


async def require_permission(permission: str):
    """Dependency factory for requiring specific permissions."""

    async def check_permission(
        current_user: Dict[str, Any] = Depends(get_current_user),
    ) -> Dict[str, Any]:
        """Check if current user has required permission."""

        user_permissions = current_user.get("permissions", [])

        if permission not in user_permissions:
            security_logger.log_security_event(
                event_type="insufficient_permissions",
                severity="WARNING",
                details={
                    "user_id": current_user.get("user_id"),
                    "required_permission": permission,
                    "user_permissions": user_permissions,
                },
            )

            raise HTTPException(
                status_code=403, detail=f"Insufficient permissions. Required: {permission}"
            )

        return current_user

    return check_permission


def _get_client_ip(request: Request) -> str:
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


# Convenience dependencies for common permission checks
require_verify_permission = require_permission("verify")
require_admin_permission = require_permission("admin")
require_demo_permission = require_permission("demo")
