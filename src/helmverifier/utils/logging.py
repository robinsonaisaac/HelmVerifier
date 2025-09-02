"""
Logging utilities for HelmVerifier.

Provides structured logging with security-conscious design that avoids
logging sensitive data.
"""

import logging
import sys
import json
from typing import Any, Dict, Optional
from datetime import datetime
from pathlib import Path

# Global logger configuration
_loggers = {}
_configured = False


class SecurityFilter(logging.Filter):
    """Filter to prevent sensitive data from being logged."""

    SENSITIVE_KEYS = [
        "password",
        "secret",
        "token",
        "key",
        "credential",
        "authorization",
        "cookie",
        "session",
        "data",
    ]

    def filter(self, record: logging.LogRecord) -> bool:
        """Filter log records to remove sensitive information."""

        # Clean the message
        if hasattr(record, "msg") and isinstance(record.msg, str):
            record.msg = self._sanitize_message(record.msg)

        # Clean any additional arguments
        if hasattr(record, "args") and record.args:
            record.args = tuple(self._sanitize_value(arg) for arg in record.args)

        return True

    def _sanitize_message(self, message: str) -> str:
        """Sanitize log message to remove sensitive patterns."""

        import re

        # Pattern for potential API keys
        message = re.sub(
            r'["\']?(?:api[_-]?key|token|secret|password)["\']?\s*[:=]\s*["\']?[a-zA-Z0-9+/=]{8,}["\']?',
            '"***REDACTED***"',
            message,
            flags=re.IGNORECASE,
        )

        # Pattern for AWS keys
        message = re.sub(r"AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}", "AKIA***REDACTED***", message)

        # Pattern for base64 data that might be sensitive
        message = re.sub(r"[A-Za-z0-9+/]{64,}={0,2}", "***BASE64_DATA_REDACTED***", message)

        return message

    def _sanitize_value(self, value: Any) -> Any:
        """Sanitize a value to remove sensitive information."""

        if isinstance(value, str):
            return self._sanitize_message(value)
        elif isinstance(value, dict):
            return {
                k: "***REDACTED***" if k.lower() in self.SENSITIVE_KEYS else v
                for k, v in value.items()
            }
        else:
            return value


class StructuredFormatter(logging.Formatter):
    """JSON formatter for structured logging."""

    def format(self, record: logging.LogRecord) -> str:
        """Format log record as JSON."""

        log_data = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }

        # Add extra fields if present
        if hasattr(record, "extra_fields"):
            log_data.update(record.extra_fields)

        # Add exception info if present
        if record.exc_info:
            log_data["exception"] = self.formatException(record.exc_info)

        return json.dumps(log_data, default=str)


def setup_logging(
    log_level: str = "INFO", log_format: str = "json", log_file: Optional[str] = None
) -> None:
    """
    Configure logging for the application.

    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_format: Format type ("json" or "text")
        log_file: Optional file path for logging output
    """

    global _configured

    if _configured:
        return

    # Configure root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, log_level.upper()))

    # Remove existing handlers
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)

    # Create console handler
    console_handler = logging.StreamHandler(sys.stdout)

    # Create formatter
    if log_format.lower() == "json":
        formatter = StructuredFormatter()
    else:
        formatter = logging.Formatter(
            fmt="%(asctime)s - %(name)s - %(levelname)s - %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
        )

    console_handler.setFormatter(formatter)

    # Add security filter
    security_filter = SecurityFilter()
    console_handler.addFilter(security_filter)

    root_logger.addHandler(console_handler)

    # Add file handler if specified
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        file_handler = logging.FileHandler(log_file)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(security_filter)

        root_logger.addHandler(file_handler)

    # Set specific logger levels
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("openai").setLevel(logging.WARNING)
    logging.getLogger("anthropic").setLevel(logging.WARNING)

    _configured = True


def get_logger(name: str) -> logging.Logger:
    """
    Get a logger instance with the specified name.

    Args:
        name: Logger name (typically __name__)

    Returns:
        Logger instance
    """

    global _loggers, _configured

    if not _configured:
        setup_logging()

    if name not in _loggers:
        logger = logging.getLogger(name)
        _loggers[name] = logger

    return _loggers[name]


class SecurityAwareLogger:
    """Logger wrapper with additional security features."""

    def __init__(self, logger: logging.Logger):
        self.logger = logger

    def log_verification_start(self, verification_id: str, prover_id: str) -> None:
        """Log start of verification without sensitive data."""
        self.logger.info(
            "Verification started",
            extra={
                "extra_fields": {
                    "verification_id": verification_id,
                    "prover_id": prover_id,
                    "event_type": "verification_start",
                }
            },
        )

    def log_verification_complete(
        self,
        verification_id: str,
        compliance_achieved: bool,
        confidence: float,
        processing_time_ms: float,
    ) -> None:
        """Log completion of verification."""
        self.logger.info(
            "Verification completed",
            extra={
                "extra_fields": {
                    "verification_id": verification_id,
                    "compliance_achieved": compliance_achieved,
                    "confidence": confidence,
                    "processing_time_ms": processing_time_ms,
                    "event_type": "verification_complete",
                }
            },
        )

    def log_security_event(self, event_type: str, severity: str, details: Dict[str, Any]) -> None:
        """Log security-related events."""

        # Sanitize details to remove sensitive information
        sanitized_details = {}
        for key, value in details.items():
            if key.lower() in SecurityFilter.SENSITIVE_KEYS:
                sanitized_details[key] = "***REDACTED***"
            else:
                sanitized_details[key] = value

        log_method = getattr(self.logger, severity.lower(), self.logger.info)
        log_method(
            f"Security event: {event_type}",
            extra={
                "extra_fields": {
                    "event_type": "security_event",
                    "security_event_type": event_type,
                    "severity": severity,
                    "details": sanitized_details,
                }
            },
        )

    def log_performance_metric(
        self,
        metric_name: str,
        metric_value: float,
        unit: str = "",
        tags: Optional[Dict[str, str]] = None,
    ) -> None:
        """Log performance metrics."""

        self.logger.info(
            f"Performance metric: {metric_name}",
            extra={
                "extra_fields": {
                    "event_type": "performance_metric",
                    "metric_name": metric_name,
                    "metric_value": metric_value,
                    "unit": unit,
                    "tags": tags or {},
                }
            },
        )

    def log_audit_event(
        self,
        action: str,
        resource: str,
        user_id: Optional[str] = None,
        outcome: str = "SUCCESS",
        additional_info: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Log audit trail events."""

        self.logger.info(
            f"Audit event: {action}",
            extra={
                "extra_fields": {
                    "event_type": "audit_event",
                    "action": action,
                    "resource": resource,
                    "user_id": user_id,
                    "outcome": outcome,
                    "additional_info": additional_info or {},
                }
            },
        )


def get_security_logger(name: str) -> SecurityAwareLogger:
    """Get a security-aware logger instance."""
    base_logger = get_logger(name)
    return SecurityAwareLogger(base_logger)
