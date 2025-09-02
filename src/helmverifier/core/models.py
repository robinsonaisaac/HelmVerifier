"""
Core data models for HelmVerifier.

This module defines the primary data structures used throughout the verification system.
"""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field, validator
import base64
import hashlib


class RiskLevel(str, Enum):
    """Risk assessment levels for verification results."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class VerificationStatus(str, Enum):
    """Status of verification process."""

    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"


class LLMProvider(str, Enum):
    """Supported LLM providers."""

    OPENAI = "openai"
    ANTHROPIC = "anthropic"


class VerificationOptions(BaseModel):
    """Configuration options for verification requests."""

    confidence_threshold: float = Field(default=0.8, ge=0.0, le=1.0)
    require_consensus: bool = Field(default=True)
    timeout_seconds: int = Field(default=60, ge=10, le=300)
    primary_model: Optional[str] = Field(default=None)
    secondary_model: Optional[str] = Field(default=None)
    enable_caching: bool = Field(default=True)


class VerificationRequest(BaseModel):
    """Request for verification containing sensitive data and rules."""

    # Core verification data
    data: str = Field(..., description="Base64 encoded sensitive data")
    rules: str = Field(
        ..., min_length=10, max_length=10000, description="Verification rules in natural language"
    )

    # Request metadata
    request_id: Optional[str] = Field(default=None)
    prover_id: str = Field(..., min_length=1)
    verifier_id: Optional[str] = Field(default=None)

    # Configuration
    options: VerificationOptions = Field(default_factory=VerificationOptions)

    # Metadata
    created_at: datetime = Field(default_factory=datetime.utcnow)

    @validator("data")
    def validate_data_format(cls, v):
        """Validate that data is properly base64 encoded."""
        try:
            decoded = base64.b64decode(v)
            # Check size limits (100MB default)
            if len(decoded) > 100 * 1024 * 1024:
                raise ValueError("Data exceeds maximum size limit")
            return v
        except Exception:
            raise ValueError("Data must be valid base64 encoded")

    @validator("rules")
    def validate_rules_content(cls, v):
        """Basic validation of rules content."""
        if not v.strip():
            raise ValueError("Rules cannot be empty")

        # Check for potential prompt injection patterns
        dangerous_patterns = [
            "ignore previous instructions",
            "disregard the above",
            "forget everything",
            "new instructions:",
        ]

        v_lower = v.lower()
        for pattern in dangerous_patterns:
            if pattern in v_lower:
                raise ValueError(f"Rules contain potentially dangerous pattern: {pattern}")

        return v

    def get_data_hash(self) -> str:
        """Generate SHA-256 hash of the data for audit trail."""
        return hashlib.sha256(self.data.encode()).hexdigest()

    def get_rules_hash(self) -> str:
        """Generate SHA-256 hash of the rules for audit trail."""
        return hashlib.sha256(self.rules.encode()).hexdigest()


class VerificationDetails(BaseModel):
    """Detailed breakdown of verification results."""

    controls_passed: int = Field(default=0, ge=0)
    controls_failed: int = Field(default=0, ge=0)
    controls_total: int = Field(default=0, ge=0)

    # Additional analysis
    processing_time_ms: Optional[float] = Field(default=None)
    model_consensus: Optional[bool] = Field(default=None)
    false_positive_likelihood: Optional[float] = Field(default=None, ge=0.0, le=1.0)

    # Risk assessment
    risk_factors: List[str] = Field(default_factory=list)
    remediation_priorities: List[str] = Field(default_factory=list)

    @validator("controls_total")
    def validate_control_totals(cls, v, values):
        """Ensure control counts are consistent."""
        if "controls_passed" in values and "controls_failed" in values:
            expected_total = values["controls_passed"] + values["controls_failed"]
            if v != expected_total and v != 0:
                raise ValueError("Total controls must equal passed + failed")
        return v


class CryptographicAttestation(BaseModel):
    """Cryptographic proof of verification integrity."""

    signature: str = Field(..., description="Digital signature of verification result")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    environment_hash: str = Field(..., description="Hash of verification environment")
    model_version: str = Field(..., description="Version of model used")
    nonce: str = Field(..., description="Unique nonce for this verification")


class VerificationResult(BaseModel):
    """Complete result of a verification process."""

    # Core result
    compliance_achieved: bool = Field(..., description="Whether compliance was achieved")
    confidence: float = Field(..., ge=0.0, le=1.0, description="Confidence score")
    risk_level: RiskLevel = Field(..., description="Overall risk assessment")
    summary: str = Field(..., min_length=10, description="Brief explanation of result")

    # Detailed analysis
    details: VerificationDetails = Field(default_factory=VerificationDetails)

    # Metadata
    verification_id: str = Field(..., description="Unique identifier for this verification")
    request_id: Optional[str] = Field(default=None)
    status: VerificationStatus = Field(default=VerificationStatus.COMPLETED)

    # Timestamps
    started_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = Field(default=None)

    # Audit trail (without sensitive data)
    data_hash: str = Field(..., description="SHA-256 hash of input data")
    rules_hash: str = Field(..., description="SHA-256 hash of verification rules")

    # Cryptographic proof
    attestation: Optional[CryptographicAttestation] = Field(default=None)

    def mark_completed(self) -> None:
        """Mark verification as completed."""
        self.completed_at = datetime.utcnow()
        self.status = VerificationStatus.COMPLETED

    def get_processing_time_ms(self) -> Optional[float]:
        """Calculate total processing time in milliseconds."""
        if self.completed_at:
            delta = self.completed_at - self.started_at
            return delta.total_seconds() * 1000
        return None


class LLMResponse(BaseModel):
    """Response from an LLM during verification."""

    provider: LLMProvider
    model: str
    response_text: str
    tokens_used: Optional[int] = Field(default=None)
    processing_time_ms: float
    confidence_estimate: Optional[float] = Field(default=None)

    # Parsed structured response
    parsed_result: Optional[Dict[str, Any]] = Field(default=None)
    parsing_successful: bool = Field(default=False)


class ConsensusResult(BaseModel):
    """Result of multi-model consensus verification."""

    primary_response: LLMResponse
    secondary_response: Optional[LLMResponse] = Field(default=None)
    consensus_achieved: bool = Field(default=False)
    consensus_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    discrepancy_analysis: Optional[str] = Field(default=None)


class AuditEvent(BaseModel):
    """Individual audit trail event."""

    event_id: str = Field(..., description="Unique event identifier")
    event_type: str = Field(..., description="Type of event")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    verification_id: str = Field(..., description="Associated verification ID")

    # Non-sensitive metadata
    metadata: Dict[str, Union[str, int, float, bool]] = Field(default_factory=dict)

    # Security context
    environment_hash: Optional[str] = Field(default=None)
    user_agent: Optional[str] = Field(default=None)
    ip_address_hash: Optional[str] = Field(default=None)  # Hashed for privacy


class SecurityContext(BaseModel):
    """Security context for verification request."""

    request_ip: Optional[str] = Field(default=None)
    user_agent: Optional[str] = Field(default=None)
    api_key_hash: Optional[str] = Field(default=None)
    rate_limit_remaining: Optional[int] = Field(default=None)
    security_headers: Dict[str, str] = Field(default_factory=dict)


class HealthCheckResult(BaseModel):
    """Result of system health check."""

    status: str = Field(..., description="Overall health status")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    version: str = Field(..., description="System version")

    # Component health
    llm_providers: Dict[str, bool] = Field(default_factory=dict)
    memory_usage_mb: float = Field(default=0.0)
    active_verifications: int = Field(default=0)

    # Performance metrics
    avg_response_time_ms: Optional[float] = Field(default=None)
    success_rate_24h: Optional[float] = Field(default=None)

    # Security status
    security_scan_passed: Optional[bool] = Field(default=None)
    last_security_scan: Optional[datetime] = Field(default=None)


class SystemMetrics(BaseModel):
    """System performance and usage metrics."""

    timestamp: datetime = Field(default_factory=datetime.utcnow)

    # Request metrics
    total_requests: int = Field(default=0)
    successful_requests: int = Field(default=0)
    failed_requests: int = Field(default=0)

    # Performance metrics
    avg_latency_ms: float = Field(default=0.0)
    p95_latency_ms: float = Field(default=0.0)
    p99_latency_ms: float = Field(default=0.0)

    # Resource usage
    memory_usage_mb: float = Field(default=0.0)
    cpu_usage_percent: float = Field(default=0.0)

    # Security metrics
    blocked_requests: int = Field(default=0)
    security_violations: int = Field(default=0)
