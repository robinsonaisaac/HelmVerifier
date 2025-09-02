"""
Configuration management for HelmVerifier.

This module handles all configuration settings, environment variables,
and system defaults.
"""

import os
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field, field_validator
from pydantic_settings import BaseSettings
from pathlib import Path


class SecurityConfig(BaseSettings):
    """Security-related configuration."""

    # Encryption
    secret_key: str = Field(..., min_length=32, description="Secret key for encryption")
    encryption_key: str = Field(..., min_length=32, description="Data encryption key")
    jwt_algorithm: str = Field(default="HS256")
    jwt_expire_minutes: int = Field(default=30)

    # Input limits
    max_input_size_mb: int = Field(default=100, ge=1, le=1000)
    max_rules_size_kb: int = Field(default=50, ge=1, le=500)
    request_timeout_seconds: int = Field(default=60, ge=10, le=300)

    # Memory management
    memory_purge_interval_seconds: int = Field(default=30, ge=10)
    max_memory_usage_mb: int = Field(default=8192)

    # Consensus
    consensus_threshold: float = Field(default=0.8, ge=0.5, le=1.0)

    class Config:
        env_prefix = "SECURITY_"


class LLMConfig(BaseSettings):
    """LLM provider configuration."""

    # API Keys
    openai_api_key: Optional[str] = Field(default=None)
    anthropic_api_key: Optional[str] = Field(default=None)

    # Default models
    default_llm_provider: str = Field(default="openai")
    primary_model: str = Field(default="gpt-4")
    secondary_model: str = Field(default="claude-3-opus-20240229")

    # Request settings
    max_tokens: int = Field(default=4096)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    request_timeout: int = Field(default=60)

    # Rate limiting
    requests_per_minute: int = Field(default=60)
    max_concurrent_requests: int = Field(default=10)

    @field_validator("default_llm_provider")
    @classmethod
    def validate_provider(cls, v: str) -> str:
        if v not in ["openai", "anthropic"]:
            raise ValueError('Provider must be "openai" or "anthropic"')
        return v

    class Config:
        env_prefix = "LLM_"


class APIConfig(BaseSettings):
    """API service configuration."""

    # Server settings
    host: str = Field(default="127.0.0.1")  # Default to localhost only for security
    port: int = Field(default=8000, ge=1, le=65535)
    environment: str = Field(default="development")
    debug: bool = Field(default=False)

    # CORS
    allowed_origins: List[str] = Field(default=["*"])
    allowed_methods: List[str] = Field(default=["GET", "POST"])
    allowed_headers: List[str] = Field(default=["*"])

    # Rate limiting
    rate_limit_per_minute: int = Field(default=10)
    rate_limit_burst: int = Field(default=5)

    class Config:
        env_prefix = "API_"


class MonitoringConfig(BaseSettings):
    """Monitoring and observability configuration."""

    # Logging
    log_level: str = Field(default="INFO")
    log_format: str = Field(default="json")

    # Metrics
    enable_metrics: bool = Field(default=True)
    metrics_port: int = Field(default=9090)

    # Tracing
    enable_tracing: bool = Field(default=False)
    jaeger_endpoint: Optional[str] = Field(default=None)

    # Health checks
    health_check_interval: int = Field(default=30)

    # External services
    sentry_dsn: Optional[str] = Field(default=None)

    class Config:
        env_prefix = "MONITORING_"


class DemoConfig(BaseSettings):
    """Demo and testing configuration."""

    demo_mode: bool = Field(default=False)
    demo_data_path: str = Field(default="./demo_data")

    # Demo scenarios
    available_scenarios: List[str] = Field(default=["slack", "mfa", "s3", "soc2"])

    # Testing
    test_mode: bool = Field(default=False)
    mock_llm_responses: bool = Field(default=False)

    class Config:
        env_prefix = "DEMO_"


class Config:
    """Master configuration class combining all config sections."""

    def __init__(self):
        self.security = SecurityConfig()
        self.llm = LLMConfig()
        self.api = APIConfig()
        self.monitoring = MonitoringConfig()
        self.demo = DemoConfig()

        # Validate configuration
        self._validate_config()

    def _validate_config(self) -> None:
        """Validate cross-section configuration dependencies."""

        # Check LLM API keys
        if not self.llm.openai_api_key and not self.llm.anthropic_api_key:
            if not self.demo.demo_mode:
                raise ValueError("At least one LLM API key must be provided")

        # Validate model availability
        if self.llm.default_llm_provider == "openai" and not self.llm.openai_api_key:
            if not self.demo.demo_mode:
                raise ValueError("OpenAI API key required for OpenAI provider")

        if self.llm.default_llm_provider == "anthropic" and not self.llm.anthropic_api_key:
            if not self.demo.demo_mode:
                raise ValueError("Anthropic API key required for Anthropic provider")

    @property
    def is_production(self) -> bool:
        """Check if running in production mode."""
        return self.api.environment.lower() == "production"

    @property
    def is_development(self) -> bool:
        """Check if running in development mode."""
        return self.api.environment.lower() == "development"

    def get_data_size_limit_bytes(self) -> int:
        """Get maximum data size in bytes."""
        return self.security.max_input_size_mb * 1024 * 1024

    def get_rules_size_limit_bytes(self) -> int:
        """Get maximum rules size in bytes."""
        return self.security.max_rules_size_kb * 1024

    def to_dict(self) -> Dict:
        """Convert configuration to dictionary (excluding secrets)."""
        return {
            "api": {
                "host": self.api.host,
                "port": self.api.port,
                "environment": self.api.environment,
                "debug": self.api.debug,
            },
            "security": {
                "max_input_size_mb": self.security.max_input_size_mb,
                "max_rules_size_kb": self.security.max_rules_size_kb,
                "request_timeout_seconds": self.security.request_timeout_seconds,
                "consensus_threshold": self.security.consensus_threshold,
            },
            "llm": {
                "default_provider": self.llm.default_llm_provider,
                "primary_model": self.llm.primary_model,
                "secondary_model": self.llm.secondary_model,
                "max_tokens": self.llm.max_tokens,
                "temperature": self.llm.temperature,
            },
            "monitoring": {
                "log_level": self.monitoring.log_level,
                "enable_metrics": self.monitoring.enable_metrics,
                "enable_tracing": self.monitoring.enable_tracing,
            },
            "demo": {
                "demo_mode": self.demo.demo_mode,
                "available_scenarios": self.demo.available_scenarios,
            },
        }


# Global configuration instance
config = Config()


def get_config() -> Config:
    """Get the global configuration instance."""
    return config


def reload_config() -> Config:
    """Reload configuration from environment variables."""
    global config
    config = Config()
    return config
