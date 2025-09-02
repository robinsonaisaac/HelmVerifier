"""
Pytest configuration and fixtures for HelmVerifier tests.

Provides common test fixtures and configuration.
"""

import asyncio
import pytest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

from src.helmverifier.core.config import Config
from src.helmverifier.core.verifier import VerificationEngine
from src.helmverifier.core.models import VerificationRequest, VerificationOptions


@pytest.fixture(scope="session")
def event_loop():
    """Create an instance of the default event loop for the test session."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def test_config():
    """Provide test configuration."""
    config = Config()
    
    # Override for testing
    config.demo.demo_mode = True
    config.demo.mock_llm_responses = True
    config.security.max_input_size_mb = 1  # Small limit for tests
    config.api.debug = True
    
    return config


@pytest.fixture
def mock_verification_engine():
    """Mock verification engine for testing."""
    
    engine = MagicMock()
    engine.verify = AsyncMock()
    engine.health_check = AsyncMock(return_value={
        "status": "healthy",
        "providers": {
            "primary": {"healthy": True, "provider": "mock", "model": "mock-model"}
        },
        "memory": {"active_sessions": 0, "memory_usage_mb": 100}
    })
    
    return engine


@pytest.fixture
def sample_verification_request():
    """Sample verification request for testing."""
    
    import base64
    
    sample_data = {"test": "data", "sensitive": "information"}
    encoded_data = base64.b64encode(str(sample_data).encode()).decode()
    
    return VerificationRequest(
        data=encoded_data,
        rules="Test verification rules",
        prover_id="test-prover",
        options=VerificationOptions(
            confidence_threshold=0.8,
            require_consensus=False,
            timeout_seconds=30
        )
    )


@pytest.fixture
def sample_demo_data():
    """Sample demo data for testing scenarios."""
    
    return {
        "slack": {
            "channel_info": {"name": "test-channel", "type": "public"},
            "messages": [
                {"timestamp": "2024-01-01T12:00:00Z", "user": "test", "text": "Hello world"}
            ]
        },
        "mfa": {
            "organization_info": {"domain": "test.com", "total_users": 10},
            "compliance_summary": {"mfa_enabled": 10, "mfa_disabled": 0}
        }
    }


@pytest.fixture
def test_data_dir():
    """Path to test data directory."""
    return Path(__file__).parent / "data"


@pytest.fixture(autouse=True)
def setup_test_environment(monkeypatch):
    """Setup test environment with proper configuration."""
    
    # Set test environment variables
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("MOCK_LLM_RESPONSES", "true")


@pytest.fixture
def api_client():
    """FastAPI test client."""
    
    from fastapi.testclient import TestClient
    from src.helmverifier.api.main import app
    
    return TestClient(app)


# Markers for different test categories
pytest.mark.unit = pytest.mark.unit
pytest.mark.integration = pytest.mark.integration
pytest.mark.security = pytest.mark.security
pytest.mark.performance = pytest.mark.performance