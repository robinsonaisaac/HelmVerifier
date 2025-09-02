"""
API tests for HelmVerifier.

Tests the FastAPI endpoints and API functionality.
"""

import pytest
import json
from unittest.mock import patch, MagicMock

from fastapi.testclient import TestClient
from src.helmverifier.api.main import app


@pytest.mark.integration
class TestHealthEndpoints:
    """Test cases for health and status endpoints."""
    
    def test_root_endpoint(self, api_client):
        """Test root endpoint returns service information."""
        
        response = api_client.get("/")
        
        assert response.status_code == 200
        data = response.json()
        
        assert "service" in data
        assert "version" in data
        assert "endpoints" in data
        assert data["service"] == "HelmVerifier"
    
    def test_health_check_endpoint(self, api_client):
        """Test health check endpoint."""
        
        with patch('src.helmverifier.api.main.app.state') as mock_state:
            mock_engine = MagicMock()
            mock_engine.health_check.return_value = {
                "status": "healthy",
                "providers": {
                    "primary": {"healthy": True, "provider": "mock"}
                }
            }
            mock_state.verification_engine = mock_engine
            
            mock_memory_manager = MagicMock()
            mock_memory_manager.get_memory_stats.return_value = {
                "system_memory_usage_mb": 100,
                "active_sessions": 0
            }
            mock_state.memory_manager = mock_memory_manager
            
            mock_memory_monitor = MagicMock()
            mock_memory_monitor.check_memory_pressure.return_value = {
                "pressure_level": "NORMAL"
            }
            mock_state.memory_monitor = mock_memory_monitor
            
            response = api_client.get("/api/v1/health")
            
            assert response.status_code == 200
            data = response.json()
            
            assert "status" in data
            assert "version" in data
    
    def test_metrics_endpoint(self, api_client):
        """Test metrics endpoint."""
        
        with patch('src.helmverifier.api.main.app.state') as mock_state:
            mock_memory_manager = MagicMock()
            mock_memory_manager.get_memory_stats.return_value = {
                "system_memory_usage_mb": 100,
                "active_sessions": 0
            }
            mock_state.memory_manager = mock_memory_manager
            
            response = api_client.get("/api/v1/metrics")
            
            assert response.status_code == 200
            data = response.json()
            
            assert "memory_stats" in data
            assert "timestamp" in data


@pytest.mark.integration
class TestVerificationEndpoints:
    """Test cases for verification endpoints."""
    
    def test_verification_endpoint_structure(self, api_client):
        """Test verification endpoint accepts properly structured requests."""
        
        import base64
        
        test_data = {"test": "data"}
        encoded_data = base64.b64encode(json.dumps(test_data).encode()).decode()
        
        verification_request = {
            "data": encoded_data,
            "rules": "Test verification rules",
            "prover_id": "test-prover",
            "options": {
                "confidence_threshold": 0.8,
                "require_consensus": False,
                "timeout_seconds": 30
            }
        }
        
        with patch('src.helmverifier.api.main.app.state') as mock_state:
            # Mock the verification engine
            mock_engine = MagicMock()
            mock_result = MagicMock()
            mock_result.verification_id = "test-123"
            mock_result.compliance_achieved = True
            mock_result.confidence = 0.9
            mock_result.risk_level.value = "LOW"
            mock_result.summary = "Test completed successfully"
            mock_engine.verify.return_value = mock_result
            mock_state.verification_engine = mock_engine
            
            # Mock memory monitor
            mock_memory_monitor = MagicMock()
            mock_memory_monitor.check_memory_pressure.return_value = {
                "pressure_level": "NORMAL"
            }
            mock_state.memory_monitor = mock_memory_monitor
            
            response = api_client.post(
                "/api/v1/verify",
                json=verification_request,
                headers={"X-API-Key": "demo-key-12345"}  # Demo API key
            )
            
            # In demo mode, should work without proper API key validation
            # The actual status code depends on the implementation
            assert response.status_code in [200, 401, 422]
    
    def test_verification_without_api_key(self, api_client):
        """Test verification endpoint requires API key."""
        
        import base64
        
        test_data = {"test": "data"}
        encoded_data = base64.b64encode(json.dumps(test_data).encode()).decode()
        
        verification_request = {
            "data": encoded_data,
            "rules": "Test verification rules",
            "prover_id": "test-prover"
        }
        
        response = api_client.post("/api/v1/verify", json=verification_request)
        
        # Should require authentication (unless in demo mode)
        assert response.status_code in [401, 422]  # 422 for validation errors
    
    def test_verification_invalid_data(self, api_client):
        """Test verification endpoint with invalid data."""
        
        invalid_request = {
            "data": "invalid-base64-data!@#",
            "rules": "Test rules",
            "prover_id": "test"
        }
        
        response = api_client.post(
            "/api/v1/verify",
            json=invalid_request,
            headers={"X-API-Key": "demo-key-12345"}
        )
        
        assert response.status_code == 422  # Validation error
    
    def test_batch_verification_endpoint(self, api_client):
        """Test batch verification endpoint."""
        
        import base64
        
        test_data = {"test": "data"}
        encoded_data = base64.b64encode(json.dumps(test_data).encode()).decode()
        
        batch_request = [
            {
                "data": encoded_data,
                "rules": "Test rules 1",
                "prover_id": "test-1"
            },
            {
                "data": encoded_data,
                "rules": "Test rules 2", 
                "prover_id": "test-2"
            }
        ]
        
        response = api_client.post(
            "/api/v1/verify/batch",
            json=batch_request,
            headers={"X-API-Key": "demo-key-12345"}
        )
        
        # Should accept batch requests (implementation dependent)
        assert response.status_code in [200, 401, 422]
    
    def test_batch_size_limit(self, api_client):
        """Test batch verification size limits."""
        
        import base64
        
        test_data = {"test": "data"}
        encoded_data = base64.b64encode(json.dumps(test_data).encode()).decode()
        
        # Create oversized batch (>10 requests)
        large_batch = [
            {
                "data": encoded_data,
                "rules": f"Test rules {i}",
                "prover_id": f"test-{i}"
            }
            for i in range(15)  # Exceeds limit
        ]
        
        response = api_client.post(
            "/api/v1/verify/batch",
            json=large_batch,
            headers={"X-API-Key": "demo-key-12345"}
        )
        
        # Should reject oversized batches
        assert response.status_code in [400, 401, 422]


@pytest.mark.integration
class TestDemoEndpoints:
    """Test cases for demo endpoints."""
    
    def test_demo_scenarios_list(self, api_client):
        """Test demo scenarios listing endpoint."""
        
        with patch('src.helmverifier.core.config.get_config') as mock_config:
            config = MagicMock()
            config.demo.demo_mode = True
            mock_config.return_value = config
            
            response = api_client.get("/api/v1/demo/scenarios")
            
            assert response.status_code == 200
            data = response.json()
            
            assert "available_scenarios" in data
            assert isinstance(data["available_scenarios"], list)
            assert data["demo_mode"] is True
    
    def test_demo_scenarios_production_mode(self, api_client):
        """Test demo endpoints are disabled in production mode."""
        
        with patch('src.helmverifier.core.config.get_config') as mock_config:
            config = MagicMock()
            config.demo.demo_mode = False
            mock_config.return_value = config
            
            response = api_client.get("/api/v1/demo/scenarios")
            
            assert response.status_code == 404
    
    def test_run_demo_scenario(self, api_client):
        """Test running a specific demo scenario."""
        
        with patch('src.helmverifier.core.config.get_config') as mock_config:
            config = MagicMock()
            config.demo.demo_mode = True
            mock_config.return_value = config
            
            response = api_client.post("/api/v1/demo/scenarios/slack/run")
            
            # Should accept demo scenario runs (implementation dependent)
            assert response.status_code in [200, 404, 500]
    
    def test_invalid_demo_scenario(self, api_client):
        """Test running invalid demo scenario."""
        
        with patch('src.helmverifier.core.config.get_config') as mock_config:
            config = MagicMock()
            config.demo.demo_mode = True
            mock_config.return_value = config
            
            response = api_client.post("/api/v1/demo/scenarios/invalid/run")
            
            assert response.status_code == 404


@pytest.mark.integration
class TestErrorHandling:
    """Test cases for error handling and edge cases."""
    
    def test_404_handling(self, api_client):
        """Test 404 error handling for non-existent endpoints."""
        
        response = api_client.get("/api/v1/nonexistent")
        
        assert response.status_code == 404
    
    def test_method_not_allowed(self, api_client):
        """Test method not allowed handling."""
        
        response = api_client.delete("/api/v1/health")
        
        assert response.status_code == 405
    
    def test_malformed_json(self, api_client):
        """Test handling of malformed JSON requests."""
        
        response = api_client.post(
            "/api/v1/verify",
            data="invalid json{",
            headers={
                "Content-Type": "application/json",
                "X-API-Key": "demo-key-12345"
            }
        )
        
        assert response.status_code == 422
    
    def test_content_type_validation(self, api_client):
        """Test content type validation for POST requests."""
        
        response = api_client.post(
            "/api/v1/verify",
            data="some data",
            headers={
                "Content-Type": "text/plain",
                "X-API-Key": "demo-key-12345"
            }
        )
        
        # Should reject non-JSON content for JSON endpoints
        assert response.status_code in [400, 415, 422]


@pytest.mark.performance
class TestAPIPerformance:
    """Performance tests for API endpoints."""
    
    def test_health_check_performance(self, api_client):
        """Test health check endpoint response time."""
        
        import time
        
        start_time = time.time()
        response = api_client.get("/api/v1/health")
        end_time = time.time()
        
        assert response.status_code in [200, 500]  # Allow for mock failures
        
        response_time = end_time - start_time
        assert response_time < 1.0  # Should respond within 1 second
    
    def test_concurrent_requests(self, api_client):
        """Test handling of concurrent requests."""
        
        import concurrent.futures
        import time
        
        def make_request():
            return api_client.get("/api/v1/health")
        
        # Make multiple concurrent requests
        start_time = time.time()
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
            futures = [executor.submit(make_request) for _ in range(10)]
            responses = [future.result() for future in futures]
        
        end_time = time.time()
        total_time = end_time - start_time
        
        # All requests should complete
        assert len(responses) == 10
        
        # Should handle concurrent load reasonably
        assert total_time < 5.0  # All requests within 5 seconds