"""
Tests for CLI functionality.

Tests the command-line interface components including prover, verifier, and main CLI.
"""

import pytest
import tempfile
import json
import base64
from pathlib import Path
from unittest.mock import AsyncMock, patch, MagicMock
from click.testing import CliRunner

from src.helmverifier.cli.main import app as cli_app
from src.helmverifier.cli.prover import app as prover_app  
from src.helmverifier.cli.verifier import app as verifier_app
from src.helmverifier.core.models import VerificationResult, RiskLevel, VerificationStatus


@pytest.mark.unit
class TestCLIMain:
    """Test cases for main CLI application."""
    
    def test_cli_help(self):
        """Test CLI help command."""
        runner = CliRunner()
        result = runner.invoke(cli_app, ['--help'])
        
        assert result.exit_code == 0
        assert 'HelmVerifier' in result.output
        assert 'Commands:' in result.output
    
    def test_cli_version(self):
        """Test CLI version command."""
        runner = CliRunner()
        result = runner.invoke(cli_app, ['--version'])
        
        assert result.exit_code == 0
        assert '0.1.0' in result.output
    
    @patch('src.helmverifier.cli.main.get_config')
    def test_cli_config_debug(self, mock_config):
        """Test CLI with debug configuration."""
        config = MagicMock()
        config.api.debug = True
        mock_config.return_value = config
        
        runner = CliRunner()
        result = runner.invoke(cli_app, ['config', '--show'])
        
        assert result.exit_code == 0


@pytest.mark.unit
class TestProverCLI:
    """Test cases for prover CLI functionality."""
    
    def setup_method(self):
        """Setup test fixtures."""
        self.runner = CliRunner()
        self.temp_dir = tempfile.mkdtemp()
        
        # Create test data file
        self.test_data = {"test": "data", "sensitive": "information"}
        self.test_file = Path(self.temp_dir) / "test_data.json"
        with open(self.test_file, 'w') as f:
            json.dump(self.test_data, f)
            
        self.output_file = Path(self.temp_dir) / "output.json"
    
    def test_prover_help(self):
        """Test prover help command."""
        result = self.runner.invoke(prover_app, ['--help'])
        
        assert result.exit_code == 0
        assert 'Prove compliance' in result.output
        assert '--data' in result.output
        assert '--rules' in result.output
    
    def test_prover_missing_args(self):
        """Test prover with missing required arguments."""
        result = self.runner.invoke(prover_app, [])
        
        assert result.exit_code != 0
        assert 'Missing option' in result.output
    
    @patch('src.helmverifier.cli.prover.VerificationEngine')
    def test_prover_basic_execution(self, mock_engine_class):
        """Test basic prover execution."""
        # Mock verification engine
        mock_engine = MagicMock()
        mock_result = VerificationResult(
            verification_id="test-123",
            compliance_achieved=True,
            confidence=0.95,
            risk_level=RiskLevel.LOW,
            summary="Test verification completed",
            data_hash="test_hash",
            rules_hash="rules_hash"
        )
        mock_result.status = VerificationStatus.COMPLETED
        mock_engine.verify = AsyncMock(return_value=mock_result)
        mock_engine_class.return_value = mock_engine
        
        result = self.runner.invoke(prover_app, [
            '--data', str(self.test_file),
            '--rules', 'Test verification rules',
            '--output', str(self.output_file)
        ])
        
        assert result.exit_code == 0
        assert 'Verification completed' in result.output
        assert self.output_file.exists()
    
    @patch('src.helmverifier.cli.prover.VerificationEngine')
    def test_prover_verification_failure(self, mock_engine_class):
        """Test prover handling verification failure."""
        mock_engine = MagicMock()
        mock_engine.verify = AsyncMock(side_effect=Exception("Verification failed"))
        mock_engine_class.return_value = mock_engine
        
        result = self.runner.invoke(prover_app, [
            '--data', str(self.test_file),
            '--rules', 'Test rules',
            '--output', str(self.output_file)
        ])
        
        assert result.exit_code != 0
        assert 'Error during verification' in result.output
    
    def test_prover_invalid_data_file(self):
        """Test prover with non-existent data file."""
        result = self.runner.invoke(prover_app, [
            '--data', '/nonexistent/file.json',
            '--rules', 'Test rules',
            '--output', str(self.output_file)
        ])
        
        assert result.exit_code != 0
        assert 'Error reading data file' in result.output
    
    @patch('src.helmverifier.cli.prover.VerificationEngine')
    def test_prover_with_options(self, mock_engine_class):
        """Test prover with verification options."""
        mock_engine = MagicMock()
        mock_result = VerificationResult(
            verification_id="test-456",
            compliance_achieved=False,
            confidence=0.85,
            risk_level=RiskLevel.MEDIUM,
            summary="Test verification with options",
            data_hash="test_hash2",
            rules_hash="rules_hash2"
        )
        mock_result.status = VerificationStatus.COMPLETED
        mock_engine.verify = AsyncMock(return_value=mock_result)
        mock_engine_class.return_value = mock_engine
        
        result = self.runner.invoke(prover_app, [
            '--data', str(self.test_file),
            '--rules', 'Test rules with options',
            '--output', str(self.output_file),
            '--confidence-threshold', '0.9',
            '--require-consensus',
            '--timeout', '60'
        ])
        
        assert result.exit_code == 0
        mock_engine.verify.assert_called_once()


@pytest.mark.unit
class TestVerifierCLI:
    """Test cases for verifier CLI functionality."""
    
    def setup_method(self):
        """Setup test fixtures."""
        self.runner = CliRunner()
        self.temp_dir = tempfile.mkdtemp()
        
        # Create test result file
        self.test_result = {
            "verification_id": "test-789",
            "compliance_achieved": True,
            "confidence": 0.92,
            "risk_level": "LOW",
            "summary": "Verification successful",
            "status": "COMPLETED",
            "created_at": "2024-08-20T12:00:00Z",
            "completed_at": "2024-08-20T12:01:00Z"
        }
        self.result_file = Path(self.temp_dir) / "result.json"
        with open(self.result_file, 'w') as f:
            json.dump(self.test_result, f)
    
    def test_verifier_help(self):
        """Test verifier help command."""
        result = self.runner.invoke(verifier_app, ['--help'])
        
        assert result.exit_code == 0
        assert 'Verify and display' in result.output
        assert '--result' in result.output
    
    def test_verifier_basic_execution(self):
        """Test basic verifier execution."""
        result = self.runner.invoke(verifier_app, [
            '--result', str(self.result_file)
        ])
        
        assert result.exit_code == 0
        assert 'Verification ID' in result.output
        assert 'test-789' in result.output
        assert 'COMPLIANT' in result.output
    
    def test_verifier_detailed_output(self):
        """Test verifier with detailed output."""
        result = self.runner.invoke(verifier_app, [
            '--result', str(self.result_file),
            '--detailed'
        ])
        
        assert result.exit_code == 0
        assert 'Confidence Score' in result.output
        assert '92%' in result.output or '0.92' in result.output
    
    def test_verifier_json_output(self):
        """Test verifier with JSON output format."""
        result = self.runner.invoke(verifier_app, [
            '--result', str(self.result_file),
            '--format', 'json'
        ])
        
        assert result.exit_code == 0
        # Should be valid JSON
        try:
            json.loads(result.output)
        except json.JSONDecodeError:
            pytest.fail("Output is not valid JSON")
    
    def test_verifier_invalid_result_file(self):
        """Test verifier with non-existent result file."""
        result = self.runner.invoke(verifier_app, [
            '--result', '/nonexistent/result.json'
        ])
        
        assert result.exit_code != 0
        assert 'Error reading result file' in result.output
    
    def test_verifier_invalid_json(self):
        """Test verifier with invalid JSON result file."""
        invalid_file = Path(self.temp_dir) / "invalid.json"
        with open(invalid_file, 'w') as f:
            f.write("invalid json content")
        
        result = self.runner.invoke(verifier_app, [
            '--result', str(invalid_file)
        ])
        
        assert result.exit_code != 0
        assert 'Invalid JSON' in result.output


@pytest.mark.integration
class TestCLIIntegration:
    """Integration tests for CLI components."""
    
    def setup_method(self):
        """Setup test fixtures."""
        self.runner = CliRunner()
        self.temp_dir = tempfile.mkdtemp()
    
    @patch('src.helmverifier.cli.prover.VerificationEngine')
    def test_prover_to_verifier_pipeline(self, mock_engine_class):
        """Test complete prover to verifier pipeline."""
        # Setup mock engine
        mock_engine = MagicMock()
        mock_result = VerificationResult(
            verification_id="pipeline-test",
            compliance_achieved=True,
            confidence=0.88,
            risk_level=RiskLevel.LOW,
            summary="Pipeline test successful",
            data_hash="pipeline_hash",
            rules_hash="pipeline_rules"
        )
        mock_result.status = VerificationStatus.COMPLETED
        mock_engine.verify = AsyncMock(return_value=mock_result)
        mock_engine_class.return_value = mock_engine
        
        # Create test data
        test_data = {"pipeline": "test", "data": "value"}
        data_file = Path(self.temp_dir) / "pipeline_data.json"
        result_file = Path(self.temp_dir) / "pipeline_result.json"
        
        with open(data_file, 'w') as f:
            json.dump(test_data, f)
        
        # Run prover
        prover_result = self.runner.invoke(prover_app, [
            '--data', str(data_file),
            '--rules', 'Pipeline test rules',
            '--output', str(result_file)
        ])
        
        assert prover_result.exit_code == 0
        assert result_file.exists()
        
        # Run verifier on result
        verifier_result = self.runner.invoke(verifier_app, [
            '--result', str(result_file)
        ])
        
        assert verifier_result.exit_code == 0
        assert 'pipeline-test' in verifier_result.output
    
    def test_cli_error_handling(self):
        """Test CLI error handling and user-friendly messages."""
        # Test prover with malformed data
        malformed_file = Path(self.temp_dir) / "malformed.json"
        with open(malformed_file, 'w') as f:
            f.write("not valid json {")
        
        result = self.runner.invoke(prover_app, [
            '--data', str(malformed_file),
            '--rules', 'Test rules'
        ])
        
        assert result.exit_code != 0
        assert 'Error reading data file' in result.output


@pytest.mark.performance  
class TestCLIPerformance:
    """Performance tests for CLI components."""
    
    def setup_method(self):
        """Setup performance test fixtures."""
        self.runner = CliRunner()
        self.temp_dir = tempfile.mkdtemp()
    
    @patch('src.helmverifier.cli.prover.VerificationEngine')
    def test_large_data_processing(self, mock_engine_class):
        """Test CLI performance with large data files."""
        # Create large test data (1MB)
        large_data = {"data": "x" * (1024 * 1024)}
        large_file = Path(self.temp_dir) / "large_data.json"
        
        with open(large_file, 'w') as f:
            json.dump(large_data, f)
        
        # Mock engine with reasonable response time
        mock_engine = MagicMock()
        mock_result = VerificationResult(
            verification_id="perf-test",
            compliance_achieved=True,
            confidence=0.95,
            risk_level=RiskLevel.LOW,
            summary="Performance test",
            data_hash="perf_hash",
            rules_hash="perf_rules"
        )
        mock_result.status = VerificationStatus.COMPLETED
        mock_engine.verify = AsyncMock(return_value=mock_result)
        mock_engine_class.return_value = mock_engine
        
        import time
        start_time = time.time()
        
        result = self.runner.invoke(prover_app, [
            '--data', str(large_file),
            '--rules', 'Performance test rules',
            '--output', str(Path(self.temp_dir) / "perf_result.json")
        ])
        
        processing_time = time.time() - start_time
        
        assert result.exit_code == 0
        # Should process within reasonable time (generous for CI)
        assert processing_time < 30.0  # 30 seconds max