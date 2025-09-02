"""
Tests for demo functionality.

Tests the demo scenarios and interactive demo components.
"""

import pytest
import json
import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, patch, MagicMock

from src.helmverifier.demo.scenarios import (
    DemoScenarioRunner,
    SlackScenario, 
    MFAScenario,
    S3Scenario,
    SOC2Scenario,
    get_available_scenarios
)
from src.helmverifier.core.models import VerificationResult, RiskLevel


@pytest.mark.unit
class TestDemoScenarios:
    """Test cases for individual demo scenarios."""
    
    def test_get_available_scenarios(self):
        """Test getting list of available scenarios."""
        scenarios = get_available_scenarios()
        
        assert isinstance(scenarios, list)
        assert len(scenarios) == 4
        assert 'slack' in scenarios
        assert 'mfa' in scenarios
        assert 's3' in scenarios
        assert 'soc2' in scenarios
    
    @pytest.mark.asyncio
    async def test_slack_scenario_data_generation(self):
        """Test Slack scenario data generation."""
        scenario = SlackScenario()
        data = await scenario.generate_demo_data()
        
        assert 'type' in data
        assert data['type'] == 'slack_export'
        assert 'channels' in data
        assert 'summary' in data
        assert isinstance(data['channels'], list)
        
        # Check for credential violations
        messages = []
        for channel in data['channels']:
            messages.extend(channel.get('messages', []))
        
        flagged_messages = [msg for msg in messages if msg.get('flagged', False)]
        assert len(flagged_messages) > 0  # Should have some violations
    
    @pytest.mark.asyncio
    async def test_mfa_scenario_data_generation(self):
        """Test MFA scenario data generation."""
        scenario = MFAScenario()
        data = await scenario.generate_demo_data()
        
        assert 'type' in data
        assert data['type'] == 'mfa_compliance_audit'
        assert 'organization' in data
        assert 'user_compliance' in data
        assert 'compliance_summary' in data
        
        # Check compliance metrics
        summary = data['compliance_summary']
        assert 'compliance_rate' in summary
        assert 'non_compliant_users' in summary
        assert summary['non_compliant_users'] > 0  # Should have violations
    
    @pytest.mark.asyncio
    async def test_s3_scenario_data_generation(self):
        """Test S3 scenario data generation."""
        scenario = S3Scenario()
        data = await scenario.generate_demo_data()
        
        assert 'type' in data
        assert data['type'] == 's3_security_audit'
        assert 'aws_account' in data
        assert 'buckets' in data
        assert 'audit_summary' in data
        
        # Check for security issues
        buckets = data['buckets']
        non_compliant_buckets = [b for b in buckets if b.get('compliance_status') == 'NON_COMPLIANT']
        assert len(non_compliant_buckets) > 0  # Should have violations
    
    @pytest.mark.asyncio
    async def test_soc2_scenario_data_generation(self):
        """Test SOC 2 scenario data generation."""
        scenario = SOC2Scenario()
        data = await scenario.generate_demo_data()
        
        assert 'type' in data
        assert data['type'] == 'soc2_compliance_assessment'
        assert 'organization' in data
        assert 'trust_service_criteria' in data
        assert 'assessment_summary' in data
        
        # Check for exceptions
        criteria = data['trust_service_criteria']
        exception_criteria = [k for k, v in criteria.items() if v.get('overall_status') == 'EXCEPTION']
        assert len(exception_criteria) > 0  # Should have exceptions


@pytest.mark.unit
class TestDemoScenarioRunner:
    """Test cases for demo scenario runner."""
    
    def setup_method(self):
        """Setup test fixtures."""
        with patch('src.helmverifier.demo.scenarios.VerificationEngine') as mock_engine_class:
            self.mock_engine = MagicMock()
            mock_engine_class.return_value = self.mock_engine
            self.runner = DemoScenarioRunner()
    
    @pytest.mark.asyncio
    async def test_initialize_scenario_valid(self):
        """Test initializing valid scenarios."""
        for scenario_name in ['slack', 'mfa', 's3', 'soc2']:
            data = await self.runner.initialize_scenario(scenario_name)
            
            assert isinstance(data, dict)
            assert 'type' in data
            assert len(data) > 0
    
    @pytest.mark.asyncio
    async def test_initialize_scenario_invalid(self):
        """Test initializing invalid scenario."""
        with pytest.raises(ValueError, match="Unknown scenario"):
            await self.runner.initialize_scenario('invalid_scenario')
    
    @pytest.mark.asyncio 
    async def test_run_verification(self):
        """Test running verification on scenario data."""
        # Mock verification result
        mock_result = VerificationResult(
            verification_id="demo-test",
            compliance_achieved=False,
            confidence=0.85,
            risk_level=RiskLevel.HIGH,
            summary="Demo verification completed",
            data_hash="demo_hash",
            rules_hash="demo_rules"
        )
        self.mock_engine.verify = AsyncMock(return_value=mock_result)
        
        # Test data
        scenario_data = {
            'type': 'test_scenario',
            'data': 'test_content',
            'rules': 'No violations allowed'
        }
        
        result = await self.runner.run_verification(scenario_data)
        
        assert result is not None
        assert result.verification_id == "demo-test"
        self.mock_engine.verify.assert_called_once()
    
    @pytest.mark.asyncio
    async def test_run_all_scenarios(self):
        """Test running all demo scenarios."""
        # Mock verification results
        mock_result = VerificationResult(
            verification_id="all-scenarios-test",
            compliance_achieved=True,
            confidence=0.90,
            risk_level=RiskLevel.LOW,
            summary="All scenarios test",
            data_hash="all_hash",
            rules_hash="all_rules"
        )
        self.mock_engine.verify = AsyncMock(return_value=mock_result)
        
        results = {}
        for scenario_name in get_available_scenarios():
            scenario_data = await self.runner.initialize_scenario(scenario_name)
            result = await self.runner.run_verification(scenario_data)
            results[scenario_name] = result
        
        assert len(results) == 4
        for scenario_name, result in results.items():
            assert result is not None
            assert result.verification_id == "all-scenarios-test"


@pytest.mark.integration
class TestDemoIntegration:
    """Integration tests for demo functionality."""
    
    @pytest.mark.asyncio
    async def test_demo_with_real_data_files(self):
        """Test demo scenarios with actual demo data files."""
        demo_data_path = Path(__file__).parent.parent / "demo_data"
        
        # Test each scenario with its corresponding data file
        scenarios_files = {
            'slack': 'slack_export.json',
            'mfa': 'mfa_compliance.json', 
            's3': 's3_security_audit.json',
            'soc2': 'soc2_compliance.json'
        }
        
        for scenario_name, filename in scenarios_files.items():
            file_path = demo_data_path / filename
            if file_path.exists():
                with open(file_path, 'r') as f:
                    data = json.load(f)
                
                # Verify data structure matches scenario expectations
                if scenario_name == 'slack':
                    assert 'channels' in data
                    assert 'summary' in data
                elif scenario_name == 'mfa':
                    assert 'user_compliance' in data
                    assert 'compliance_summary' in data
                elif scenario_name == 's3':
                    assert 'buckets' in data
                    assert 'audit_summary' in data
                elif scenario_name == 'soc2':
                    assert 'trust_service_criteria' in data
                    assert 'assessment_summary' in data
    
    @patch('src.helmverifier.demo.scenarios.VerificationEngine')
    @pytest.mark.asyncio
    async def test_end_to_end_demo_verification(self, mock_engine_class):
        """Test complete end-to-end demo verification."""
        # Setup mock engine
        mock_engine = MagicMock()
        mock_result = VerificationResult(
            verification_id="e2e-demo",
            compliance_achieved=False,
            confidence=0.75,
            risk_level=RiskLevel.HIGH,
            summary="End-to-end demo test",
            data_hash="e2e_hash", 
            rules_hash="e2e_rules"
        )
        mock_engine.verify = AsyncMock(return_value=mock_result)
        mock_engine_class.return_value = mock_engine
        
        # Run demo scenario
        runner = DemoScenarioRunner()
        scenario_data = await runner.initialize_scenario('slack')
        
        # Modify scenario data to include verification rules
        scenario_data['rules'] = 'No credentials or sensitive information in messages'
        
        result = await runner.run_verification(scenario_data)
        
        assert result is not None
        assert result.compliance_achieved is False  # Slack demo should fail
        assert result.risk_level == RiskLevel.HIGH
        mock_engine.verify.assert_called_once()


@pytest.mark.performance
class TestDemoPerformance:
    """Performance tests for demo functionality."""
    
    @patch('src.helmverifier.demo.scenarios.VerificationEngine')
    @pytest.mark.asyncio
    async def test_demo_scenario_generation_performance(self, mock_engine_class):
        """Test performance of demo scenario generation."""
        mock_engine = MagicMock()
        mock_engine_class.return_value = mock_engine
        
        runner = DemoScenarioRunner()
        
        import time
        
        # Test each scenario generation time
        for scenario_name in get_available_scenarios():
            start_time = time.time()
            
            data = await runner.initialize_scenario(scenario_name)
            
            generation_time = time.time() - start_time
            
            assert data is not None
            assert generation_time < 5.0  # Should generate within 5 seconds
            assert len(json.dumps(data)) > 1000  # Should generate substantial data
    
    @patch('src.helmverifier.demo.scenarios.VerificationEngine')
    @pytest.mark.asyncio
    async def test_concurrent_scenario_processing(self, mock_engine_class):
        """Test concurrent processing of multiple scenarios."""
        mock_engine = MagicMock()
        mock_result = VerificationResult(
            verification_id="concurrent-test",
            compliance_achieved=True,
            confidence=0.85,
            risk_level=RiskLevel.MEDIUM,
            summary="Concurrent test",
            data_hash="concurrent_hash",
            rules_hash="concurrent_rules"
        )
        mock_engine.verify = AsyncMock(return_value=mock_result)
        mock_engine_class.return_value = mock_engine
        
        runner = DemoScenarioRunner()
        
        # Run all scenarios concurrently
        import time
        start_time = time.time()
        
        tasks = []
        for scenario_name in get_available_scenarios():
            async def run_scenario(name):
                data = await runner.initialize_scenario(name)
                return await runner.run_verification(data)
            
            tasks.append(run_scenario(scenario_name))
        
        results = await asyncio.gather(*tasks)
        
        total_time = time.time() - start_time
        
        assert len(results) == 4
        assert all(result is not None for result in results)
        # Concurrent execution should be faster than sequential
        assert total_time < 20.0  # Should complete within 20 seconds


@pytest.mark.unit
class TestDemoDataValidation:
    """Test cases for demo data validation and consistency."""
    
    @pytest.mark.asyncio
    async def test_scenario_data_consistency(self):
        """Test that scenario data is consistent and valid."""
        scenarios = {
            'slack': SlackScenario(),
            'mfa': MFAScenario(),
            's3': S3Scenario(), 
            'soc2': SOC2Scenario()
        }
        
        for name, scenario in scenarios.items():
            data = await scenario.generate_demo_data()
            
            # All scenarios should have consistent base structure
            assert 'type' in data
            assert isinstance(data['type'], str)
            assert len(data['type']) > 0
            
            # Data should be JSON serializable
            try:
                json.dumps(data)
            except (TypeError, ValueError):
                pytest.fail(f"Scenario {name} data is not JSON serializable")
            
            # Data should be substantial
            serialized_size = len(json.dumps(data))
            assert serialized_size > 1000, f"Scenario {name} data too small: {serialized_size} bytes"
    
    @pytest.mark.asyncio
    async def test_violation_patterns_present(self):
        """Test that demo scenarios contain expected violation patterns."""
        # Slack scenario should contain credential violations
        slack = SlackScenario()
        slack_data = await slack.generate_demo_data()
        
        messages = []
        for channel in slack_data.get('channels', []):
            messages.extend(channel.get('messages', []))
        
        flagged_messages = [msg for msg in messages if msg.get('flagged', False)]
        assert len(flagged_messages) >= 3, "Slack scenario should have multiple credential violations"
        
        # MFA scenario should have non-compliant users
        mfa = MFAScenario()
        mfa_data = await mfa.generate_demo_data()
        
        compliance_summary = mfa_data.get('compliance_summary', {})
        non_compliant = compliance_summary.get('non_compliant_users', 0)
        assert non_compliant > 0, "MFA scenario should have non-compliant users"
        
        # S3 scenario should have security issues
        s3 = S3Scenario()
        s3_data = await s3.generate_demo_data()
        
        total_issues = s3_data.get('audit_summary', {}).get('total_issues', 0)
        assert total_issues > 0, "S3 scenario should have security issues"
        
        # SOC2 scenario should have exceptions
        soc2 = SOC2Scenario()
        soc2_data = await soc2.generate_demo_data()
        
        summary = soc2_data.get('assessment_summary', {})
        exception_controls = summary.get('exception_controls', 0)
        assert exception_controls > 0, "SOC2 scenario should have control exceptions"