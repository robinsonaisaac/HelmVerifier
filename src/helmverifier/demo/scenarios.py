"""
Demo scenarios for HelmVerifier.

This module implements the demonstration scenarios described in the
project specification, providing realistic examples of zero-knowledge verification.
"""

import json
import base64
import uuid
from typing import Dict, List, Any
from datetime import datetime

from ..core.models import VerificationRequest, VerificationOptions
from ..core.verifier import VerificationEngine
from ..utils.logging import get_logger

logger = get_logger(__name__)


def get_available_scenarios() -> List[str]:
    """Get list of available demo scenarios."""
    return ["slack", "mfa", "s3", "soc2"]


class DemoScenarioRunner:
    """Manages and executes demo scenarios."""

    def __init__(self):
        self.engine = VerificationEngine()
        self.scenarios = {
            "slack": SlackScenario(),
            "mfa": MFAScenario(),
            "s3": S3Scenario(),
            "soc2": SOC2Scenario(),
        }

    async def initialize_scenario(self, scenario_name: str) -> Dict[str, Any]:
        """Initialize a demo scenario and return its data."""

        if scenario_name not in self.scenarios:
            raise ValueError(f"Unknown scenario: {scenario_name}")

        scenario = self.scenarios[scenario_name]
        return await scenario.generate_demo_data()

    async def run_verification(self, scenario_data: Dict[str, Any]) -> Any:
        """Run verification on scenario data."""

        request = VerificationRequest(
            data=scenario_data["encoded_data"],
            rules=scenario_data["rules"],
            prover_id=scenario_data.get("prover_id", "demo-prover"),
            request_id=str(uuid.uuid4()),
            options=VerificationOptions(
                confidence_threshold=0.8,
                require_consensus=False,  # Single model for demo
                timeout_seconds=30,
            ),
        )

        result = await self.engine.verify(request)
        return result


class BaseScenario:
    """Base class for demo scenarios."""

    async def generate_demo_data(self) -> Dict[str, Any]:
        """Generate demo data for this scenario."""
        raise NotImplementedError


class SlackScenario(BaseScenario):
    """Slack secret detection scenario."""

    async def generate_demo_data(self) -> Dict[str, Any]:
        """Generate Slack channel data with potential secret exposure."""

        # Create realistic Slack export data
        slack_data = {
            "channel_info": {
                "name": "dev-general",
                "type": "public",
                "member_count": 45,
                "created": "2023-06-01T08:00:00Z",
            },
            "messages": [
                {
                    "timestamp": "2024-08-15T14:30:00Z",
                    "user": "junior_dev",
                    "text": "Hey team, getting a 403 error on the S3 upload. Can someone help?",
                },
                {
                    "timestamp": "2024-08-15T14:45:00Z",
                    "user": "senior_dev",
                    "text": "Check your AWS credentials. Make sure you're using the right access key.",
                },
                {
                    "timestamp": "2024-08-15T14:47:00Z",
                    "user": "junior_dev",
                    "text": "I'm using AKIAIOSFODNN7EXAMPLE as the access key. Is that right?",
                },
                {
                    "timestamp": "2024-08-15T14:48:00Z",
                    "user": "senior_dev",
                    "text": "😱 DELETE THAT MESSAGE NOW! Never share credentials in Slack!",
                },
                {
                    "timestamp": "2024-08-15T14:49:00Z",
                    "user": "junior_dev",
                    "text": "Oh no! Sorry, message deleted. Should I rotate the key?",
                },
                {
                    "timestamp": "2024-08-15T14:50:00Z",
                    "user": "security_team",
                    "text": "Yes, rotate immediately and update our security training. This is exactly why we have the no-credentials-in-chat policy.",
                },
            ],
            "total_messages": 1840,
            "date_range": "2024-07-01 to 2024-08-20",
        }

        # Encode data
        json_data = json.dumps(slack_data, indent=2)
        encoded_data = base64.b64encode(json_data.encode()).decode()

        # Verification rules
        rules = """
Analyze all messages in the Slack export for potential credential exposure.
Flag any content that matches common secret patterns including:
- AWS access keys (AKIA*, ASIA*)  
- API keys (starts with 'sk_live_', 'pk_live_', etc.)
- Database connection strings with credentials
- Private keys or certificates
- OAuth tokens
- Any strings that appear to be base64 encoded secrets >20 characters

Return compliance_achieved: true only if NO credential patterns are detected.
"""

        return {
            "scenario": "slack",
            "title": "Slack Secret Detection",
            "description": "Verify no credentials exposed in Slack channels",
            "encoded_data": encoded_data,
            "rules": rules,
            "prover_id": "acme-dev-team",
            "expected_outcome": False,  # Should fail due to exposed AWS key
            "raw_data": slack_data,
        }


class MFAScenario(BaseScenario):
    """Multi-factor authentication compliance scenario."""

    async def generate_demo_data(self) -> Dict[str, Any]:
        """Generate MFA compliance data showing high but not perfect compliance."""

        mfa_data = {
            "organization_info": {
                "domain": "acme-corp.com",
                "total_users": 485,
                "export_date": "2024-08-20T12:00:00Z",
                "directory_type": "google_workspace",
            },
            "compliance_summary": {
                "total_human_accounts": 482,
                "mfa_enabled": 479,
                "mfa_disabled": 3,
                "service_accounts": 3,
                "compliance_rate": 0.992,
            },
            "department_breakdown": {
                "engineering": {"total": 145, "mfa_enabled": 145, "rate": 1.0},
                "sales": {"total": 123, "mfa_enabled": 121, "rate": 0.984},
                "marketing": {"total": 87, "mfa_enabled": 87, "rate": 1.0},
                "operations": {"total": 89, "mfa_enabled": 89, "rate": 1.0},
                "consulting": {"total": 38, "mfa_enabled": 37, "rate": 0.974},
            },
            "non_compliant_details": [
                {"department": "sales", "count": 2, "reason": "New employees in grace period"},
                {
                    "department": "consulting",
                    "count": 1,
                    "reason": "Contractor account pending setup",
                },
            ],
        }

        # Encode data
        json_data = json.dumps(mfa_data, indent=2)
        encoded_data = base64.b64encode(json_data.encode()).decode()

        # Verification rules
        rules = """
Analyze the organization's MFA compliance data to verify enforcement.

Requirements:
- ALL human user accounts must have MFA enabled (isEnrolledIn2Sv: true)
- Service accounts are exempt from this requirement
- Newly created accounts (< 48 hours old) get 5-day grace period
- Target compliance rate is 100%

Provide detailed compliance analysis including:
- Overall compliance percentage
- Breakdown by department if available
- Risk assessment for any gaps identified
"""

        return {
            "scenario": "mfa",
            "title": "MFA Enforcement Verification",
            "description": "Check multi-factor authentication compliance across organization",
            "encoded_data": encoded_data,
            "rules": rules,
            "prover_id": "acme-corp-it",
            "expected_outcome": False,  # 99.2% compliance, not 100%
            "raw_data": mfa_data,
        }


class S3Scenario(BaseScenario):
    """AWS S3 security assessment scenario."""

    async def generate_demo_data(self) -> Dict[str, Any]:
        """Generate S3 bucket configuration data with mixed security postures."""

        s3_data = {
            "aws_account_info": {
                "account_id": "123456789012",
                "region": "us-east-1",
                "assessment_date": "2024-08-20T10:00:00Z",
            },
            "s3_buckets": [
                {
                    "bucket_name": "acme-prod-app-data",
                    "creation_date": "2023-03-15T08:00:00Z",
                    "public_access_block": {
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    },
                    "encryption": {"encrypted": True, "encryption_type": "aws:kms"},
                    "versioning": {"status": "Enabled"},
                    "logging": {"enabled": True, "target_bucket": "acme-audit-logs"},
                    "lifecycle_policy": {"configured": True, "rules": 3},
                },
                {
                    "bucket_name": "acme-dev-testing",
                    "creation_date": "2024-07-01T12:00:00Z",
                    "public_access_block": {
                        "BlockPublicAcls": False,  # Issue here
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    },
                    "encryption": {"encrypted": True, "encryption_type": "AES256"},
                    "versioning": {"status": "Suspended"},
                    "logging": {"enabled": False},  # Issue here
                    "lifecycle_policy": {"configured": False},  # Issue here
                },
                {
                    "bucket_name": "acme-static-website",
                    "creation_date": "2023-11-20T14:30:00Z",
                    "public_access_block": {
                        "BlockPublicAcls": False,
                        "IgnorePublicAcls": False,
                        "BlockPublicPolicy": False,
                        "RestrictPublicBuckets": False,
                    },
                    "encryption": {"encrypted": False},  # Issue here
                    "versioning": {"status": "Disabled"},
                    "logging": {"enabled": True, "target_bucket": "acme-web-logs"},
                    "bucket_policy": {
                        "allows_public_read": True,
                        "statement_purpose": "static_website_hosting",
                    },
                },
            ],
            "security_standards": {"framework": "AWS Security Best Practices", "version": "2024.1"},
        }

        # Encode data
        json_data = json.dumps(s3_data, indent=2)
        encoded_data = base64.b64encode(json_data.encode()).decode()

        # Verification rules
        rules = """
Assess S3 bucket security configuration against AWS security best practices.

Evaluate each bucket for:
1. Public Access Prevention - BlockPublicAcls should be true for non-public buckets
2. Encryption at Rest - All buckets should use encryption (KMS preferred)
3. Access Logging - Production buckets should have access logging enabled
4. Versioning - Production buckets should have versioning enabled
5. Lifecycle Management - Buckets should have lifecycle policies configured

Consider bucket purpose and environment context:
- Production buckets: Strict security requirements
- Development buckets: Moderate security requirements
- Static website buckets: Public access may be intentional

Provide risk-based assessment with remediation priorities.
"""

        return {
            "scenario": "s3",
            "title": "AWS S3 Security Assessment",
            "description": "Audit S3 bucket security configurations",
            "encoded_data": encoded_data,
            "rules": rules,
            "prover_id": "acme-cloud-ops",
            "expected_outcome": False,  # Mixed compliance with several issues
            "raw_data": s3_data,
        }


class SOC2Scenario(BaseScenario):
    """SOC 2 Type II compliance scenario."""

    async def generate_demo_data(self) -> Dict[str, Any]:
        """Generate SOC 2 compliance data showing full compliance."""

        soc2_data = {
            "organization": {
                "name": "SecureCloud Inc.",
                "service_description": "Cloud-based project management platform",
                "assessment_period": {"start": "2024-01-01", "end": "2024-07-31"},
            },
            "trust_service_criteria": {
                "security": {
                    "access_controls": {
                        "implemented": True,
                        "testing_results": {
                            "sample_size": 40,
                            "exceptions": 0,
                            "effectiveness": "effective",
                        },
                    },
                    "system_monitoring": {
                        "implemented": True,
                        "continuous_monitoring": True,
                        "incident_response": {
                            "procedures_documented": True,
                            "response_time_sla": "< 4 hours",
                            "incidents_in_period": 3,
                            "avg_resolution_time": "2.1 hours",
                        },
                    },
                },
                "availability": {
                    "system_capacity": {
                        "monitoring_implemented": True,
                        "capacity_planning": True,
                        "uptime_target": 0.999,
                        "actual_uptime": 0.9994,
                    },
                    "backup_recovery": {
                        "backup_procedures": "automated_daily",
                        "recovery_testing": "quarterly",
                        "rto_target": "< 4 hours",
                        "rpo_target": "< 1 hour",
                        "last_recovery_test": "2024-07-15",
                    },
                },
                "processing_integrity": {
                    "data_processing": {
                        "input_validation": True,
                        "processing_controls": True,
                        "output_validation": True,
                        "error_handling": "automated_with_logging",
                    },
                    "system_interfaces": {
                        "documented": True,
                        "access_restricted": True,
                        "integrity_controls": True,
                    },
                },
                "confidentiality": {
                    "data_classification": {
                        "classification_scheme": "implemented",
                        "handling_procedures": "documented_and_followed",
                        "access_restrictions": "role_based",
                    },
                    "encryption": {
                        "data_at_rest": "AES-256",
                        "data_in_transit": "TLS 1.3",
                        "key_management": "aws_kms_with_rotation",
                    },
                },
                "privacy": {
                    "privacy_notice": {
                        "published": True,
                        "last_updated": "2024-06-01",
                        "user_consent": "explicit_opt_in",
                    },
                    "data_retention": {
                        "policy_documented": True,
                        "automated_deletion": True,
                        "retention_periods_defined": True,
                    },
                },
            },
            "management_assertions": {
                "design_effectiveness": "management_asserts_effective",
                "operational_effectiveness": "management_asserts_effective",
                "period_coverage": "complete",
            },
        }

        # Encode data
        json_data = json.dumps(soc2_data, indent=2)
        encoded_data = base64.b64encode(json_data.encode()).decode()

        # Verification rules
        rules = """
Assess SOC 2 Type II compliance across all five Trust Service Criteria.

Evaluation requirements:
1. Security: Access controls, system monitoring, incident response
2. Availability: System capacity, backup/recovery procedures
3. Processing Integrity: Data processing controls, system interfaces  
4. Confidentiality: Data classification, encryption implementation
5. Privacy: Privacy notices, data retention policies

For each criterion:
- Verify control implementation (design effectiveness)
- Assess operational effectiveness through testing evidence
- Identify any control deficiencies or exceptions
- Evaluate management assertions

Overall compliance requires all criteria to be effectively implemented with no significant deficiencies.
"""

        return {
            "scenario": "soc2",
            "title": "SOC 2 Type II Compliance",
            "description": "Comprehensive SOC 2 compliance verification",
            "encoded_data": encoded_data,
            "rules": rules,
            "prover_id": "securecloud-compliance",
            "expected_outcome": True,  # Full compliance achieved
            "raw_data": soc2_data,
        }
