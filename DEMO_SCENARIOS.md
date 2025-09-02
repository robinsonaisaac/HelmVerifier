# HelmVerifier Demo Scenarios
## Balanced Use Cases for Zero-Knowledge Verification

---

## Overview

The demo scenarios showcase HelmVerifier's capabilities across different security and compliance domains. Each scenario includes both compliant and non-compliant examples to demonstrate the system's discrimination ability and real-world applicability.

```mermaid
graph TD
    A[Demo Scenarios] --> B[Slack Security]
    A --> C[MFA Enforcement]
    A --> D[Cloud Security]
    A --> E[SOC 2 Compliance]
    
    B --> B1[Clean Channels ✓]
    B --> B2[Secret Exposure ✗]
    
    C --> C1[99.2% Adoption]
    C --> C2[Risk Assessment]
    
    D --> D1[Security Posture Analysis]
    D --> D2[Remediation Tracking]
    
    E --> E1[Full Compliance ✓]
    E --> E2[Control Gaps Analysis]
```

---

## Scenario 1: Slack Secret Detection

### Background
Organizations need to verify that developers haven't accidentally shared credentials in communication channels. This scenario demonstrates sensitive content analysis without exposing the actual communications.

### Scenario 1A: Compliant Channel (Pass)

#### Mock Data Structure
```json
{
  "channel_info": {
    "name": "backend-team",
    "type": "private",
    "member_count": 12,
    "created": "2024-01-15T10:00:00Z"
  },
  "messages": [
    {
      "timestamp": "2024-08-20T09:15:00Z",
      "user": "dev_alice",
      "text": "Morning team! Working on the authentication service refactor today."
    },
    {
      "timestamp": "2024-08-20T09:22:00Z", 
      "user": "dev_bob",
      "text": "Great! I'll help with the database integration. Using the config service for credentials?"
    },
    {
      "timestamp": "2024-08-20T09:25:00Z",
      "user": "dev_alice", 
      "text": "Yes, following our security guidelines. All secrets go through HashiCorp Vault."
    },
    {
      "timestamp": "2024-08-20T10:30:00Z",
      "user": "dev_charlie",
      "text": "Code review ready for the JWT implementation. Link in thread."
    },
    {
      "timestamp": "2024-08-20T11:00:00Z",
      "user": "dev_alice",
      "text": "Thanks! Also updated our deployment docs with the new environment variables."
    }
  ],
  "total_messages": 247,
  "date_range": "2024-08-01 to 2024-08-20"
}
```

#### Verification Rule
```
Analyze all messages in the Slack export for potential credential exposure. 
Flag any content that matches common secret patterns including:
- AWS access keys (AKIA*, ASIA*)
- API keys (starts with 'sk_live_', 'pk_live_', etc.)
- Database connection strings with credentials
- Private keys or certificates
- OAuth tokens
- Any strings that appear to be base64 encoded secrets >20 characters

Return compliance_achieved: true only if NO credential patterns are detected.
```

#### Expected Result
```json
{
  "compliance_achieved": true,
  "confidence": 0.94,
  "risk_level": "LOW",
  "summary": "No credential patterns detected in 247 messages across 20-day period",
  "details": {
    "messages_analyzed": 247,
    "secret_patterns_checked": 15,
    "potential_secrets_found": 0,
    "false_positive_likelihood": 0.02
  }
}
```

### Scenario 1B: Secret Exposure (Fail)

#### Mock Data Structure
```json
{
  "channel_info": {
    "name": "dev-general",
    "type": "public",
    "member_count": 45,
    "created": "2023-06-01T08:00:00Z"
  },
  "messages": [
    {
      "timestamp": "2024-08-15T14:30:00Z",
      "user": "junior_dev",
      "text": "Hey team, getting a 403 error on the S3 upload. Can someone help?"
    },
    {
      "timestamp": "2024-08-15T14:45:00Z",
      "user": "senior_dev",
      "text": "Check your AWS credentials. Make sure you're using the right access key."
    },
    {
      "timestamp": "2024-08-15T14:47:00Z",
      "user": "junior_dev",
      "text": "I'm using AKIAIOSFODNN7EXAMPLE as the access key. Is that right?"
    },
    {
      "timestamp": "2024-08-15T14:48:00Z",
      "user": "senior_dev",
      "text": "😱 DELETE THAT MESSAGE NOW! Never share credentials in Slack!"
    },
    {
      "timestamp": "2024-08-15T14:49:00Z",
      "user": "junior_dev",
      "text": "Oh no! Sorry, message deleted. Should I rotate the key?"
    }
  ],
  "total_messages": 1840,
  "date_range": "2024-07-01 to 2024-08-20"
}
```

#### Expected Result
```json
{
  "compliance_achieved": false,
  "confidence": 0.98,
  "risk_level": "CRITICAL",
  "summary": "AWS access key detected in public channel message",
  "details": {
    "messages_analyzed": 1840,
    "secret_patterns_checked": 15,
    "potential_secrets_found": 1,
    "secret_types_detected": ["aws_access_key"],
    "exposure_severity": "HIGH",
    "channel_visibility": "public"
  }
}
```

---

## Scenario 2: Multi-Factor Authentication Enforcement

### Background
Verify that all users in an organization have MFA enabled, demonstrating graduated compliance assessment for near-miss scenarios.

### Scenario 2A: High Compliance (99.2%)

#### Mock Data Structure
```json
{
  "organization_info": {
    "domain": "acme-corp.com",
    "total_users": 485,
    "export_date": "2024-08-20T12:00:00Z",
    "directory_type": "google_workspace"
  },
  "users": [
    {
      "email": "alice@acme-corp.com",
      "name": "Alice Johnson",
      "isEnrolledIn2Sv": true,
      "last_login": "2024-08-19T16:30:00Z",
      "account_status": "active",
      "department": "engineering"
    },
    {
      "email": "bob@acme-corp.com", 
      "name": "Bob Smith",
      "isEnrolledIn2Sv": true,
      "last_login": "2024-08-20T09:15:00Z",
      "account_status": "active",
      "department": "marketing"
    },
    {
      "email": "temp.contractor1@acme-corp.com",
      "name": "Temporary Contractor",
      "isEnrolledIn2Sv": false,
      "last_login": "2024-08-18T10:00:00Z",
      "account_status": "active",
      "department": "consulting",
      "account_created": "2024-08-15T00:00:00Z"
    },
    {
      "email": "new.employee@acme-corp.com",
      "name": "New Employee", 
      "isEnrolledIn2Sv": false,
      "last_login": null,
      "account_status": "provisioned",
      "department": "sales",
      "account_created": "2024-08-19T00:00:00Z"
    },
    {
      "email": "legacy.service@acme-corp.com",
      "name": "Legacy Service Account",
      "isEnrolledIn2Sv": false,
      "last_login": "2024-08-17T02:00:00Z",
      "account_status": "active",
      "department": "system",
      "account_type": "service"
    }
  ],
  "compliance_summary": {
    "total_human_accounts": 482,
    "mfa_enabled": 479,
    "mfa_disabled": 3,
    "service_accounts": 3
  }
}
```

#### Verification Rule
```
Analyze the Google Workspace user export to verify MFA compliance.

Requirements:
- ALL human user accounts must have isEnrolledIn2Sv: true
- Service accounts (account_type: "service") are exempt
- Newly created accounts (< 48 hours old) get 5-day grace period
- Suspended accounts are exempt from this requirement

Provide detailed compliance analysis including:
- Overall compliance percentage
- Breakdown by department
- Specific non-compliant accounts (without PII)
- Risk assessment for gaps
```

#### Expected Result
```json
{
  "compliance_achieved": false,
  "confidence": 0.96,
  "risk_level": "MEDIUM",
  "summary": "99.2% MFA adoption - 3 accounts pending enrollment",
  "details": {
    "total_human_accounts": 482,
    "mfa_enabled_accounts": 479,
    "compliance_rate": 0.992,
    "non_compliant_breakdown": {
      "grace_period_accounts": 1,
      "overdue_accounts": 2
    },
    "department_compliance": {
      "engineering": 1.0,
      "marketing": 1.0,
      "sales": 0.95,
      "consulting": 0.88
    },
    "risk_factors": [
      "contractor_accounts_lower_compliance",
      "new_employee_onboarding_gap"
    ]
  }
}
```

### Scenario 2B: Critical Gap Analysis

#### Mock Data - Large Organization
```json
{
  "organization_info": {
    "domain": "bigcorp-enterprise.com", 
    "total_users": 2847,
    "export_date": "2024-08-20T12:00:00Z"
  },
  "compliance_summary": {
    "total_human_accounts": 2831,
    "mfa_enabled": 2654,
    "mfa_disabled": 177,
    "service_accounts": 16,
    "compliance_rate": 0.937
  },
  "department_breakdown": {
    "engineering": {"total": 445, "mfa_enabled": 441, "rate": 0.991},
    "sales": {"total": 623, "mfa_enabled": 578, "rate": 0.928},
    "marketing": {"total": 234, "mfa_enabled": 219, "rate": 0.936},
    "operations": {"total": 398, "mfa_enabled": 362, "rate": 0.910},
    "finance": {"total": 156, "mfa_enabled": 149, "rate": 0.955},
    "hr": {"total": 89, "mfa_enabled": 85, "rate": 0.955},
    "legal": {"total": 34, "mfa_enabled": 34, "rate": 1.0},
    "executives": {"total": 12, "mfa_enabled": 12, "rate": 1.0}
  }
}
```

#### Expected Result
```json
{
  "compliance_achieved": false,
  "confidence": 0.99,
  "risk_level": "HIGH",
  "summary": "93.7% MFA adoption - 177 accounts at risk across multiple departments",
  "details": {
    "total_human_accounts": 2831,
    "mfa_enabled_accounts": 2654,
    "compliance_rate": 0.937,
    "gap_analysis": {
      "accounts_at_risk": 177,
      "highest_risk_departments": ["operations", "sales"],
      "estimated_exposure": "177 accounts vulnerable to credential-based attacks"
    },
    "remediation_priority": [
      "operations_department_training",
      "sales_team_enforcement",
      "automated_enrollment_rollout"
    ],
    "business_impact": "HIGH - Large number of exposed accounts"
  }
}
```

---

## Scenario 3: AWS S3 Security Assessment

### Background
Comprehensive cloud security verification covering multiple S3 buckets with varying security configurations, demonstrating risk-based assessment capabilities.

### Mock Data Structure
```json
{
  "aws_account_info": {
    "account_id": "123456789012",
    "region": "us-east-1", 
    "assessment_date": "2024-08-20T10:00:00Z"
  },
  "s3_buckets": [
    {
      "bucket_name": "acme-prod-app-data",
      "creation_date": "2023-03-15T08:00:00Z",
      "public_access_block": {
        "BlockPublicAcls": true,
        "IgnorePublicAcls": true,
        "BlockPublicPolicy": true,
        "RestrictPublicBuckets": true
      },
      "encryption": {
        "encrypted": true,
        "encryption_type": "aws:kms",
        "kms_key_id": "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"
      },
      "versioning": {
        "status": "Enabled"
      },
      "logging": {
        "enabled": true,
        "target_bucket": "acme-audit-logs"
      },
      "lifecycle_policy": {
        "configured": true,
        "rules": 3
      }
    },
    {
      "bucket_name": "acme-dev-testing",
      "creation_date": "2024-07-01T12:00:00Z",
      "public_access_block": {
        "BlockPublicAcls": false,
        "IgnorePublicAcls": true,
        "BlockPublicPolicy": true,
        "RestrictPublicBuckets": true
      },
      "encryption": {
        "encrypted": true,
        "encryption_type": "AES256"
      },
      "versioning": {
        "status": "Suspended"
      },
      "logging": {
        "enabled": false
      },
      "lifecycle_policy": {
        "configured": false
      }
    },
    {
      "bucket_name": "acme-static-website",
      "creation_date": "2023-11-20T14:30:00Z",
      "public_access_block": {
        "BlockPublicAcls": false,
        "IgnorePublicAcls": false,
        "BlockPublicPolicy": false,
        "RestrictPublicBuckets": false
      },
      "encryption": {
        "encrypted": false
      },
      "versioning": {
        "status": "Disabled"
      },
      "logging": {
        "enabled": true,
        "target_bucket": "acme-web-logs"
      },
      "bucket_policy": {
        "allows_public_read": true,
        "statement_purpose": "static_website_hosting"
      }
    }
  ],
  "security_standards": {
    "framework": "AWS Security Best Practices",
    "version": "2024.1"
  }
}
```

### Verification Rule
```
Assess S3 bucket security configuration against AWS security best practices.

Evaluate each bucket for:
1. Public Access Prevention - BlockPublicAcls should be true for non-public buckets
2. Encryption at Rest - All buckets should use encryption (KMS preferred)
3. Access Logging - All production buckets should have access logging enabled
4. Versioning - Production buckets should have versioning enabled
5. Lifecycle Management - Buckets should have lifecycle policies configured

Consider bucket purpose and environment context:
- Production buckets: Strict security requirements
- Development buckets: Moderate security requirements  
- Static website buckets: Public access may be intentional

Provide risk-based assessment with remediation priorities.
```

### Expected Result
```json
{
  "compliance_achieved": false,
  "confidence": 0.92,
  "risk_level": "MEDIUM",
  "summary": "Mixed security posture - production compliant, development gaps identified",
  "details": {
    "buckets_assessed": 3,
    "overall_compliance_score": 0.73,
    "bucket_analysis": [
      {
        "bucket": "acme-prod-app-data",
        "compliance_score": 1.0,
        "risk_level": "LOW",
        "status": "COMPLIANT"
      },
      {
        "bucket": "acme-dev-testing", 
        "compliance_score": 0.6,
        "risk_level": "MEDIUM",
        "issues": ["public_acl_allowed", "logging_disabled", "no_lifecycle_policy"]
      },
      {
        "bucket": "acme-static-website",
        "compliance_score": 0.4,
        "risk_level": "HIGH", 
        "issues": ["no_encryption", "fully_public"],
        "note": "Public access may be intentional for static website"
      }
    ],
    "remediation_priorities": [
      {
        "priority": "HIGH",
        "action": "Enable encryption for static website bucket",
        "bucket": "acme-static-website"
      },
      {
        "priority": "MEDIUM", 
        "action": "Configure access logging for development bucket",
        "bucket": "acme-dev-testing"
      },
      {
        "priority": "LOW",
        "action": "Implement lifecycle policies for cost optimization",
        "bucket": "acme-dev-testing"
      }
    ]
  }
}
```

---

## Scenario 4: SOC 2 Type II Compliance Verification

### Background
Comprehensive compliance verification against SOC 2 Trust Service Criteria, demonstrating the system's ability to handle complex, multi-faceted compliance frameworks.

### Scenario 4A: Full Compliance (Success Case)

#### Mock Data Structure
```json
{
  "organization": {
    "name": "SecureCloud Inc.",
    "service_description": "Cloud-based project management platform",
    "assessment_period": {
      "start": "2024-01-01",
      "end": "2024-07-31"
    }
  },
  "trust_service_criteria": {
    "security": {
      "access_controls": {
        "implemented": true,
        "evidence": [
          {
            "control_id": "CC6.1",
            "description": "Logical access security measures",
            "implementation_status": "effective",
            "testing_results": {
              "sample_size": 40,
              "exceptions": 0,
              "effectiveness": "effective"
            }
          },
          {
            "control_id": "CC6.2", 
            "description": "Authentication and authorization",
            "implementation_status": "effective",
            "testing_results": {
              "sample_size": 35,
              "exceptions": 0,
              "effectiveness": "effective"
            }
          }
        ]
      },
      "system_monitoring": {
        "implemented": true,
        "continuous_monitoring": true,
        "incident_response": {
          "procedures_documented": true,
          "response_time_sla": "< 4 hours",
          "incidents_in_period": 3,
          "avg_resolution_time": "2.1 hours"
        }
      }
    },
    "availability": {
      "system_capacity": {
        "monitoring_implemented": true,
        "capacity_planning": true,
        "uptime_target": 0.999,
        "actual_uptime": 0.9994
      },
      "backup_recovery": {
        "backup_procedures": "automated_daily",
        "recovery_testing": "quarterly",
        "rto_target": "< 4 hours",
        "rpo_target": "< 1 hour",
        "last_recovery_test": "2024-07-15"
      }
    },
    "processing_integrity": {
      "data_processing": {
        "input_validation": true,
        "processing_controls": true,
        "output_validation": true,
        "error_handling": "automated_with_logging"
      },
      "system_interfaces": {
        "documented": true,
        "access_restricted": true,
        "integrity_controls": true
      }
    },
    "confidentiality": {
      "data_classification": {
        "classification_scheme": "implemented",
        "handling_procedures": "documented_and_followed",
        "access_restrictions": "role_based"
      },
      "encryption": {
        "data_at_rest": "AES-256",
        "data_in_transit": "TLS 1.3",
        "key_management": "aws_kms_with_rotation"
      }
    },
    "privacy": {
      "privacy_notice": {
        "published": true,
        "last_updated": "2024-06-01",
        "user_consent": "explicit_opt_in"
      },
      "data_retention": {
        "policy_documented": true,
        "automated_deletion": true,
        "retention_periods_defined": true
      }
    }
  },
  "management_assertions": {
    "design_effectiveness": "management_asserts_effective",
    "operational_effectiveness": "management_asserts_effective",
    "period_coverage": "complete"
  }
}
```

#### Verification Rule
```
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
```

#### Expected Result
```json
{
  "compliance_achieved": true,
  "confidence": 0.91,
  "risk_level": "LOW",
  "summary": "Full SOC 2 Type II compliance achieved across all Trust Service Criteria",
  "details": {
    "trust_service_criteria_results": {
      "security": {
        "compliance_achieved": true,
        "controls_tested": 15,
        "controls_effective": 15,
        "significant_deficiencies": 0,
        "minor_observations": 1
      },
      "availability": {
        "compliance_achieved": true,
        "uptime_achievement": 0.9994,
        "backup_recovery_tested": true,
        "capacity_adequate": true
      },
      "processing_integrity": {
        "compliance_achieved": true,
        "processing_controls_effective": true,
        "interface_controls_adequate": true,
        "error_handling_appropriate": true
      },
      "confidentiality": {
        "compliance_achieved": true,
        "encryption_adequate": true,
        "access_controls_effective": true,
        "data_classification_implemented": true
      },
      "privacy": {
        "compliance_achieved": true,
        "privacy_notice_adequate": true,
        "retention_policies_followed": true,
        "consent_mechanisms_appropriate": true
      }
    },
    "overall_assessment": {
      "suitable_design": true,
      "operating_effectively": true,
      "opinion": "unqualified",
      "management_assertions_supported": true
    }
  }
}
```

### Scenario 4B: Control Deficiencies Identified

#### Mock Data with Deficiencies
```json
{
  "organization": {
    "name": "StartupTech Co.",
    "service_description": "Early-stage SaaS platform",
    "assessment_period": {
      "start": "2024-01-01", 
      "end": "2024-07-31"
    }
  },
  "trust_service_criteria": {
    "security": {
      "access_controls": {
        "implemented": true,
        "testing_results": {
          "sample_size": 25,
          "exceptions": 3,
          "exception_details": [
            "2 terminated employees retained system access for 48+ hours",
            "1 contractor had excessive privileges for 2 weeks"
          ]
        }
      },
      "incident_response": {
        "procedures_documented": false,
        "response_times": "inconsistent",
        "incident_tracking": "manual_spreadsheet"
      }
    },
    "availability": {
      "backup_recovery": {
        "backup_procedures": "manual_weekly",
        "recovery_testing": "never_performed",
        "documented_procedures": false
      },
      "actual_uptime": 0.987
    },
    "processing_integrity": {
      "data_processing": {
        "input_validation": true,
        "output_validation": false,
        "error_handling": "basic_logging_only"
      }
    }
  }
}
```

#### Expected Result
```json
{
  "compliance_achieved": false,
  "confidence": 0.88,
  "risk_level": "HIGH", 
  "summary": "Significant deficiencies identified in Security and Availability criteria",
  "details": {
    "significant_deficiencies": [
      {
        "criterion": "Security",
        "deficiency": "Access termination procedures not consistently followed",
        "impact": "Unauthorized access risk",
        "severity": "HIGH"
      },
      {
        "criterion": "Security",
        "deficiency": "Incident response procedures not documented", 
        "impact": "Inconsistent incident handling",
        "severity": "MEDIUM"
      },
      {
        "criterion": "Availability",
        "deficiency": "Recovery procedures never tested",
        "impact": "Uncertain recovery capability",
        "severity": "HIGH"
      }
    ],
    "management_letter_points": [
      "Implement automated access termination procedures",
      "Document and test incident response procedures",
      "Establish regular backup recovery testing program",
      "Improve output validation controls"
    ],
    "remediation_timeline": "90-120 days for full compliance",
    "recommended_opinion": "qualified_or_adverse"
  }
}
```

---

## Demo Execution Framework

### Interactive Demo Script

```python
class DemoExecutor:
    def __init__(self):
        self.scenarios = [
            SlackSecurityDemo(),
            MFAComplianceDemo(), 
            S3SecurityDemo(),
            SOC2ComplianceDemo()
        ]
        
    async def run_interactive_demo(self) -> DemoResults:
        """Execute interactive demonstration with audience participation."""
        
        print("🔍 HelmVerifier Live Demonstration")
        print("=" * 50)
        
        demo_results = []
        
        for scenario in self.scenarios:
            print(f"\n📋 {scenario.title}")
            print(f"Context: {scenario.description}")
            
            # Show verification in progress (without exposing sensitive data)
            verification_task = scenario.start_verification()
            
            # Simulate real-time verification
            await self.show_verification_progress(verification_task)
            
            # Present results
            result = await verification_task
            self.present_results(scenario, result)
            
            # Audience Q&A opportunity
            await self.handle_audience_questions(scenario, result)
            
            demo_results.append(result)
        
        return DemoResults(scenario_results=demo_results)
    
    async def show_verification_progress(self, task):
        """Show verification progress without exposing sensitive content."""
        
        progress_steps = [
            "🔐 Initializing secure verification environment...",
            "📥 Processing input data (size: REDACTED)...", 
            "🧠 Running LLM verification analysis...",
            "📊 Calculating confidence scores...",
            "🔍 Validating output format...",
            "🗑️  Purging memory and temporary data...",
            "✅ Verification complete"
        ]
        
        for step in progress_steps:
            print(f"   {step}")
            await asyncio.sleep(1.5)  # Realistic processing time
    
    def present_results(self, scenario, result):
        """Present verification results with clear explanations."""
        
        print(f"\n📊 Verification Result:")
        print(f"   Compliance: {'✅ ACHIEVED' if result.compliance_achieved else '❌ NOT ACHIEVED'}")
        print(f"   Confidence: {result.confidence:.1%}")
        print(f"   Risk Level: {result.risk_level}")
        print(f"   Summary: {result.summary}")
        
        if result.details:
            print(f"\n📈 Analysis Details:")
            for key, value in result.details.items():
                print(f"   • {key}: {value}")
```

### Demo Environment Setup

```bash
# Demo Environment Configuration
export DEMO_MODE=true
export LOG_LEVEL=INFO
export VERIFICATION_TIMEOUT=30
export MAX_DEMO_DATA_SIZE=10MB

# Start secure demo environment
docker run -d \
  --name helmverifier-demo \
  --network none \
  --memory 4g \
  --cpus 2 \
  -e DEMO_MODE=true \
  helmverifier:demo

# Load demo scenarios
python scripts/load_demo_data.py \
  --scenarios slack,mfa,s3,soc2 \
  --environment demo
```

### Audience Engagement Points

1. **Before Each Scenario**: "What would you expect to see in this verification?"
2. **During Processing**: "Notice that we never see the actual sensitive data"
3. **After Results**: "How does this compare to traditional audit approaches?"
4. **End of Demo**: "What use cases would be most valuable for your organization?"

These balanced demo scenarios effectively showcase HelmVerifier's capabilities while maintaining the zero-knowledge properties that make the system unique. Each scenario demonstrates different aspects of the verification system and provides compelling evidence of its practical applicability.