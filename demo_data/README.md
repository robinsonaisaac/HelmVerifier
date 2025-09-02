# Demo Data Files

This directory contains realistic demo data files for testing HelmVerifier's verification capabilities across different scenarios.

## Available Demo Files

### 1. Slack Export (`slack_export.json`)
**Scenario**: Communication channel security verification
- **Purpose**: Detect credential leaks and sensitive information in team communications
- **Contains**: 
  - Slack channel exports with embedded credential violations
  - AWS access keys, database connections, API keys
  - Security policy violations and bot alerts
- **Expected Result**: Non-compliant due to multiple credential exposures
- **Use Case**: Corporate security audits, compliance verification

### 2. MFA Compliance (`mfa_compliance.json`)
**Scenario**: Multi-factor authentication compliance audit
- **Purpose**: Verify organization-wide MFA enforcement
- **Contains**:
  - User account details with MFA status
  - Admin and privileged account compliance
  - Policy violations and overdue users
- **Expected Result**: Non-compliant due to admin accounts without MFA
- **Use Case**: Identity and access management audits, SOC 2 compliance

### 3. S3 Security Audit (`s3_security_audit.json`)
**Scenario**: Cloud storage security assessment
- **Purpose**: Evaluate AWS S3 bucket security configurations
- **Contains**:
  - Encryption settings, access controls
  - Public access configurations
  - Logging and versioning status
- **Expected Result**: Partial compliance with identified security gaps
- **Use Case**: Cloud security assessments, data protection audits

### 4. SOC 2 Compliance (`soc2_compliance.json`)
**Scenario**: SOC 2 Type II compliance assessment
- **Purpose**: Comprehensive security framework compliance
- **Contains**:
  - Trust service criteria evaluation
  - Control implementation status
  - Audit findings and deficiencies
- **Expected Result**: Qualified opinion with exceptions
- **Use Case**: Enterprise compliance reporting, vendor assessments

## Usage Examples

### CLI Usage
```bash
# Verify Slack export for credential leaks
python -m helmverifier.cli.prover \
  --data ./demo_data/slack_export.json \
  --rules "No credentials or sensitive information in messages" \
  --output ./results/slack_verification.json

# Check MFA compliance
python -m helmverifier.cli.prover \
  --data ./demo_data/mfa_compliance.json \
  --rules "All admin users must have MFA enabled" \
  --output ./results/mfa_verification.json

# Audit S3 security
python -m helmverifier.cli.prover \
  --data ./demo_data/s3_security_audit.json \
  --rules "All buckets must have encryption and access logging enabled" \
  --output ./results/s3_verification.json

# SOC 2 assessment
python -m helmverifier.cli.prover \
  --data ./demo_data/soc2_compliance.json \
  --rules "All trust service criteria must be implemented without exceptions" \
  --output ./results/soc2_verification.json
```

### API Usage
```bash
# Using curl to verify data
curl -X POST "http://localhost:8000/api/v1/verify" \
     -H "Content-Type: application/json" \
     -d '{
       "data": "'$(base64 -i demo_data/slack_export.json)'",
       "rules": "No credentials or API keys in messages",
       "options": {
         "confidence_threshold": 0.9,
         "require_consensus": true
       }
     }'
```

### Demo Runner
```bash
# Run interactive demo with all scenarios
python -m helmverifier.demo.interactive

# Run specific scenario
python -m helmverifier.demo.scenarios --scenario slack
python -m helmverifier.demo.scenarios --scenario mfa  
python -m helmverifier.demo.scenarios --scenario s3
python -m helmverifier.demo.scenarios --scenario soc2
```

## Data Characteristics

### Security Features Tested
- **Credential Detection**: AWS keys, database connections, API tokens
- **Access Control**: MFA enforcement, privilege escalation
- **Encryption**: Data at rest and in transit protection
- **Compliance**: SOC 2, PCI DSS, HIPAA requirements
- **Logging**: Audit trails and security monitoring

### Violation Types
- Exposed credentials (AWS keys, passwords, tokens)
- Weak authentication (missing MFA, weak secrets)
- Misconfigured access controls (public buckets, overprivileged accounts)
- Missing security controls (encryption, logging, monitoring)
- Policy violations (expired reviews, non-compliant configurations)

## Expected Verification Results

| File | Compliance Status | Risk Level | Key Issues |
|------|------------------|------------|------------|
| `slack_export.json` | ❌ FAILED | HIGH | 4 credential exposures |
| `mfa_compliance.json` | ❌ FAILED | HIGH | Admin without MFA |
| `s3_security_audit.json` | ⚠️ PARTIAL | MEDIUM | Encryption gaps |
| `soc2_compliance.json` | ⚠️ QUALIFIED | MEDIUM-HIGH | Multiple exceptions |

## Customization

To create custom demo data:

1. **Follow the JSON schema** of existing files
2. **Include realistic violations** that match your testing needs
3. **Vary compliance levels** to test different scenarios
4. **Add comprehensive metadata** for better verification context

## Security Note

⚠️ **Important**: These demo files contain simulated violations and mock credentials. They are safe for testing but should never be used with real production data or actual credentials.