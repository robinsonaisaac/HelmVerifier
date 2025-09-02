# HelmVerifier

> LLM-based Zero-Knowledge Verification System

HelmVerifier demonstrates the revolutionary potential of Large Language Models as practical zero-knowledge verifiers. By leveraging the inherent "amnesiac" properties of LLM inference, we can verify compliance and security without exposing sensitive data.

## 🚀 Quick Start

### Prerequisites

- Python 3.11 or higher
- Docker (optional, for containerized deployment)
- OpenAI API key or Anthropic API key

### Installation

```bash
# Clone the repository
git clone https://github.com/your-org/helmverifier.git
cd helmverifier

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Copy environment configuration
cp .env.example .env
# Edit .env with your API keys
```

### Basic Usage

```bash
# Start the verification service
python -m helmverifier.api.main

# Run a verification (in another terminal)
python -m helmverifier.cli.prover \
  --data ./demo_data/slack_export.json \
  --rules "No credential patterns in messages" \
  --output ./verification_result.json

# View results
python -m helmverifier.cli.verifier \
  --result ./verification_result.json
```

## 🔍 Demo Scenarios

HelmVerifier includes four demonstration scenarios:

1. **Slack Secret Detection** - Verify no credentials in communication channels
2. **MFA Enforcement** - Check multi-factor authentication compliance
3. **S3 Security Assessment** - Audit AWS S3 bucket configurations
4. **SOC 2 Compliance** - Comprehensive compliance verification

```bash
# Run interactive demo
python -m helmverifier.demo.interactive

# Run specific scenario
python -m helmverifier.demo.scenarios --scenario slack
```

## 🏗️ Architecture

```
┌─────────────────────────────────────┐
│         Secure Enclave              │
│  ┌─────────────────────────────┐    │
│  │     LLM Inference Engine    │    │
│  │                             │    │
│  │  ┌─────────────────────┐    │    │
│  │  │   Input Sanitizer   │    │    │
│  │  └─────────────────────┘    │    │
│  │  ┌─────────────────────┐    │    │
│  │  │ Confidence Scorer   │    │    │
│  │  └─────────────────────┘    │    │
│  └─────────────────────────────┘    │
│                                     │
│  Memory Auto-Purge After Inference  │
└─────────────────────────────────────┘
```

### Key Features

- **Zero-Knowledge Verification**: No sensitive data retention
- **Multi-Model Consensus**: Enhanced reliability through model agreement
- **Security-First Design**: Comprehensive input sanitization and validation
- **Confidence Scoring**: Uncertainty quantification for verification results
- **Audit Trails**: Complete verification history without sensitive content

## 🔒 Security

HelmVerifier implements multiple security layers:

- **Input Sanitization**: Remove potential prompt injection attempts
- **Memory Isolation**: Automatic memory purging after inference
- **Network Isolation**: No network access during verification
- **Rate Limiting**: Prevent abuse and ensure fair resource allocation

## 🧪 Testing

```bash
# Run all tests
pytest

# Run security tests
pytest -m security

# Run with coverage
pytest --cov=src --cov-report=html

# Security scan
bandit -r src/

# Type checking
mypy src/
```

## 📊 API Reference

### Verification Endpoint

```http
POST /api/v1/verify
Content-Type: application/json

{
  "data": "base64_encoded_sensitive_data",
  "rules": "Verification rules in natural language",
  "options": {
    "confidence_threshold": 0.8,
    "require_consensus": true
  }
}
```

### Response Format

```json
{
  "compliance_achieved": true,
  "confidence": 0.94,
  "risk_level": "LOW",
  "summary": "Brief explanation of verification result",
  "details": {
    "controls_passed": 15,
    "controls_failed": 0,
    "controls_total": 15
  },
  "attestation": {
    "signature": "cryptographic_signature",
    "timestamp": "2024-08-20T12:00:00Z",
    "environment_hash": "sha256_hash"
  }
}
```

## 🚀 Deployment

### Docker

```bash
# Build image
docker build -t helmverifier:latest .

# Run container
docker run -d \
  --name helmverifier \
  --network none \
  --memory 4g \
  --cpus 2 \
  -p 8000:8000 \
  -e OPENAI_API_KEY=your_key \
  helmverifier:latest
```

### Kubernetes

```bash
# Apply configuration
kubectl apply -f k8s/

# Check deployment
kubectl get pods -l app=helmverifier
```

## 📈 Monitoring

HelmVerifier includes comprehensive monitoring:

- **Metrics**: Prometheus-compatible metrics on `/metrics`
- **Health Checks**: Liveness and readiness probes
- **Logging**: Structured logging with request tracing
- **Alerting**: Configurable alerts for security and performance

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🔗 Links

- [Technical Architecture](TECHNICAL_ARCHITECTURE.md)
- [Validation Framework](VALIDATION_FRAMEWORK.md)
- [Demo Scenarios](DEMO_SCENARIOS.md)
- [Project Specification](PROJECT_SPEC_IMPROVED.md)

## 📞 Support

- 📧 Email: support@helmverifier.com
- 💬 Discord: [HelmVerifier Community](https://discord.gg/helmverifier)
- 📖 Documentation: [docs.helmverifier.com](https://docs.helmverifier.com)

---

**⚠️ Important**: This is a proof-of-concept implementation. Do not use in production without thorough security review and testing.