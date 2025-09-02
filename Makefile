# HelmVerifier Makefile
# Convenient commands for development and deployment

.PHONY: help setup install test lint format type-check security-check clean build run docker-build docker-run docker-compose-up k8s-deploy demo

# Default target
help:
	@echo "HelmVerifier - LLM-based Zero-Knowledge Verification System"
	@echo ""
	@echo "Available targets:"
	@echo "  setup           Setup development environment"
	@echo "  install         Install dependencies"
	@echo "  test            Run all tests"
	@echo "  lint            Run code linting"
	@echo "  format          Format code with black"
	@echo "  type-check      Run type checking with mypy"
	@echo "  security-check  Run security scans"
	@echo "  clean           Clean build artifacts"
	@echo "  build           Build package"
	@echo "  run             Run the API server"
	@echo "  demo            Run interactive demo"
	@echo ""
	@echo "Docker targets:"
	@echo "  docker-build    Build Docker image"
	@echo "  docker-run      Run Docker container"
	@echo "  docker-compose-up Start with docker-compose"
	@echo ""
	@echo "Kubernetes targets:"
	@echo "  k8s-deploy      Deploy to Kubernetes"
	@echo "  k8s-delete      Delete Kubernetes deployment"

# Setup development environment
setup:
	@echo "Setting up HelmVerifier development environment..."
	./scripts/setup.sh

# Install dependencies
install:
	pip install --upgrade pip
	pip install -r requirements.txt
	pip install -e .

# Run all tests
test:
	@echo "Running tests..."
	pytest tests/ -v --tb=short --cov=src --cov-report=html --cov-report=term

# Run tests with specific markers
test-unit:
	pytest tests/ -m "unit" -v

test-integration:
	pytest tests/ -m "integration" -v

test-security:
	pytest tests/ -m "security" -v

test-performance:
	pytest tests/ -m "performance" -v

# Code linting
lint:
	@echo "Running code linting..."
	ruff check src/ tests/
	black --check src/ tests/

# Format code
format:
	@echo "Formatting code..."
	black src/ tests/
	ruff check --fix src/ tests/

# Type checking
type-check:
	@echo "Running type checking..."
	mypy src/

# Security checks
security-check:
	@echo "Running security checks..."
	bandit -r src/
	safety check

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	rm -rf build/
	rm -rf dist/
	rm -rf *.egg-info/
	rm -rf htmlcov/
	find . -type d -name __pycache__ -delete
	find . -type f -name "*.pyc" -delete
	find . -type f -name "*.pyo" -delete

# Build package
build: clean
	@echo "Building package..."
	python -m build

# Run API server
run:
	@echo "Starting HelmVerifier API server..."
	python -m uvicorn src.helmverifier.api.main:app --host 0.0.0.0 --port 8000 --reload

# Run interactive demo
demo:
	@echo "Starting interactive demo..."
	helmverifier demo interactive

# Health check
health:
	@echo "Checking system health..."
	helmverifier health

# Docker targets
docker-build:
	@echo "Building Docker image..."
	docker build -t helmverifier:latest .

docker-build-dev:
	@echo "Building development Docker image..."
	docker build --build-arg BUILD_ENV=development -t helmverifier:dev .

docker-run:
	@echo "Running Docker container..."
	docker run -p 8000:8000 -e DEMO_MODE=true -e MOCK_LLM_RESPONSES=true helmverifier:latest

docker-run-dev:
	@echo "Running development Docker container..."
	docker run -p 8000:8000 -p 9090:9090 -e DEMO_MODE=true -e MOCK_LLM_RESPONSES=true -v $(PWD)/logs:/app/logs helmverifier:dev

# Docker Compose
docker-compose-up:
	@echo "Starting services with docker-compose..."
	docker-compose up --build

docker-compose-down:
	@echo "Stopping docker-compose services..."
	docker-compose down

docker-compose-logs:
	@echo "Showing docker-compose logs..."
	docker-compose logs -f

# Kubernetes deployment
k8s-deploy:
	@echo "Deploying to Kubernetes..."
	kubectl apply -f k8s/namespace.yaml
	kubectl apply -f k8s/rbac.yaml
	kubectl apply -f k8s/configmap.yaml
	kubectl apply -f k8s/secret.yaml
	kubectl apply -f k8s/deployment.yaml
	kubectl apply -f k8s/service.yaml
	kubectl apply -f k8s/ingress.yaml

k8s-delete:
	@echo "Deleting Kubernetes deployment..."
	kubectl delete -f k8s/ --ignore-not-found=true

k8s-status:
	@echo "Checking Kubernetes deployment status..."
	kubectl get all -n helmverifier

k8s-logs:
	@echo "Showing Kubernetes logs..."
	kubectl logs -n helmverifier -l app=helmverifier -f

# Development helpers
dev-setup: setup install
	@echo "Development environment ready!"

dev-test: format lint type-check test
	@echo "All development checks passed!"

dev-watch:
	@echo "Starting development server with auto-reload..."
	python -m uvicorn src.helmverifier.api.main:app --host 0.0.0.0 --port 8000 --reload --log-level debug

# CI/CD helpers
ci-test: install test lint type-check security-check
	@echo "All CI checks passed!"

ci-build: ci-test build docker-build
	@echo "CI build completed!"

# Generate demo data
generate-demo-data:
	@echo "Generating demo data..."
	helmverifier demo generate slack --output demo_data --compliant
	helmverifier demo generate slack --output demo_data --non-compliant
	helmverifier demo generate mfa --output demo_data --compliant
	helmverifier demo generate s3 --output demo_data --compliant

# Documentation
docs-build:
	@echo "Building documentation..."
	@echo "Documentation generation not yet implemented"

# Release helpers
version:
	@echo "Current version:"
	@python -c "import src.helmverifier; print(src.helmverifier.__version__)"

# Performance profiling
profile:
	@echo "Running performance profiling..."
	python -m cProfile -o profile.stats -m pytest tests/test_core.py::TestPerformance -v
	python -c "import pstats; pstats.Stats('profile.stats').sort_stats('cumulative').print_stats(20)"

# Memory profiling
memory-profile:
	@echo "Running memory profiling..."
	python -m memory_profiler -m pytest tests/test_security.py::TestMemoryManager -v