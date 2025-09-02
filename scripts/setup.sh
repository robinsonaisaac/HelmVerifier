#!/bin/bash

# HelmVerifier Setup Script
# This script sets up the development environment for HelmVerifier

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Logging functions
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Main setup function
main() {
    log_info "Setting up HelmVerifier development environment..."
    
    # Check Python version
    if command_exists python3; then
        python_version=$(python3 --version | cut -d' ' -f2 | cut -d'.' -f1,2)
        if [[ "$(printf '%s\n' "3.11" "$python_version" | sort -V | head -n1)" = "3.11" ]]; then
            log_success "Python $python_version found"
        else
            log_error "Python 3.11 or higher is required. Found: $python_version"
            exit 1
        fi
    else
        log_error "Python 3 not found. Please install Python 3.11 or higher."
        exit 1
    fi
    
    # Create virtual environment
    if [[ ! -d "venv" ]]; then
        log_info "Creating virtual environment..."
        python3 -m venv venv
        log_success "Virtual environment created"
    else
        log_info "Virtual environment already exists"
    fi
    
    # Activate virtual environment
    source venv/bin/activate
    
    # Upgrade pip
    log_info "Upgrading pip..."
    pip install --upgrade pip
    
    # Install dependencies
    log_info "Installing dependencies..."
    pip install -r requirements.txt
    log_success "Dependencies installed"
    
    # Install package in development mode
    log_info "Installing HelmVerifier in development mode..."
    pip install -e .
    log_success "HelmVerifier installed"
    
    # Setup environment file
    if [[ ! -f ".env" ]]; then
        log_info "Creating environment file..."
        cp .env.example .env
        log_warning "Please edit .env file with your API keys and configuration"
    else
        log_info "Environment file already exists"
    fi
    
    # Create demo data directory
    if [[ ! -d "demo_data" ]]; then
        log_info "Creating demo data directory..."
        mkdir -p demo_data
        log_success "Demo data directory created"
    fi
    
    # Create logs directory
    if [[ ! -d "logs" ]]; then
        log_info "Creating logs directory..."
        mkdir -p logs
        log_success "Logs directory created"
    fi
    
    # Run tests to verify installation
    log_info "Running tests to verify installation..."
    if python -m pytest tests/ -v --tb=short > /dev/null 2>&1; then
        log_success "All tests passed"
    else
        log_warning "Some tests failed. This might be due to missing API keys in demo mode."
    fi
    
    # Check optional dependencies
    check_optional_dependencies
    
    # Display setup summary
    display_setup_summary
    
    log_success "HelmVerifier setup completed!"
    log_info "Next steps:"
    echo "  1. Edit .env file with your API keys"
    echo "  2. Run: helmverifier --help"
    echo "  3. Try: helmverifier demo interactive"
    echo "  4. Start API server: helmverifier server"
}

check_optional_dependencies() {
    log_info "Checking optional dependencies..."
    
    # Docker
    if command_exists docker; then
        log_success "Docker found"
    else
        log_warning "Docker not found. Docker is recommended for containerized deployment."
    fi
    
    # Docker Compose
    if command_exists docker-compose || docker compose version >/dev/null 2>&1; then
        log_success "Docker Compose found"
    else
        log_warning "Docker Compose not found. Required for multi-service development setup."
    fi
    
    # Kubectl (for Kubernetes deployment)
    if command_exists kubectl; then
        log_success "kubectl found"
    else
        log_warning "kubectl not found. Required for Kubernetes deployment."
    fi
    
    # Git
    if command_exists git; then
        log_success "Git found"
    else
        log_warning "Git not found. Recommended for version control."
    fi
    
    # curl (for health checks)
    if command_exists curl; then
        log_success "curl found"
    else
        log_warning "curl not found. Required for health checks in Docker."
    fi
}

display_setup_summary() {
    echo
    echo "======================================"
    echo "HelmVerifier Setup Summary"
    echo "======================================"
    echo "✅ Python environment: Ready"
    echo "✅ Dependencies: Installed"
    echo "✅ Package: Installed in development mode"
    echo "✅ Configuration: Template created"
    echo "✅ Directories: Created"
    echo
    echo "Available Commands:"
    echo "  helmverifier --help              Show help"
    echo "  helmverifier health             Check system health"
    echo "  helmverifier config --show      Show configuration"
    echo "  helmverifier demo interactive   Run interactive demo"
    echo "  helmverifier server             Start API server"
    echo "  helmverifier prove submit       Submit verification request"
    echo
    echo "Development Tools:"
    echo "  pytest                          Run tests"
    echo "  black src/ tests/               Format code"
    echo "  ruff check src/ tests/          Lint code"
    echo "  mypy src/                       Type checking"
    echo
    echo "Docker Commands:"
    echo "  docker-compose up               Start all services"
    echo "  docker-compose up helmverifier  Start only HelmVerifier"
    echo "  docker build -t helmverifier .  Build container"
    echo
    echo "Kubernetes Deployment:"
    echo "  kubectl apply -f k8s/           Deploy to Kubernetes"
    echo "======================================"
}

# Check if running from correct directory
if [[ ! -f "pyproject.toml" ]] || [[ ! -f "requirements.txt" ]]; then
    log_error "Please run this script from the HelmVerifier root directory"
    exit 1
fi

# Run main function
main "$@"