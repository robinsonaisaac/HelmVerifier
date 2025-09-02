# Multi-stage Dockerfile for HelmVerifier
FROM python:3.11-slim as builder

# Set build arguments
ARG BUILD_ENV=production

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create build directory
WORKDIR /app

# Copy requirements first for better caching
COPY requirements.txt .
COPY pyproject.toml .

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# Copy source code
COPY src/ src/
COPY tests/ tests/

# Install application
RUN pip install --no-cache-dir -e .

# Run tests if not production build
RUN if [ "$BUILD_ENV" != "production" ]; then \
        python -m pytest tests/ -v --tb=short; \
    fi

# Production stage
FROM python:3.11-slim as runtime

# Security: Create non-root user
RUN groupadd -r helmverifier && useradd -r -g helmverifier helmverifier

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get purge -y --auto-remove

# Copy application from builder
COPY --from=builder --chown=helmverifier:helmverifier /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages
COPY --from=builder --chown=helmverifier:helmverifier /usr/local/bin /usr/local/bin
COPY --from=builder --chown=helmverifier:helmverifier /app/src /app/src

# Set working directory
WORKDIR /app

# Create necessary directories
RUN mkdir -p /app/logs /app/data /app/demo_data \
    && chown -R helmverifier:helmverifier /app

# Copy configuration files
COPY --chown=helmverifier:helmverifier .env.example .env
COPY --chown=helmverifier:helmverifier demo_data/ demo_data/ 2>/dev/null || true

# Security hardening
RUN chmod 755 /app \
    && chmod 644 /app/.env \
    && find /app -type f -name "*.py" -exec chmod 644 {} \;

# Switch to non-root user
USER helmverifier

# Set environment variables
ENV PYTHONPATH=/app/src
ENV PYTHONUNBUFFERED=1
ENV ENVIRONMENT=production
ENV HOST=0.0.0.0
ENV PORT=8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/api/v1/health || exit 1

# Expose port
EXPOSE 8000

# Default command
CMD ["python", "-m", "uvicorn", "helmverifier.api.main:app", "--host", "0.0.0.0", "--port", "8000"]

# Labels
LABEL maintainer="HelmVerifier Team <team@helmverifier.com>"
LABEL description="LLM-based Zero-Knowledge Verification System"
LABEL version="0.1.0"
LABEL org.opencontainers.image.source="https://github.com/your-org/helmverifier"