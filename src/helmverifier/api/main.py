"""
Main FastAPI application for HelmVerifier.

This module provides the REST API for zero-knowledge verification services.
"""

import time
import asyncio
from typing import Dict, Any
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Depends, Request, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
import uvicorn

from ..core.config import get_config
from ..core.models import VerificationRequest, VerificationResult, HealthCheckResult, SystemMetrics
from ..core.verifier import VerificationEngine
from ..utils.logging import setup_logging, get_logger, get_security_logger
from ..utils.metrics import get_metrics_collector, MetricsMiddleware
from ..security.memory_manager import get_memory_manager, MemoryMonitor
from .middleware import SecurityMiddleware, RateLimitMiddleware
from .dependencies import verify_api_key, get_current_user

config = get_config()
logger = get_logger(__name__)
security_logger = get_security_logger(__name__)
metrics_collector = get_metrics_collector()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan management."""

    # Startup
    logger.info("Starting HelmVerifier API service")

    # Initialize verification engine
    engine = VerificationEngine()
    app.state.verification_engine = engine

    # Initialize memory manager
    memory_manager = get_memory_manager()
    app.state.memory_manager = memory_manager

    # Initialize memory monitor
    memory_monitor = MemoryMonitor(memory_manager)
    app.state.memory_monitor = memory_monitor

    # Set system info in metrics
    metrics_collector.set_system_info(
        {
            "version": "0.1.0",
            "environment": config.api.environment,
            "demo_mode": str(config.demo.demo_mode).lower(),
        }
    )

    logger.info(f"HelmVerifier API started on {config.api.host}:{config.api.port}")

    yield

    # Shutdown
    logger.info("Shutting down HelmVerifier API service")

    # Cleanup memory manager
    if hasattr(app.state, "memory_manager"):
        app.state.memory_manager.shutdown()

    logger.info("HelmVerifier API shutdown complete")


# Create FastAPI application
app = FastAPI(
    title="HelmVerifier API",
    description="LLM-based Zero-Knowledge Verification System",
    version="0.1.0",
    docs_url="/docs" if config.api.debug else None,
    redoc_url="/redoc" if config.api.debug else None,
    lifespan=lifespan,
)

# Add middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.api.allowed_origins,
    allow_credentials=True,
    allow_methods=config.api.allowed_methods,
    allow_headers=config.api.allowed_headers,
)

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["*"] if config.api.debug else [config.api.host, "localhost"],
)

app.add_middleware(SecurityMiddleware)
app.add_middleware(RateLimitMiddleware, rate_limit_per_minute=config.api.rate_limit_per_minute)
app.add_middleware(MetricsMiddleware)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Global exception handler."""

    security_logger.log_security_event(
        event_type="unhandled_exception",
        severity="ERROR",
        details={
            "exception_type": type(exc).__name__,
            "path": str(request.url.path),
            "method": request.method,
        },
    )

    if config.api.debug:
        return JSONResponse(
            status_code=500,
            content={"detail": f"Internal server error: {str(exc)}", "type": type(exc).__name__},
        )
    else:
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@app.get("/", response_model=Dict[str, Any])
async def root() -> Dict[str, Any]:
    """Root endpoint with service information."""

    return {
        "service": "HelmVerifier",
        "description": "LLM-based Zero-Knowledge Verification System",
        "version": "0.1.0",
        "status": "operational",
        "endpoints": {
            "verification": "/api/v1/verify",
            "health": "/api/v1/health",
            "metrics": "/api/v1/metrics",
        },
        "demo_mode": config.demo.demo_mode,
    }


@app.get("/api/v1/health", response_model=HealthCheckResult)
async def health_check() -> HealthCheckResult:
    """System health check endpoint."""

    try:
        # Get verification engine health
        engine_health = await app.state.verification_engine.health_check()

        # Get memory statistics
        memory_stats = app.state.memory_manager.get_memory_stats()

        # Get memory pressure info
        memory_pressure = app.state.memory_monitor.check_memory_pressure()

        # Determine overall health
        overall_healthy = engine_health.get("status") == "healthy" and memory_pressure[
            "pressure_level"
        ] in ["NORMAL", "WARNING"]

        health_result = HealthCheckResult(
            status="healthy" if overall_healthy else "degraded",
            version="0.1.0",
            llm_providers={
                name: info["healthy"] for name, info in engine_health.get("providers", {}).items()
            },
            memory_usage_mb=memory_stats["system_memory_usage_mb"],
            active_verifications=memory_stats["active_sessions"],
            security_scan_passed=True,  # Placeholder
        )

        return health_result

    except Exception as e:
        logger.error(f"Health check failed: {e}")
        return HealthCheckResult(status="unhealthy", version="0.1.0")


@app.get("/api/v1/metrics", response_model=Dict[str, Any])
async def get_metrics() -> Dict[str, Any]:
    """Get system metrics."""

    try:
        metrics_summary = metrics_collector.get_metrics_summary()
        memory_stats = app.state.memory_manager.get_memory_stats()

        # Update current metrics
        metrics_collector.update_memory_usage(memory_stats["system_memory_usage_mb"] * 1024 * 1024)
        metrics_collector.update_active_sessions(memory_stats["active_sessions"])

        return {
            "metrics_summary": metrics_summary,
            "memory_stats": memory_stats,
            "timestamp": time.time(),
        }

    except Exception as e:
        logger.error(f"Failed to get metrics: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve metrics")


@app.post("/api/v1/verify", response_model=VerificationResult)
async def verify_compliance(
    request: VerificationRequest,
    background_tasks: BackgroundTasks,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> VerificationResult:
    """
    Perform zero-knowledge verification of compliance data.

    This endpoint accepts sensitive data and verification rules,
    processes them through the LLM verification engine without
    retaining any sensitive information, and returns only the
    verification result.
    """

    start_time = time.time()

    try:
        # Log verification start (without sensitive data)
        security_logger.log_verification_start(
            verification_id="pending", prover_id=request.prover_id
        )

        # Check memory pressure before processing
        memory_pressure = app.state.memory_monitor.check_memory_pressure()

        if memory_pressure["pressure_level"] == "CRITICAL":
            logger.warning("High memory pressure detected, rejecting request")
            raise HTTPException(
                status_code=503, detail="Service temporarily unavailable due to high memory usage"
            )

        # Run verification
        result = await app.state.verification_engine.verify(request)

        # Calculate processing time
        processing_time = time.time() - start_time

        # Log verification completion
        security_logger.log_verification_complete(
            verification_id=result.verification_id,
            compliance_achieved=result.compliance_achieved,
            confidence=result.confidence,
            processing_time_ms=processing_time * 1000,
        )

        # Record metrics
        metrics_collector.record_verification_request(
            status="success",
            provider="primary",  # TODO: Get from result
            prover_id=request.prover_id,
            duration_seconds=processing_time,
            confidence=result.confidence,
            compliance_achieved=result.compliance_achieved,
            risk_level=result.risk_level.value,
        )

        # Schedule background cleanup if needed
        if memory_pressure["pressure_level"] in ["WARNING", "CRITICAL"]:
            background_tasks.add_task(
                app.state.memory_monitor.execute_pressure_response, memory_pressure
            )

        return result

    except HTTPException:
        # Re-raise HTTP exceptions
        raise
    except Exception as e:
        processing_time = time.time() - start_time

        logger.error(f"Verification failed: {e}")

        # Record failed verification metrics
        metrics_collector.record_verification_request(
            status="error",
            provider="unknown",
            prover_id=request.prover_id,
            duration_seconds=processing_time,
        )

        raise HTTPException(status_code=500, detail=f"Verification failed: {str(e)}")


@app.post("/api/v1/verify/batch")
async def verify_batch(
    requests: list[VerificationRequest],
    background_tasks: BackgroundTasks,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    """
    Perform batch zero-knowledge verification.

    Processes multiple verification requests with limited concurrency
    to manage system resources.
    """

    if len(requests) > 10:  # Limit batch size
        raise HTTPException(status_code=400, detail="Batch size limited to 10 verifications")

    if not requests:
        raise HTTPException(status_code=400, detail="No verification requests provided")

    start_time = time.time()

    try:
        logger.info(f"Starting batch verification of {len(requests)} requests")

        # Check memory pressure
        memory_pressure = app.state.memory_monitor.check_memory_pressure()

        if memory_pressure["pressure_level"] == "CRITICAL":
            raise HTTPException(
                status_code=503, detail="Service temporarily unavailable due to high memory usage"
            )

        # Limit concurrency based on memory pressure
        max_concurrent = 3
        if memory_pressure["pressure_level"] == "WARNING":
            max_concurrent = 2

        semaphore = asyncio.Semaphore(max_concurrent)

        async def verify_with_semaphore(request: VerificationRequest):
            async with semaphore:
                return await app.state.verification_engine.verify(request)

        # Execute verifications
        results = await asyncio.gather(
            *[verify_with_semaphore(req) for req in requests], return_exceptions=True
        )

        # Process results
        successful_results = []
        failed_results = []

        for i, result in enumerate(results):
            if isinstance(result, Exception):
                failed_results.append(
                    {"index": i, "error": str(result), "request_id": requests[i].request_id}
                )
            else:
                successful_results.append(result)

        processing_time = time.time() - start_time

        logger.info(
            f"Batch verification completed: {len(successful_results)} success, {len(failed_results)} failed"
        )

        # Record batch metrics
        for result in successful_results:
            metrics_collector.record_verification_request(
                status="success",
                provider="primary",
                prover_id=result.request_id or "batch",
                duration_seconds=processing_time / len(requests),  # Average time
                confidence=result.confidence,
                compliance_achieved=result.compliance_achieved,
                risk_level=result.risk_level.value,
            )

        return {
            "batch_id": f"batch_{int(time.time())}",
            "total_requests": len(requests),
            "successful": len(successful_results),
            "failed": len(failed_results),
            "processing_time_seconds": processing_time,
            "results": successful_results,
            "errors": failed_results,
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Batch verification failed: {e}")
        raise HTTPException(status_code=500, detail=f"Batch verification failed: {str(e)}")


@app.get("/api/v1/demo/scenarios")
async def list_demo_scenarios() -> Dict[str, Any]:
    """List available demo scenarios."""

    if not config.demo.demo_mode:
        raise HTTPException(
            status_code=404, detail="Demo endpoints not available in production mode"
        )

    from ..demo.scenarios import get_available_scenarios

    scenarios = get_available_scenarios()

    scenario_descriptions = {
        "slack": {
            "name": "Slack Secret Detection",
            "description": "Verify no credentials exposed in Slack channels",
            "complexity": "Simple",
            "expected_outcome": "Non-compliant (credential found)",
        },
        "mfa": {
            "name": "MFA Enforcement",
            "description": "Check multi-factor authentication compliance",
            "complexity": "Moderate",
            "expected_outcome": "Non-compliant (99.2% not 100%)",
        },
        "s3": {
            "name": "AWS S3 Security",
            "description": "Audit S3 bucket security configurations",
            "complexity": "Moderate",
            "expected_outcome": "Mixed compliance",
        },
        "soc2": {
            "name": "SOC 2 Compliance",
            "description": "Comprehensive SOC 2 Type II verification",
            "complexity": "Complex",
            "expected_outcome": "Fully compliant",
        },
    }

    return {
        "available_scenarios": [
            {
                "id": scenario,
                **scenario_descriptions.get(
                    scenario, {"name": scenario, "description": "Demo scenario"}
                ),
            }
            for scenario in scenarios
        ],
        "demo_mode": True,
    }


@app.post("/api/v1/demo/scenarios/{scenario_id}/run")
async def run_demo_scenario(
    scenario_id: str, background_tasks: BackgroundTasks
) -> VerificationResult:
    """Run a specific demo scenario."""

    if not config.demo.demo_mode:
        raise HTTPException(
            status_code=404, detail="Demo endpoints not available in production mode"
        )

    from ..demo.scenarios import DemoScenarioRunner, get_available_scenarios

    available_scenarios = get_available_scenarios()

    if scenario_id not in available_scenarios:
        raise HTTPException(status_code=404, detail=f"Demo scenario '{scenario_id}' not found")

    try:
        logger.info(f"Running demo scenario: {scenario_id}")

        runner = DemoScenarioRunner()

        # Initialize scenario
        scenario_data = await runner.initialize_scenario(scenario_id)

        # Run verification
        result = await runner.run_verification(scenario_data)

        logger.info(f"Demo scenario {scenario_id} completed: {result.compliance_achieved}")

        return result

    except Exception as e:
        logger.error(f"Demo scenario {scenario_id} failed: {e}")
        raise HTTPException(status_code=500, detail=f"Demo scenario failed: {str(e)}")


# Add startup message
@app.on_event("startup")
async def startup_message():
    """Log startup message."""
    logger.info(f"🚀 HelmVerifier API v0.1.0 started")
    logger.info(f"📍 Environment: {config.api.environment}")
    logger.info(f"🎮 Demo mode: {config.demo.demo_mode}")
    logger.info(f"📊 Metrics enabled: {config.monitoring.enable_metrics}")


if __name__ == "__main__":
    # Setup logging
    setup_logging(log_level=config.monitoring.log_level, log_format=config.monitoring.log_format)

    # Run the server
    uvicorn.run(
        "helmverifier.api.main:app",
        host=config.api.host,
        port=config.api.port,
        reload=config.api.debug,
        log_level=config.monitoring.log_level.lower(),
    )
