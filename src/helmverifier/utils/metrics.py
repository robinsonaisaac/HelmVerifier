"""
Metrics collection and monitoring for HelmVerifier.

Provides Prometheus-compatible metrics for monitoring system performance,
security events, and verification statistics.
"""

import time
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from threading import RLock
from collections import defaultdict, deque
from datetime import datetime, timedelta

try:
    from prometheus_client import Counter, Histogram, Gauge, Info, start_http_server

    PROMETHEUS_AVAILABLE = True
except ImportError:
    PROMETHEUS_AVAILABLE = False

from .logging import get_logger

logger = get_logger(__name__)


@dataclass
class MetricPoint:
    """Individual metric measurement."""

    timestamp: datetime
    value: float
    tags: Dict[str, str] = field(default_factory=dict)


class InMemoryMetrics:
    """In-memory metrics storage for when Prometheus is not available."""

    def __init__(self, max_points: int = 10000):
        self.max_points = max_points
        self._counters: Dict[str, float] = defaultdict(float)
        self._gauges: Dict[str, float] = {}
        self._histograms: Dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self._lock = RLock()

    def inc_counter(
        self, name: str, value: float = 1.0, tags: Optional[Dict[str, str]] = None
    ) -> None:
        """Increment a counter metric."""
        with self._lock:
            key = self._make_key(name, tags)
            self._counters[key] += value

    def set_gauge(self, name: str, value: float, tags: Optional[Dict[str, str]] = None) -> None:
        """Set a gauge metric value."""
        with self._lock:
            key = self._make_key(name, tags)
            self._gauges[key] = value

    def observe_histogram(
        self, name: str, value: float, tags: Optional[Dict[str, str]] = None
    ) -> None:
        """Observe a value for a histogram metric."""
        with self._lock:
            key = self._make_key(name, tags)
            self._histograms[key].append(value)

    def get_counter(self, name: str, tags: Optional[Dict[str, str]] = None) -> float:
        """Get counter value."""
        with self._lock:
            key = self._make_key(name, tags)
            return self._counters.get(key, 0.0)

    def get_gauge(self, name: str, tags: Optional[Dict[str, str]] = None) -> Optional[float]:
        """Get gauge value."""
        with self._lock:
            key = self._make_key(name, tags)
            return self._gauges.get(key)

    def get_histogram_stats(
        self, name: str, tags: Optional[Dict[str, str]] = None
    ) -> Dict[str, float]:
        """Get histogram statistics."""
        with self._lock:
            key = self._make_key(name, tags)
            values = list(self._histograms.get(key, []))

            if not values:
                return {}

            sorted_values = sorted(values)
            count = len(values)

            return {
                "count": count,
                "sum": sum(values),
                "min": min(values),
                "max": max(values),
                "mean": sum(values) / count,
                "p50": sorted_values[int(count * 0.5)],
                "p90": sorted_values[int(count * 0.9)],
                "p95": sorted_values[int(count * 0.95)],
                "p99": sorted_values[int(count * 0.99)] if count >= 100 else sorted_values[-1],
            }

    def _make_key(self, name: str, tags: Optional[Dict[str, str]] = None) -> str:
        """Create a key for the metric including tags."""
        if not tags:
            return name

        tag_str = ",".join(f"{k}={v}" for k, v in sorted(tags.items()))
        return f"{name},{tag_str}"

    def export_metrics(self) -> Dict[str, Any]:
        """Export all metrics for external consumption."""
        with self._lock:
            return {
                "counters": dict(self._counters),
                "gauges": dict(self._gauges),
                "histograms": {
                    name: self.get_histogram_stats(
                        name.split(",")[0],
                        (
                            dict(tag.split("=") for tag in name.split(",")[1:])
                            if "," in name
                            else None
                        ),
                    )
                    for name in self._histograms.keys()
                },
            }


class MetricsCollector:
    """Main metrics collection system."""

    def __init__(self, enable_prometheus: bool = True, metrics_port: int = 9090):
        self.enable_prometheus = enable_prometheus and PROMETHEUS_AVAILABLE
        self.metrics_port = metrics_port

        # Initialize storage
        if self.enable_prometheus:
            self._init_prometheus_metrics()
        else:
            self.in_memory_metrics = InMemoryMetrics()
            logger.info("Using in-memory metrics (Prometheus not available)")

        self._start_time = time.time()
        self._lock = RLock()

    def _init_prometheus_metrics(self) -> None:
        """Initialize Prometheus metrics."""

        # Verification metrics
        self.verification_requests_total = Counter(
            "helmverifier_verification_requests_total",
            "Total number of verification requests",
            ["status", "provider", "prover_id"],
        )

        self.verification_duration_seconds = Histogram(
            "helmverifier_verification_duration_seconds",
            "Time spent processing verification requests",
            ["provider", "consensus"],
        )

        self.verification_confidence_score = Histogram(
            "helmverifier_verification_confidence_score",
            "Confidence scores of verification results",
            ["compliance_achieved", "risk_level"],
        )

        # LLM provider metrics
        self.llm_requests_total = Counter(
            "helmverifier_llm_requests_total",
            "Total number of LLM API requests",
            ["provider", "model", "status"],
        )

        self.llm_response_time_seconds = Histogram(
            "helmverifier_llm_response_time_seconds",
            "LLM API response times",
            ["provider", "model"],
        )

        self.llm_tokens_used_total = Counter(
            "helmverifier_llm_tokens_used_total",
            "Total number of LLM tokens consumed",
            ["provider", "model"],
        )

        # Security metrics
        self.security_events_total = Counter(
            "helmverifier_security_events_total",
            "Total number of security events",
            ["event_type", "severity"],
        )

        self.input_sanitization_events_total = Counter(
            "helmverifier_input_sanitization_events_total",
            "Input sanitization events",
            ["threat_type", "action"],
        )

        # Memory metrics
        self.memory_usage_bytes = Gauge(
            "helmverifier_memory_usage_bytes", "Current memory usage in bytes"
        )

        self.active_sessions_total = Gauge(
            "helmverifier_active_sessions_total", "Number of active verification sessions"
        )

        # System metrics
        self.system_info = Info("helmverifier_system_info", "System information")

        # Start Prometheus HTTP server
        try:
            start_http_server(self.metrics_port)
            logger.info(f"Prometheus metrics server started on port {self.metrics_port}")
        except Exception as e:
            logger.error(f"Failed to start Prometheus metrics server: {e}")
            self.enable_prometheus = False
            self.in_memory_metrics = InMemoryMetrics()

    def record_verification_request(
        self,
        status: str,
        provider: str,
        prover_id: str,
        duration_seconds: Optional[float] = None,
        confidence: Optional[float] = None,
        compliance_achieved: Optional[bool] = None,
        risk_level: Optional[str] = None,
    ) -> None:
        """Record verification request metrics."""

        if self.enable_prometheus:
            # Counter
            self.verification_requests_total.labels(
                status=status, provider=provider, prover_id=prover_id
            ).inc()

            # Duration
            if duration_seconds is not None:
                self.verification_duration_seconds.labels(
                    provider=provider, consensus="true"  # Assume consensus for now
                ).observe(duration_seconds)

            # Confidence
            if (
                confidence is not None
                and compliance_achieved is not None
                and risk_level is not None
            ):
                self.verification_confidence_score.labels(
                    compliance_achieved=str(compliance_achieved).lower(),
                    risk_level=risk_level.lower(),
                ).observe(confidence)
        else:
            self.in_memory_metrics.inc_counter(
                "verification_requests_total",
                tags={"status": status, "provider": provider, "prover_id": prover_id},
            )

            if duration_seconds is not None:
                self.in_memory_metrics.observe_histogram(
                    "verification_duration_seconds", duration_seconds, tags={"provider": provider}
                )

    def record_llm_request(
        self,
        provider: str,
        model: str,
        status: str,
        response_time_seconds: Optional[float] = None,
        tokens_used: Optional[int] = None,
    ) -> None:
        """Record LLM API request metrics."""

        if self.enable_prometheus:
            self.llm_requests_total.labels(provider=provider, model=model, status=status).inc()

            if response_time_seconds is not None:
                self.llm_response_time_seconds.labels(provider=provider, model=model).observe(
                    response_time_seconds
                )

            if tokens_used is not None:
                self.llm_tokens_used_total.labels(provider=provider, model=model).inc(tokens_used)
        else:
            self.in_memory_metrics.inc_counter(
                "llm_requests_total", tags={"provider": provider, "model": model, "status": status}
            )

            if response_time_seconds is not None:
                self.in_memory_metrics.observe_histogram(
                    "llm_response_time_seconds",
                    response_time_seconds,
                    tags={"provider": provider, "model": model},
                )

    def record_security_event(self, event_type: str, severity: str) -> None:
        """Record security event."""

        if self.enable_prometheus:
            self.security_events_total.labels(event_type=event_type, severity=severity).inc()
        else:
            self.in_memory_metrics.inc_counter(
                "security_events_total", tags={"event_type": event_type, "severity": severity}
            )

    def record_input_sanitization(self, threat_type: str, action: str) -> None:
        """Record input sanitization event."""

        if self.enable_prometheus:
            self.input_sanitization_events_total.labels(
                threat_type=threat_type, action=action
            ).inc()
        else:
            self.in_memory_metrics.inc_counter(
                "input_sanitization_events_total",
                tags={"threat_type": threat_type, "action": action},
            )

    def update_memory_usage(self, memory_bytes: float) -> None:
        """Update current memory usage."""

        if self.enable_prometheus:
            self.memory_usage_bytes.set(memory_bytes)
        else:
            self.in_memory_metrics.set_gauge("memory_usage_bytes", memory_bytes)

    def update_active_sessions(self, count: int) -> None:
        """Update active session count."""

        if self.enable_prometheus:
            self.active_sessions_total.set(count)
        else:
            self.in_memory_metrics.set_gauge("active_sessions_total", count)

    def set_system_info(self, info: Dict[str, str]) -> None:
        """Set system information."""

        if self.enable_prometheus:
            self.system_info.info(info)
        # In-memory metrics don't track info metrics

    def get_metrics_summary(self) -> Dict[str, Any]:
        """Get a summary of all metrics."""

        if not self.enable_prometheus:
            return self.in_memory_metrics.export_metrics()

        # For Prometheus, return basic stats
        uptime_seconds = time.time() - self._start_time

        return {
            "uptime_seconds": uptime_seconds,
            "prometheus_enabled": True,
            "metrics_endpoint": f"http://localhost:{self.metrics_port}/metrics",
        }

    def health_check(self) -> Dict[str, Any]:
        """Perform metrics system health check."""

        return {
            "status": "healthy",
            "prometheus_enabled": self.enable_prometheus,
            "uptime_seconds": time.time() - self._start_time,
            "metrics_port": self.metrics_port if self.enable_prometheus else None,
        }


# Global metrics collector instance
_metrics_collector = None
_metrics_lock = RLock()


def get_metrics_collector() -> MetricsCollector:
    """Get the global metrics collector instance."""

    global _metrics_collector

    with _metrics_lock:
        if _metrics_collector is None:
            from ..core.config import get_config

            config = get_config()

            _metrics_collector = MetricsCollector(
                enable_prometheus=config.monitoring.enable_metrics,
                metrics_port=config.monitoring.metrics_port,
            )

        return _metrics_collector


class MetricsMiddleware:
    """Middleware for automatically recording request metrics."""

    def __init__(self, metrics_collector: Optional[MetricsCollector] = None):
        self.metrics = metrics_collector or get_metrics_collector()

    async def __call__(self, request, call_next):
        """Process request and record metrics."""

        start_time = time.time()

        try:
            response = await call_next(request)

            # Record successful request
            duration = time.time() - start_time

            # Extract basic info from request
            path = request.url.path
            method = request.method
            status_code = response.status_code

            # For verification endpoints, record additional metrics
            if path.startswith("/api/v1/verify"):
                status = "success" if 200 <= status_code < 400 else "error"

                # We don't have detailed info here, so use defaults
                self.metrics.record_verification_request(
                    status=status,
                    provider="unknown",
                    prover_id="unknown",
                    duration_seconds=duration,
                )

            return response

        except Exception as e:
            # Record failed request
            duration = time.time() - start_time

            if request.url.path.startswith("/api/v1/verify"):
                self.metrics.record_verification_request(
                    status="error",
                    provider="unknown",
                    prover_id="unknown",
                    duration_seconds=duration,
                )

            raise
