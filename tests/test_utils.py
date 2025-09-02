"""
Tests for utility functionality.

Tests logging, metrics, and other utility components.
"""

import pytest
import tempfile
import json
import logging
import time
from pathlib import Path
from unittest.mock import patch, MagicMock

from src.helmverifier.utils.logging import get_logger, setup_logging, LogLevel
from src.helmverifier.utils.metrics import MetricsCollector, MetricType


@pytest.mark.unit
class TestLogging:
    """Test cases for logging functionality."""
    
    def test_get_logger_basic(self):
        """Test basic logger creation."""
        logger = get_logger(__name__)
        
        assert logger is not None
        assert isinstance(logger, logging.Logger)
        assert logger.name == __name__
    
    def test_get_logger_with_level(self):
        """Test logger creation with specific level."""
        logger = get_logger(__name__, level=LogLevel.DEBUG)
        
        assert logger.level <= logging.DEBUG
    
    def test_setup_logging_console(self):
        """Test console logging setup."""
        with patch('src.helmverifier.utils.logging.logging') as mock_logging:
            setup_logging(
                level=LogLevel.INFO,
                format_type='simple',
                output_file=None
            )
            
            mock_logging.basicConfig.assert_called_once()
    
    def test_setup_logging_file(self):
        """Test file logging setup."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as temp_file:
            temp_path = temp_file.name
        
        try:
            setup_logging(
                level=LogLevel.DEBUG,
                format_type='json',
                output_file=temp_path
            )
            
            # Test that we can log to the file
            logger = get_logger('test_logger')
            logger.info("Test log message")
            
            # Verify file exists and has content
            log_file = Path(temp_path)
            assert log_file.exists()
            assert log_file.stat().st_size > 0
            
        finally:
            Path(temp_path).unlink(missing_ok=True)
    
    def test_logging_levels(self):
        """Test different logging levels."""
        logger = get_logger('test_levels')
        
        with patch.object(logger, 'log') as mock_log:
            logger.debug("Debug message")
            logger.info("Info message")
            logger.warning("Warning message")
            logger.error("Error message")
            logger.critical("Critical message")
            
            assert mock_log.call_count == 5
    
    def test_structured_logging(self):
        """Test structured logging with extra fields."""
        logger = get_logger('test_structured')
        
        with patch.object(logger, 'info') as mock_info:
            logger.info(
                "Verification completed",
                extra={
                    'verification_id': 'test-123',
                    'compliance_achieved': True,
                    'confidence': 0.95
                }
            )
            
            mock_info.assert_called_once()
            args, kwargs = mock_info.call_args
            assert 'extra' in kwargs
            assert kwargs['extra']['verification_id'] == 'test-123'
    
    def test_log_level_enum(self):
        """Test LogLevel enum values."""
        assert LogLevel.DEBUG == "DEBUG"
        assert LogLevel.INFO == "INFO"
        assert LogLevel.WARNING == "WARNING"
        assert LogLevel.ERROR == "ERROR"
        assert LogLevel.CRITICAL == "CRITICAL"
    
    @patch('src.helmverifier.utils.logging.os.makedirs')
    def test_log_directory_creation(self, mock_makedirs):
        """Test automatic log directory creation."""
        log_path = "/nonexistent/path/app.log"
        
        setup_logging(
            level=LogLevel.INFO,
            format_type='simple',
            output_file=log_path
        )
        
        mock_makedirs.assert_called_once()


@pytest.mark.unit
class TestMetrics:
    """Test cases for metrics functionality."""
    
    def test_metrics_collector_creation(self):
        """Test metrics collector initialization."""
        collector = MetricsCollector()
        
        assert collector is not None
        assert hasattr(collector, 'counters')
        assert hasattr(collector, 'gauges')
        assert hasattr(collector, 'histograms')
    
    def test_counter_operations(self):
        """Test counter metric operations."""
        collector = MetricsCollector()
        
        # Increment counter
        collector.increment_counter('test_counter')
        collector.increment_counter('test_counter', value=5)
        
        counter_value = collector.get_counter('test_counter')
        assert counter_value == 6
    
    def test_gauge_operations(self):
        """Test gauge metric operations."""
        collector = MetricsCollector()
        
        # Set gauge values
        collector.set_gauge('test_gauge', 42.5)
        collector.increment_gauge('test_gauge', 7.5)
        collector.decrement_gauge('test_gauge', 2.0)
        
        gauge_value = collector.get_gauge('test_gauge')
        assert gauge_value == 48.0
    
    def test_histogram_operations(self):
        """Test histogram metric operations."""
        collector = MetricsCollector()
        
        # Record histogram values
        values = [1.0, 2.5, 3.0, 4.5, 5.0]
        for value in values:
            collector.record_histogram('test_histogram', value)
        
        histogram = collector.get_histogram('test_histogram')
        assert histogram['count'] == 5
        assert histogram['sum'] == sum(values)
        assert histogram['min'] == min(values)
        assert histogram['max'] == max(values)
    
    def test_timer_context_manager(self):
        """Test timer context manager for measuring duration."""
        collector = MetricsCollector()
        
        with collector.timer('test_operation'):
            time.sleep(0.1)  # Small delay for testing
        
        histogram = collector.get_histogram('test_operation_duration')
        assert histogram['count'] == 1
        assert histogram['sum'] > 0.08  # Should be roughly 100ms
    
    def test_metric_labels(self):
        """Test metrics with labels."""
        collector = MetricsCollector()
        
        # Counters with labels
        collector.increment_counter('requests_total', labels={'method': 'GET', 'status': '200'})
        collector.increment_counter('requests_total', labels={'method': 'POST', 'status': '201'})
        collector.increment_counter('requests_total', labels={'method': 'GET', 'status': '200'})
        
        get_200_count = collector.get_counter('requests_total', labels={'method': 'GET', 'status': '200'})
        post_201_count = collector.get_counter('requests_total', labels={'method': 'POST', 'status': '201'})
        
        assert get_200_count == 2
        assert post_201_count == 1
    
    def test_metric_type_enum(self):
        """Test MetricType enum values."""
        assert MetricType.COUNTER == "counter"
        assert MetricType.GAUGE == "gauge"
        assert MetricType.HISTOGRAM == "histogram"
        assert MetricType.SUMMARY == "summary"
    
    def test_metrics_export_prometheus(self):
        """Test Prometheus format metrics export."""
        collector = MetricsCollector()
        
        # Add various metrics
        collector.increment_counter('test_counter', value=10)
        collector.set_gauge('test_gauge', 25.5)
        collector.record_histogram('test_histogram', 1.5)
        
        prometheus_output = collector.export_prometheus()
        
        assert 'test_counter 10' in prometheus_output
        assert 'test_gauge 25.5' in prometheus_output
        assert 'test_histogram_count 1' in prometheus_output
        assert 'test_histogram_sum 1.5' in prometheus_output
    
    def test_metrics_reset(self):
        """Test metrics reset functionality."""
        collector = MetricsCollector()
        
        # Add some metrics
        collector.increment_counter('test_counter', value=5)
        collector.set_gauge('test_gauge', 10.0)
        
        # Verify metrics exist
        assert collector.get_counter('test_counter') == 5
        assert collector.get_gauge('test_gauge') == 10.0
        
        # Reset and verify
        collector.reset()
        assert collector.get_counter('test_counter') == 0
        assert collector.get_gauge('test_gauge') == 0.0
    
    def test_concurrent_metrics_updates(self):
        """Test thread-safe metrics updates."""
        import threading
        
        collector = MetricsCollector()
        
        def increment_counter():
            for _ in range(100):
                collector.increment_counter('concurrent_counter')
        
        # Create multiple threads
        threads = []
        for _ in range(10):
            thread = threading.Thread(target=increment_counter)
            threads.append(thread)
            thread.start()
        
        # Wait for all threads to complete
        for thread in threads:
            thread.join()
        
        # Verify final count
        final_count = collector.get_counter('concurrent_counter')
        assert final_count == 1000  # 10 threads * 100 increments each


@pytest.mark.integration
class TestUtilsIntegration:
    """Integration tests for utility components."""
    
    def test_logging_and_metrics_integration(self):
        """Test integration between logging and metrics."""
        # Setup logging with metrics
        logger = get_logger('integration_test')
        collector = MetricsCollector()
        
        # Create custom log handler that increments metrics
        class MetricsHandler(logging.Handler):
            def __init__(self, metrics_collector):
                super().__init__()
                self.collector = metrics_collector
            
            def emit(self, record):
                self.collector.increment_counter('log_messages_total', 
                                                labels={'level': record.levelname})
        
        # Add metrics handler to logger
        metrics_handler = MetricsHandler(collector)
        logger.addHandler(metrics_handler)
        
        # Generate log messages
        logger.info("Info message")
        logger.warning("Warning message")
        logger.error("Error message")
        
        # Verify metrics were recorded
        info_count = collector.get_counter('log_messages_total', labels={'level': 'INFO'})
        warning_count = collector.get_counter('log_messages_total', labels={'level': 'WARNING'})
        error_count = collector.get_counter('log_messages_total', labels={'level': 'ERROR'})
        
        assert info_count == 1
        assert warning_count == 1
        assert error_count == 1
    
    def test_structured_logging_with_metrics(self):
        """Test structured logging combined with metrics collection."""
        logger = get_logger('structured_metrics_test')
        collector = MetricsCollector()
        
        # Simulate verification events with logging and metrics
        verification_events = [
            {'id': 'v1', 'success': True, 'duration': 1.5},
            {'id': 'v2', 'success': False, 'duration': 0.8},
            {'id': 'v3', 'success': True, 'duration': 2.1},
        ]
        
        for event in verification_events:
            # Log the event
            logger.info(
                "Verification completed",
                extra={
                    'verification_id': event['id'],
                    'success': event['success'],
                    'duration': event['duration']
                }
            )
            
            # Record metrics
            collector.increment_counter(
                'verifications_total',
                labels={'status': 'success' if event['success'] else 'failure'}
            )
            collector.record_histogram('verification_duration', event['duration'])
        
        # Verify metrics
        success_count = collector.get_counter('verifications_total', labels={'status': 'success'})
        failure_count = collector.get_counter('verifications_total', labels={'status': 'failure'})
        duration_histogram = collector.get_histogram('verification_duration')
        
        assert success_count == 2
        assert failure_count == 1
        assert duration_histogram['count'] == 3
        assert abs(duration_histogram['sum'] - 4.4) < 0.01  # 1.5 + 0.8 + 2.1


@pytest.mark.performance
class TestUtilsPerformance:
    """Performance tests for utility components."""
    
    def test_logging_performance(self):
        """Test logging performance under load."""
        logger = get_logger('performance_test')
        
        start_time = time.time()
        
        # Generate many log messages
        for i in range(1000):
            logger.info(f"Performance test message {i}")
        
        elapsed_time = time.time() - start_time
        
        # Should complete within reasonable time
        assert elapsed_time < 5.0  # 5 seconds for 1000 messages
        
        # Calculate messages per second
        messages_per_second = 1000 / elapsed_time
        assert messages_per_second > 100  # Should handle at least 100 msg/sec
    
    def test_metrics_collection_performance(self):
        """Test metrics collection performance."""
        collector = MetricsCollector()
        
        start_time = time.time()
        
        # Perform many metric operations
        for i in range(10000):
            collector.increment_counter('perf_counter')
            collector.set_gauge('perf_gauge', i)
            collector.record_histogram('perf_histogram', i % 100)
        
        elapsed_time = time.time() - start_time
        
        # Should complete within reasonable time
        assert elapsed_time < 10.0  # 10 seconds for 30k operations
        
        # Verify final values
        assert collector.get_counter('perf_counter') == 10000
        assert collector.get_gauge('perf_gauge') == 9999
        
        histogram = collector.get_histogram('perf_histogram')
        assert histogram['count'] == 10000