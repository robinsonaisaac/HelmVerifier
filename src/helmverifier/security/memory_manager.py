"""
Secure memory management for HelmVerifier.

This module provides secure memory allocation, isolation, and automatic
purging to ensure sensitive data doesn't persist in memory.
"""

import os
import gc
import threading
import time
import psutil
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class MemorySpace:
    """Represents an isolated memory space for a verification session."""

    session_id: str
    created_at: datetime = field(default_factory=datetime.utcnow)
    max_size_bytes: int = field(default=8 * 1024 * 1024 * 1024)  # 8GB default
    auto_purge_after: timedelta = field(default=timedelta(seconds=30))

    # Internal storage
    _data: Dict[str, Any] = field(default_factory=dict, init=False)
    _size_bytes: int = field(default=0, init=False)
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False)
    _purged: bool = field(default=False, init=False)

    def store_data(self, key: str, data: Any) -> None:
        """Store data in this memory space."""

        if self._purged:
            raise ValueError("Cannot store data in purged memory space")

        with self._lock:
            # Estimate data size
            data_size = self._estimate_size(data)

            # Check size limits
            if self._size_bytes + data_size > self.max_size_bytes:
                raise MemoryError(f"Data would exceed memory limit: {data_size} bytes")

            # Store data
            old_size = self._estimate_size(self._data.get(key)) if key in self._data else 0
            self._data[key] = data
            self._size_bytes += data_size - old_size

            logger.debug(f"Stored {data_size} bytes in memory space {self.session_id}")

    def get_data(self, key: str) -> Any:
        """Retrieve data from this memory space."""

        if self._purged:
            raise ValueError("Cannot access data in purged memory space")

        with self._lock:
            return self._data.get(key)

    def remove_data(self, key: str) -> None:
        """Remove specific data from this memory space."""

        with self._lock:
            if key in self._data:
                data_size = self._estimate_size(self._data[key])
                del self._data[key]
                self._size_bytes -= data_size

                logger.debug(f"Removed {data_size} bytes from memory space {self.session_id}")

    def secure_wipe(self) -> None:
        """Securely wipe all data in this memory space."""

        with self._lock:
            if self._purged:
                return

            # Overwrite sensitive data before deletion
            for key in list(self._data.keys()):
                data = self._data[key]
                if isinstance(data, (bytes, bytearray)):
                    # Overwrite bytes with zeros
                    if isinstance(data, bytes):
                        # Convert to bytearray for overwriting
                        data_array = bytearray(data)
                        for i in range(len(data_array)):
                            data_array[i] = 0
                        self._data[key] = bytes(data_array)
                    else:
                        # Already bytearray
                        for i in range(len(data)):
                            data[i] = 0
                elif isinstance(data, str):
                    # Overwrite string (limited effectiveness due to string immutability)
                    self._data[key] = "\x00" * len(data)

            # Clear all data
            self._data.clear()
            self._size_bytes = 0
            self._purged = True

            # Force garbage collection
            gc.collect()

            logger.info(f"Memory space {self.session_id} securely wiped")

    def is_expired(self) -> bool:
        """Check if this memory space has expired."""
        return datetime.utcnow() - self.created_at > self.auto_purge_after

    def get_size_bytes(self) -> int:
        """Get current size of data in this memory space."""
        return self._size_bytes

    def _estimate_size(self, obj: Any) -> int:
        """Estimate the memory size of an object."""

        if obj is None:
            return 0
        elif isinstance(obj, (bytes, bytearray)):
            return len(obj)
        elif isinstance(obj, str):
            return len(obj.encode("utf-8"))
        elif isinstance(obj, (int, float, bool)):
            return 24  # Approximate size for Python objects
        elif isinstance(obj, (list, tuple)):
            return sum(self._estimate_size(item) for item in obj) + 64
        elif isinstance(obj, dict):
            return sum(self._estimate_size(k) + self._estimate_size(v) for k, v in obj.items()) + 64
        else:
            # Fallback estimation
            try:
                return len(str(obj).encode("utf-8"))
            except:
                return 1024  # Conservative estimate


class SecureMemoryManager:
    """Manages secure memory spaces for verification sessions."""

    def __init__(self):
        self._memory_spaces: Dict[str, MemorySpace] = {}
        self._lock = threading.RLock()
        self._cleanup_thread = None
        self._shutdown_event = threading.Event()
        self._start_cleanup_thread()

    def allocate_session(
        self, session_id: str, max_size_mb: int = 8192, auto_purge_seconds: int = 30
    ) -> MemorySpace:
        """Allocate a new memory space for a verification session."""

        with self._lock:
            if session_id in self._memory_spaces:
                raise ValueError(f"Memory space already exists: {session_id}")

            memory_space = MemorySpace(
                session_id=session_id,
                max_size_bytes=max_size_mb * 1024 * 1024,
                auto_purge_after=timedelta(seconds=auto_purge_seconds),
            )

            self._memory_spaces[session_id] = memory_space

            logger.info(f"Allocated memory space {session_id} ({max_size_mb}MB)")
            return memory_space

    def get_session(self, session_id: str) -> Optional[MemorySpace]:
        """Get an existing memory space."""

        with self._lock:
            return self._memory_spaces.get(session_id)

    def purge_memory(self, session_id: str) -> None:
        """Purge a specific memory space."""

        with self._lock:
            if session_id in self._memory_spaces:
                memory_space = self._memory_spaces[session_id]
                memory_space.secure_wipe()
                del self._memory_spaces[session_id]

                logger.info(f"Purged memory space {session_id}")
            else:
                logger.warning(f"Attempted to purge non-existent memory space: {session_id}")

    def purge_expired_sessions(self) -> List[str]:
        """Purge all expired memory spaces."""

        purged_sessions = []

        with self._lock:
            expired_sessions = [
                session_id
                for session_id, memory_space in self._memory_spaces.items()
                if memory_space.is_expired()
            ]

            for session_id in expired_sessions:
                self.purge_memory(session_id)
                purged_sessions.append(session_id)

        if purged_sessions:
            logger.info(f"Purged {len(purged_sessions)} expired memory spaces")

        return purged_sessions

    def purge_all_sessions(self) -> None:
        """Emergency purge of all memory spaces."""

        with self._lock:
            session_ids = list(self._memory_spaces.keys())

            for session_id in session_ids:
                self.purge_memory(session_id)

            logger.warning(f"Emergency purged all {len(session_ids)} memory spaces")

    def get_memory_stats(self) -> Dict[str, Any]:
        """Get memory usage statistics."""

        with self._lock:
            active_sessions = len(self._memory_spaces)
            total_allocated_bytes = sum(
                space.get_size_bytes() for space in self._memory_spaces.values()
            )

            # System memory stats
            process = psutil.Process()
            memory_info = process.memory_info()

            return {
                "active_sessions": active_sessions,
                "total_allocated_bytes": total_allocated_bytes,
                "total_allocated_mb": total_allocated_bytes / (1024 * 1024),
                "system_memory_usage_mb": memory_info.rss / (1024 * 1024),
                "system_virtual_memory_mb": memory_info.vms / (1024 * 1024),
                "session_details": {
                    session_id: {
                        "size_bytes": space.get_size_bytes(),
                        "created_at": space.created_at.isoformat(),
                        "expired": space.is_expired(),
                    }
                    for session_id, space in self._memory_spaces.items()
                },
            }

    def _start_cleanup_thread(self) -> None:
        """Start the background cleanup thread."""

        def cleanup_worker():
            """Background worker for cleaning up expired sessions."""

            while not self._shutdown_event.is_set():
                try:
                    # Clean up expired sessions
                    self.purge_expired_sessions()

                    # Check memory pressure
                    stats = self.get_memory_stats()
                    if stats["system_memory_usage_mb"] > 6144:  # 6GB threshold
                        logger.warning("High memory usage detected, forcing garbage collection")
                        gc.collect()

                    # Wait before next cleanup cycle
                    self._shutdown_event.wait(timeout=10)  # Check every 10 seconds

                except Exception as e:
                    logger.error(f"Error in memory cleanup thread: {e}")
                    time.sleep(5)  # Brief pause on error

        self._cleanup_thread = threading.Thread(
            target=cleanup_worker, name="MemoryCleanupThread", daemon=True
        )
        self._cleanup_thread.start()

        logger.info("Started memory cleanup thread")

    def shutdown(self) -> None:
        """Shutdown the memory manager and cleanup resources."""

        logger.info("Shutting down memory manager")

        # Signal shutdown to cleanup thread
        self._shutdown_event.set()

        # Wait for cleanup thread to finish
        if self._cleanup_thread and self._cleanup_thread.is_alive():
            self._cleanup_thread.join(timeout=5)

        # Purge all remaining sessions
        self.purge_all_sessions()

        logger.info("Memory manager shutdown complete")

    def __del__(self):
        """Cleanup on garbage collection."""
        try:
            self.shutdown()
        except Exception as e:
            # Log cleanup errors but don't raise them
            logger.debug(f"Error during memory manager cleanup: {e}")


# Global memory manager instance
_memory_manager_instance = None
_memory_manager_lock = threading.Lock()


def get_memory_manager() -> SecureMemoryManager:
    """Get the global memory manager instance."""

    global _memory_manager_instance

    with _memory_manager_lock:
        if _memory_manager_instance is None:
            _memory_manager_instance = SecureMemoryManager()

        return _memory_manager_instance


class MemoryMonitor:
    """Monitor memory usage and trigger alerts/actions."""

    def __init__(self, memory_manager: SecureMemoryManager):
        self.memory_manager = memory_manager
        self.thresholds = {
            "warning_mb": 4096,  # 4GB
            "critical_mb": 6144,  # 6GB
            "emergency_mb": 7168,  # 7GB
        }

    def check_memory_pressure(self) -> Dict[str, Any]:
        """Check for memory pressure and recommend actions."""

        stats = self.memory_manager.get_memory_stats()
        current_usage_mb = stats["system_memory_usage_mb"]

        pressure_level = "NORMAL"
        recommended_actions = []

        if current_usage_mb >= self.thresholds["emergency_mb"]:
            pressure_level = "EMERGENCY"
            recommended_actions = [
                "purge_all_sessions",
                "reject_new_requests",
                "force_garbage_collection",
            ]
        elif current_usage_mb >= self.thresholds["critical_mb"]:
            pressure_level = "CRITICAL"
            recommended_actions = [
                "purge_expired_sessions",
                "limit_new_requests",
                "force_garbage_collection",
            ]
        elif current_usage_mb >= self.thresholds["warning_mb"]:
            pressure_level = "WARNING"
            recommended_actions = ["purge_expired_sessions", "schedule_garbage_collection"]

        return {
            "pressure_level": pressure_level,
            "current_usage_mb": current_usage_mb,
            "thresholds": self.thresholds,
            "recommended_actions": recommended_actions,
            "stats": stats,
        }

    def execute_pressure_response(self, pressure_info: Dict[str, Any]) -> None:
        """Execute recommended actions based on memory pressure."""

        actions = pressure_info["recommended_actions"]

        for action in actions:
            try:
                if action == "purge_expired_sessions":
                    self.memory_manager.purge_expired_sessions()
                elif action == "purge_all_sessions":
                    self.memory_manager.purge_all_sessions()
                elif action == "force_garbage_collection":
                    gc.collect()
                elif action in ["reject_new_requests", "limit_new_requests"]:
                    # These would be handled by the API layer
                    logger.warning(f"Memory pressure action recommended: {action}")

                logger.info(f"Executed memory pressure action: {action}")

            except Exception as e:
                logger.error(f"Failed to execute memory pressure action {action}: {e}")
