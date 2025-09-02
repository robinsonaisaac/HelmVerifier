"""
Core verification engine for HelmVerifier.

This module contains the main verification logic that orchestrates
LLM providers, consensus mechanisms, and security controls.
"""

import asyncio
import base64
import hashlib
import json
import uuid
from datetime import datetime
from typing import Optional, Dict, Any, List

from .models import (
    VerificationRequest,
    VerificationResult,
    VerificationDetails,
    VerificationStatus,
    RiskLevel,
    LLMResponse,
    ConsensusResult,
    CryptographicAttestation,
)
from .config import get_config
from .llm_providers import LLMProviderFactory, MockLLMProvider, LLMProviderError
from ..security.input_sanitizer import InputSanitizer
from ..security.memory_manager import SecureMemoryManager
from ..utils.logging import get_logger

logger = get_logger(__name__)


class VerificationEngine:
    """Main verification engine that orchestrates the zero-knowledge verification process."""

    def __init__(self):
        self.config = get_config()
        self.input_sanitizer = InputSanitizer()
        self.memory_manager = SecureMemoryManager()
        self._primary_provider = None
        self._secondary_provider = None

        # Initialize providers
        self._initialize_providers()

    def _initialize_providers(self) -> None:
        """Initialize LLM providers based on configuration."""

        if self.config.demo.mock_llm_responses:
            logger.info("Using mock LLM provider for testing")
            self._primary_provider = MockLLMProvider()
            self._secondary_provider = MockLLMProvider()
            return

        try:
            # Primary provider
            if self.config.llm.default_llm_provider == "openai" and self.config.llm.openai_api_key:
                self._primary_provider = LLMProviderFactory.create_provider(
                    "openai", self.config.llm.openai_api_key, self.config.llm.primary_model
                )
            elif (
                self.config.llm.default_llm_provider == "anthropic"
                and self.config.llm.anthropic_api_key
            ):
                self._primary_provider = LLMProviderFactory.create_provider(
                    "anthropic", self.config.llm.anthropic_api_key, self.config.llm.primary_model
                )

            # Secondary provider for consensus
            if self.config.llm.openai_api_key and self.config.llm.anthropic_api_key:
                if self.config.llm.default_llm_provider == "openai":
                    self._secondary_provider = LLMProviderFactory.create_provider(
                        "anthropic",
                        self.config.llm.anthropic_api_key,
                        self.config.llm.secondary_model,
                    )
                else:
                    self._secondary_provider = LLMProviderFactory.create_provider(
                        "openai", self.config.llm.openai_api_key, self.config.llm.secondary_model
                    )

            if not self._primary_provider:
                raise ValueError("No LLM providers available - check API keys")

            logger.info(f"Initialized primary provider: {self._primary_provider.provider}")
            if self._secondary_provider:
                logger.info(f"Initialized secondary provider: {self._secondary_provider.provider}")

        except Exception as e:
            logger.error(f"Failed to initialize LLM providers: {e}")
            raise

    async def verify(self, request: VerificationRequest) -> VerificationResult:
        """
        Perform zero-knowledge verification of the request.

        This is the main entry point for verification requests.
        """

        verification_id = str(uuid.uuid4())
        logger.info(f"Starting verification {verification_id}")

        # Create memory space for this verification
        memory_space = self.memory_manager.allocate_session(verification_id)

        try:
            # Initialize result object
            result = VerificationResult(
                verification_id=verification_id,
                request_id=request.request_id,
                compliance_achieved=False,
                confidence=0.0,
                risk_level=RiskLevel.CRITICAL,
                summary="Verification in progress",
                data_hash=request.get_data_hash(),
                rules_hash=request.get_rules_hash(),
                status=VerificationStatus.IN_PROGRESS,
            )

            # Step 1: Input validation and sanitization
            logger.info(f"Sanitizing input for verification {verification_id}")
            sanitized_data = await self._sanitize_input(request, memory_space)

            # Step 2: LLM verification with consensus
            logger.info(f"Running LLM verification for {verification_id}")
            consensus_result = await self._run_consensus_verification(
                sanitized_data, request.rules, request.options
            )

            # Step 3: Process consensus result
            verification_result = self._process_consensus_result(consensus_result, result)

            # Step 4: Generate cryptographic attestation
            if not self.config.demo.demo_mode:
                attestation = await self._generate_attestation(verification_result)
                verification_result.attestation = attestation

            # Step 5: Final validation and cleanup
            verification_result.mark_completed()
            verification_result.details.processing_time_ms = (
                verification_result.get_processing_time_ms()
            )

            logger.info(
                f"Verification {verification_id} completed: {verification_result.compliance_achieved}"
            )
            return verification_result

        except Exception as e:
            logger.error(f"Verification {verification_id} failed: {e}")
            result.status = VerificationStatus.FAILED
            result.summary = f"Verification failed: {str(e)}"
            result.mark_completed()
            return result

        finally:
            # Always purge memory
            self.memory_manager.purge_memory(verification_id)
            logger.info(f"Memory purged for verification {verification_id}")

    async def _sanitize_input(self, request: VerificationRequest, memory_space) -> bytes:
        """Sanitize and validate input data."""

        try:
            # Decode base64 data
            raw_data = base64.b64decode(request.data)

            # Size validation
            if len(raw_data) > self.config.get_data_size_limit_bytes():
                raise ValueError("Data exceeds maximum size limit")

            # Content sanitization
            sanitized = await self.input_sanitizer.sanitize_data(raw_data)

            # Store in secure memory space
            memory_space.store_data("sanitized_input", sanitized)

            return sanitized

        except Exception as e:
            logger.error(f"Input sanitization failed: {e}")
            raise ValueError(f"Input sanitization failed: {e}")

    async def _run_consensus_verification(
        self, data: bytes, rules: str, options
    ) -> ConsensusResult:
        """Run verification with consensus between multiple models."""

        # Construct verification prompt
        prompt = self._construct_verification_prompt(data, rules)

        # Run primary model
        primary_task = self._primary_provider.generate_response(
            prompt, timeout=options.timeout_seconds
        )

        tasks = [primary_task]

        # Run secondary model if available and consensus is required
        if self._secondary_provider and options.require_consensus:
            secondary_task = self._secondary_provider.generate_response(
                prompt, timeout=options.timeout_seconds
            )
            tasks.append(secondary_task)

        # Wait for all responses
        responses = await asyncio.gather(*tasks, return_exceptions=True)

        # Process responses
        primary_response = responses[0]
        secondary_response = responses[1] if len(responses) > 1 else None

        # Handle errors
        if isinstance(primary_response, Exception):
            raise LLMProviderError(f"Primary provider failed: {primary_response}")

        if isinstance(secondary_response, Exception):
            logger.warning(f"Secondary provider failed: {secondary_response}")
            secondary_response = None

        # Calculate consensus
        return self._calculate_consensus(primary_response, secondary_response, options)

    def _construct_verification_prompt(self, data: bytes, rules: str) -> str:
        """Construct the verification prompt for LLMs."""

        # Convert data to string (assuming it's text-based for this demo)
        try:
            data_str = data.decode("utf-8")
        except UnicodeDecodeError:
            # Handle binary data
            data_str = f"<Binary data, {len(data)} bytes>"

        # Truncate very long data to prevent token limits
        if len(data_str) > 50000:
            data_str = data_str[:50000] + "\n... [data truncated]"

        prompt = f"""Analyze the following data against the specified verification rules.

VERIFICATION RULES:
{rules}

DATA TO ANALYZE:
{data_str}

Provide your assessment in the required JSON format. Be precise and factual in your analysis.
"""

        return prompt

    def _calculate_consensus(
        self, primary: LLMResponse, secondary: Optional[LLMResponse], options
    ) -> ConsensusResult:
        """Calculate consensus between primary and secondary responses."""

        if not secondary:
            # No consensus possible, return primary result
            return ConsensusResult(
                primary_response=primary,
                secondary_response=None,
                consensus_achieved=True,  # Single model "consensus"
                consensus_confidence=primary.confidence_estimate or 0.8,
            )

        # Both models responded - check for consensus
        primary_result = primary.parsed_result
        secondary_result = secondary.parsed_result

        if not primary_result or not secondary_result:
            # Parsing failed on one or both
            return ConsensusResult(
                primary_response=primary,
                secondary_response=secondary,
                consensus_achieved=False,
                consensus_confidence=0.0,
                discrepancy_analysis="Response parsing failed",
            )

        # Compare key fields
        compliance_match = primary_result.get("compliance_achieved") == secondary_result.get(
            "compliance_achieved"
        )

        confidence_diff = abs(
            (primary_result.get("confidence", 0) or 0)
            - (secondary_result.get("confidence", 0) or 0)
        )

        confidence_close = confidence_diff <= 0.2

        consensus_achieved = compliance_match and confidence_close

        # Calculate consensus confidence
        if consensus_achieved:
            avg_confidence = (
                (primary_result.get("confidence", 0) or 0)
                + (secondary_result.get("confidence", 0) or 0)
            ) / 2
            consensus_confidence = min(avg_confidence + 0.1, 1.0)  # Boost for consensus
        else:
            consensus_confidence = 0.5  # Uncertain due to disagreement

        discrepancy = None
        if not consensus_achieved:
            discrepancy = (
                f"Models disagree - Primary: {primary_result.get('compliance_achieved')}, "
                f"Secondary: {secondary_result.get('compliance_achieved')}, "
                f"Confidence diff: {confidence_diff:.2f}"
            )

        return ConsensusResult(
            primary_response=primary,
            secondary_response=secondary,
            consensus_achieved=consensus_achieved,
            consensus_confidence=consensus_confidence,
            discrepancy_analysis=discrepancy,
        )

    def _process_consensus_result(
        self, consensus: ConsensusResult, result: VerificationResult
    ) -> VerificationResult:
        """Process consensus result into final verification result."""

        primary_parsed = consensus.primary_response.parsed_result

        if not primary_parsed:
            # Parsing failed
            result.compliance_achieved = False
            result.confidence = 0.0
            result.risk_level = RiskLevel.CRITICAL
            result.summary = "Unable to parse verification response"
            return result

        # Use primary result as base
        result.compliance_achieved = primary_parsed.get("compliance_achieved", False)
        result.confidence = consensus.consensus_confidence
        result.summary = primary_parsed.get("summary", "Verification completed")

        # Determine risk level
        risk_level_str = primary_parsed.get("risk_level", "MEDIUM")
        try:
            result.risk_level = RiskLevel(risk_level_str)
        except ValueError:
            result.risk_level = RiskLevel.MEDIUM

        # Adjust confidence based on consensus
        if not consensus.consensus_achieved and consensus.secondary_response:
            result.confidence *= 0.8  # Reduce confidence for disagreement
            result.summary += " (Models showed some disagreement)"

        # Fill in details
        details_data = primary_parsed.get("details", {})
        result.details = VerificationDetails(
            controls_passed=details_data.get("controls_passed", 0),
            controls_failed=details_data.get("controls_failed", 0),
            controls_total=details_data.get("controls_total", 0),
            model_consensus=consensus.consensus_achieved,
            processing_time_ms=consensus.primary_response.processing_time_ms,
        )

        return result

    async def _generate_attestation(self, result: VerificationResult) -> CryptographicAttestation:
        """Generate cryptographic attestation for the verification result."""

        # Create attestation data
        attestation_data = {
            "verification_id": result.verification_id,
            "compliance_achieved": result.compliance_achieved,
            "confidence": result.confidence,
            "risk_level": result.risk_level.value,
            "timestamp": (
                result.completed_at.isoformat()
                if result.completed_at
                else datetime.utcnow().isoformat()
            ),
            "data_hash": result.data_hash,
            "rules_hash": result.rules_hash,
        }

        # Generate nonce
        nonce = str(uuid.uuid4())

        # Create signature (simplified for demo - in production use proper crypto)
        signature_data = json.dumps(attestation_data, sort_keys=True) + nonce
        signature = hashlib.sha256(signature_data.encode()).hexdigest()

        # Environment hash (simplified)
        environment_hash = hashlib.sha256(
            f"helmverifier-{self.config.api.environment}".encode()
        ).hexdigest()

        return CryptographicAttestation(
            signature=signature,
            timestamp=result.completed_at or datetime.utcnow(),
            environment_hash=environment_hash,
            model_version=self._primary_provider.model,
            nonce=nonce,
        )

    async def health_check(self) -> Dict[str, Any]:
        """Perform system health check."""

        health_status = {
            "status": "healthy",
            "timestamp": datetime.utcnow().isoformat(),
            "version": "0.1.0",
            "providers": {},
        }

        # Check primary provider
        if self._primary_provider:
            try:
                primary_healthy = await self._primary_provider.health_check()
                health_status["providers"]["primary"] = {
                    "provider": str(self._primary_provider.provider.value),
                    "model": self._primary_provider.model,
                    "healthy": primary_healthy,
                }
            except Exception as e:
                health_status["providers"]["primary"] = {
                    "provider": "unknown",
                    "healthy": False,
                    "error": str(e),
                }
                health_status["status"] = "degraded"

        # Check secondary provider
        if self._secondary_provider:
            try:
                secondary_healthy = await self._secondary_provider.health_check()
                health_status["providers"]["secondary"] = {
                    "provider": str(self._secondary_provider.provider.value),
                    "model": self._secondary_provider.model,
                    "healthy": secondary_healthy,
                }
            except Exception as e:
                health_status["providers"]["secondary"] = {
                    "provider": "unknown",
                    "healthy": False,
                    "error": str(e),
                }

        # Memory status
        memory_stats = self.memory_manager.get_memory_stats()
        health_status["memory"] = {
            "active_sessions": memory_stats.get("active_sessions", 0),
            "memory_usage_mb": memory_stats.get("memory_usage_mb", 0),
        }

        return health_status
