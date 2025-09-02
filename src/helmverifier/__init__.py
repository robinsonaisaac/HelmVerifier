"""
HelmVerifier: LLM-based Zero-Knowledge Verification System

A secure, stateless verification system that leverages Large Language Models'
inherent amnesia properties to provide zero-knowledge verification capabilities.
"""

__version__ = "0.1.0"
__author__ = "HelmVerifier Team"
__email__ = "team@helmverifier.com"

from .core.models import VerificationRequest, VerificationResult
from .core.verifier import VerificationEngine

__all__ = [
    "VerificationRequest",
    "VerificationResult",
    "VerificationEngine",
]
