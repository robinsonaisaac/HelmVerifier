"""
LLM provider integrations for HelmVerifier.

This module provides abstractions for different LLM providers with
consistent interfaces and error handling.
"""

import asyncio
import json
import time
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, List
import httpx
from openai import AsyncOpenAI
from anthropic import AsyncAnthropic

from .models import LLMResponse, LLMProvider
from .config import get_config


class LLMProviderError(Exception):
    """Base exception for LLM provider errors."""

    pass


class LLMProviderTimeoutError(LLMProviderError):
    """Exception raised when LLM provider times out."""

    pass


class LLMProviderRateLimitError(LLMProviderError):
    """Exception raised when rate limit is exceeded."""

    pass


class BaseLLMProvider(ABC):
    """Abstract base class for LLM providers."""

    def __init__(self, api_key: str, model: str):
        self.api_key = api_key
        self.model = model
        self.config = get_config()

    @abstractmethod
    async def generate_response(
        self,
        prompt: str,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        timeout: Optional[int] = None,
    ) -> LLMResponse:
        """Generate a response from the LLM."""
        pass

    @abstractmethod
    async def health_check(self) -> bool:
        """Check if the provider is available and healthy."""
        pass

    def _parse_verification_response(self, response_text: str) -> Dict[str, Any]:
        """Parse the LLM response into structured verification result."""
        try:
            # Look for JSON in the response
            start_idx = response_text.find("{")
            end_idx = response_text.rfind("}") + 1

            if start_idx == -1 or end_idx == 0:
                raise ValueError("No JSON found in response")

            json_str = response_text[start_idx:end_idx]
            parsed = json.loads(json_str)

            # Validate required fields
            required_fields = ["compliance_achieved", "confidence", "summary"]
            for field in required_fields:
                if field not in parsed:
                    raise ValueError(f"Missing required field: {field}")

            # Validate data types
            if not isinstance(parsed["compliance_achieved"], bool):
                raise ValueError("compliance_achieved must be boolean")

            if not isinstance(parsed["confidence"], (int, float)):
                raise ValueError("confidence must be numeric")

            # Normalize confidence to 0-1 range
            confidence = float(parsed["confidence"])
            if confidence > 1.0:
                confidence = confidence / 100.0
            parsed["confidence"] = min(1.0, max(0.0, confidence))

            return parsed

        except (json.JSONDecodeError, ValueError) as e:
            # Return a fallback structure for unparseable responses
            return {
                "compliance_achieved": False,
                "confidence": 0.0,
                "summary": f"Unable to parse response: {str(e)}",
                "parsing_error": str(e),
                "raw_response": response_text,
            }


class OpenAIProvider(BaseLLMProvider):
    """OpenAI GPT provider implementation."""

    def __init__(self, api_key: str, model: str = "gpt-4"):
        super().__init__(api_key, model)
        self.client = AsyncOpenAI(api_key=api_key)
        self.provider = LLMProvider.OPENAI

    async def generate_response(
        self,
        prompt: str,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        timeout: Optional[int] = None,
    ) -> LLMResponse:
        """Generate response using OpenAI API."""

        start_time = time.time()
        max_tokens = max_tokens or self.config.llm.max_tokens
        temperature = temperature or self.config.llm.temperature
        timeout = timeout or self.config.llm.request_timeout

        try:
            response = await asyncio.wait_for(
                self.client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": self._get_system_prompt()},
                        {"role": "user", "content": prompt},
                    ],
                    max_tokens=max_tokens,
                    temperature=temperature,
                    response_format={"type": "json_object"} if "gpt-4" in self.model else None,
                ),
                timeout=timeout,
            )

            processing_time = (time.time() - start_time) * 1000
            response_text = response.choices[0].message.content

            # Parse the structured response
            parsed_result = self._parse_verification_response(response_text)
            parsing_successful = "parsing_error" not in parsed_result

            return LLMResponse(
                provider=self.provider,
                model=self.model,
                response_text=response_text,
                tokens_used=response.usage.total_tokens if response.usage else None,
                processing_time_ms=processing_time,
                confidence_estimate=parsed_result.get("confidence"),
                parsed_result=parsed_result,
                parsing_successful=parsing_successful,
            )

        except asyncio.TimeoutError:
            raise LLMProviderTimeoutError(f"OpenAI request timed out after {timeout}s")
        except Exception as e:
            if "rate_limit" in str(e).lower():
                raise LLMProviderRateLimitError(f"OpenAI rate limit exceeded: {e}")
            raise LLMProviderError(f"OpenAI request failed: {e}")

    async def health_check(self) -> bool:
        """Check OpenAI API health."""
        try:
            await asyncio.wait_for(self.client.models.list(), timeout=10)
            return True
        except Exception:
            return False

    def _get_system_prompt(self) -> str:
        """Get the system prompt for OpenAI."""
        return """You are a security compliance verifier. You analyze provided data against specified rules and return a JSON response.

CRITICAL REQUIREMENTS:
1. Return ONLY valid JSON in the exact format specified
2. Base assessment solely on provided data
3. Do not make assumptions beyond explicit evidence
4. Provide confidence scores between 0.0 and 1.0

Required JSON format:
{
    "compliance_achieved": boolean,
    "confidence": float,
    "risk_level": "LOW|MEDIUM|HIGH|CRITICAL",
    "summary": "Brief explanation of findings",
    "details": {
        "controls_passed": number,
        "controls_failed": number,
        "controls_total": number
    }
}"""


class AnthropicProvider(BaseLLMProvider):
    """Anthropic Claude provider implementation."""

    def __init__(self, api_key: str, model: str = "claude-3-opus-20240229"):
        super().__init__(api_key, model)
        self.client = AsyncAnthropic(api_key=api_key)
        self.provider = LLMProvider.ANTHROPIC

    async def generate_response(
        self,
        prompt: str,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        timeout: Optional[int] = None,
    ) -> LLMResponse:
        """Generate response using Anthropic API."""

        start_time = time.time()
        max_tokens = max_tokens or self.config.llm.max_tokens
        temperature = temperature or self.config.llm.temperature
        timeout = timeout or self.config.llm.request_timeout

        try:
            response = await asyncio.wait_for(
                self.client.messages.create(
                    model=self.model,
                    max_tokens=max_tokens,
                    temperature=temperature,
                    system=self._get_system_prompt(),
                    messages=[{"role": "user", "content": prompt}],
                ),
                timeout=timeout,
            )

            processing_time = (time.time() - start_time) * 1000
            response_text = response.content[0].text

            # Parse the structured response
            parsed_result = self._parse_verification_response(response_text)
            parsing_successful = "parsing_error" not in parsed_result

            return LLMResponse(
                provider=self.provider,
                model=self.model,
                response_text=response_text,
                tokens_used=(
                    response.usage.input_tokens + response.usage.output_tokens
                    if response.usage
                    else None
                ),
                processing_time_ms=processing_time,
                confidence_estimate=parsed_result.get("confidence"),
                parsed_result=parsed_result,
                parsing_successful=parsing_successful,
            )

        except asyncio.TimeoutError:
            raise LLMProviderTimeoutError(f"Anthropic request timed out after {timeout}s")
        except Exception as e:
            if "rate_limit" in str(e).lower():
                raise LLMProviderRateLimitError(f"Anthropic rate limit exceeded: {e}")
            raise LLMProviderError(f"Anthropic request failed: {e}")

    async def health_check(self) -> bool:
        """Check Anthropic API health."""
        try:
            # Simple test message to check connectivity
            await asyncio.wait_for(
                self.client.messages.create(
                    model=self.model, max_tokens=10, messages=[{"role": "user", "content": "test"}]
                ),
                timeout=10,
            )
            return True
        except Exception:
            return False

    def _get_system_prompt(self) -> str:
        """Get the system prompt for Anthropic."""
        return """You are a security compliance verifier. Analyze the provided data against the specified rules and return your assessment in JSON format.

Key requirements:
- Return only valid JSON in the exact format requested
- Base your analysis solely on the provided data
- Do not infer information not explicitly present
- Provide confidence scores as decimals between 0.0 and 1.0
- Be precise and factual in your assessment

Expected JSON response format:
{
    "compliance_achieved": boolean,
    "confidence": float,
    "risk_level": "LOW|MEDIUM|HIGH|CRITICAL", 
    "summary": "Brief explanation of your findings",
    "details": {
        "controls_passed": number,
        "controls_failed": number,
        "controls_total": number
    }
}"""


class LLMProviderFactory:
    """Factory for creating LLM provider instances."""

    @staticmethod
    def create_provider(provider: str, api_key: str, model: str) -> BaseLLMProvider:
        """Create an LLM provider instance."""

        if provider == "openai":
            return OpenAIProvider(api_key, model)
        elif provider == "anthropic":
            return AnthropicProvider(api_key, model)
        else:
            raise ValueError(f"Unsupported provider: {provider}")

    @staticmethod
    def get_available_providers(config) -> Dict[str, bool]:
        """Get list of available providers based on configuration."""
        providers = {}

        providers["openai"] = bool(config.llm.openai_api_key)
        providers["anthropic"] = bool(config.llm.anthropic_api_key)

        return providers


class MockLLMProvider(BaseLLMProvider):
    """Mock LLM provider for testing and demo purposes."""

    def __init__(self, model: str = "mock-model"):
        super().__init__("mock-key", model)
        self.provider = LLMProvider.OPENAI  # Use OpenAI as default for compatibility

        # Predefined responses for different scenarios
        self.responses = {
            "slack_compliant": {
                "compliance_achieved": True,
                "confidence": 0.94,
                "risk_level": "LOW",
                "summary": "No credential patterns detected in messages",
                "details": {"controls_passed": 1, "controls_failed": 0, "controls_total": 1},
            },
            "slack_violation": {
                "compliance_achieved": False,
                "confidence": 0.98,
                "risk_level": "CRITICAL",
                "summary": "AWS access key detected in public channel",
                "details": {"controls_passed": 0, "controls_failed": 1, "controls_total": 1},
            },
            "default": {
                "compliance_achieved": True,
                "confidence": 0.85,
                "risk_level": "LOW",
                "summary": "Mock verification completed successfully",
                "details": {"controls_passed": 1, "controls_failed": 0, "controls_total": 1},
            },
        }

    async def generate_response(
        self,
        prompt: str,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        timeout: Optional[int] = None,
    ) -> LLMResponse:
        """Generate mock response based on prompt content."""

        start_time = time.time()

        # Simulate processing delay
        await asyncio.sleep(0.5)

        # Select response based on prompt content
        if "slack" in prompt.lower() and "AKIA" in prompt:
            response_data = self.responses["slack_violation"]
        elif "slack" in prompt.lower():
            response_data = self.responses["slack_compliant"]
        else:
            response_data = self.responses["default"]

        processing_time = (time.time() - start_time) * 1000
        response_text = json.dumps(response_data, indent=2)

        return LLMResponse(
            provider=self.provider,
            model=self.model,
            response_text=response_text,
            tokens_used=150,  # Mock token count
            processing_time_ms=processing_time,
            confidence_estimate=response_data["confidence"],
            parsed_result=response_data,
            parsing_successful=True,
        )

    async def health_check(self) -> bool:
        """Mock health check always returns True."""
        return True
