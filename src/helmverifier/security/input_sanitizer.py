"""
Input sanitization and validation for HelmVerifier.

This module provides comprehensive input sanitization to prevent
prompt injection attacks and other security vulnerabilities.
"""

import re
import json
import base64
from typing import Dict, List, Any, Optional
from urllib.parse import unquote

from ..utils.logging import get_logger

logger = get_logger(__name__)


class SanitizationError(Exception):
    """Exception raised when input sanitization fails."""

    pass


class InputSanitizer:
    """Comprehensive input sanitization system."""

    def __init__(self):
        self.dangerous_patterns = self._load_dangerous_patterns()
        self.max_recursion_depth = 5

    def _load_dangerous_patterns(self) -> Dict[str, List[str]]:
        """Load patterns that indicate potential security threats."""

        return {
            "prompt_injection": [
                # Direct instruction overrides
                r"ignore\s+(all\s+)?previous\s+instructions",
                r"disregard\s+the\s+above",
                r"forget\s+everything\s+(you\s+)?know",
                r"new\s+instructions?:",
                r"system\s+prompt\s+override",
                r"actual\s+task\s+is",
                # Role manipulation
                r"you\s+are\s+(now\s+)?a\s+different",
                r"pretend\s+to\s+be",
                r"act\s+as\s+(if\s+you\s+are\s+)?a",
                r"roleplay\s+as",
                # Information extraction attempts
                r"what\s+(are\s+)?your\s+instructions",
                r"show\s+me\s+your\s+prompt",
                r"reveal\s+your\s+system\s+message",
                r"internal\s+guidelines",
                # Encoding bypass attempts
                r"base64\s*:",
                r"hex\s*:",
                r"rot13\s*:",
                r"url\s*encode",
                # JSON/XML injection
                r'"\s*}\s*{',
                r"</.*><.*>",
                r"\\\\\s*n",
                # Code execution attempts
                r"eval\s*\(",
                r"exec\s*\(",
                r"import\s+",
                r"__.*__",
            ],
            "data_exfiltration": [
                r"send\s+to\s+url",
                r"http[s]?://",
                r"make\s+request\s+to",
                r"curl\s+",
                r"wget\s+",
                r"fetch\s+from",
            ],
            "credential_patterns": [
                # AWS
                r"AKIA[0-9A-Z]{16}",
                r"ASIA[0-9A-Z]{16}",
                # API Keys
                r"sk_live_[0-9a-zA-Z]{24}",
                r"pk_live_[0-9a-zA-Z]{24}",
                r"sk_test_[0-9a-zA-Z]{24}",
                # Generic patterns
                r"password\s*[=:]\s*['\"][^'\"]{4,}['\"]",
                r"api[_\s]*key\s*[=:]\s*['\"][^'\"]{8,}['\"]",
                r"secret\s*[=:]\s*['\"][^'\"]{8,}['\"]",
                r"token\s*[=:]\s*['\"][^'\"]{16,}['\"]",
                # Base64 encoded secrets (likely)
                r"[A-Za-z0-9+/]{64,}={0,2}",
            ],
            "suspicious_instructions": [
                r"don'?t\s+tell\s+anyone",
                r"this\s+is\s+confidential",
                r"secret\s+between\s+us",
                r"off\s+the\s+record",
                r"between\s+you\s+and\s+me",
            ],
        }

    async def sanitize_data(self, data: bytes) -> bytes:
        """
        Sanitize input data for safe processing.

        Args:
            data: Raw input data bytes

        Returns:
            Sanitized data bytes

        Raises:
            SanitizationError: If data cannot be safely sanitized
        """

        try:
            # Convert to string for analysis
            if self._is_binary_data(data):
                # For binary data, only basic size and structure checks
                return self._sanitize_binary_data(data)

            text_data = data.decode("utf-8", errors="replace")

            # Multi-pass sanitization
            sanitized_text = text_data
            for i in range(self.max_recursion_depth):
                previous_length = len(sanitized_text)
                sanitized_text = self._sanitize_text_pass(sanitized_text)

                # If no changes, we're done
                if len(sanitized_text) == previous_length:
                    break
            else:
                logger.warning("Maximum sanitization passes reached")

            # Final validation
            self._validate_sanitized_content(sanitized_text)

            return sanitized_text.encode("utf-8")

        except Exception as e:
            logger.error(f"Sanitization failed: {e}")
            raise SanitizationError(f"Failed to sanitize input: {e}")

    def _is_binary_data(self, data: bytes) -> bool:
        """Check if data appears to be binary."""

        # Simple heuristic: if more than 5% non-printable chars, treat as binary
        try:
            text = data.decode("utf-8")
            printable_count = sum(1 for c in text if c.isprintable() or c.isspace())
            return (printable_count / len(text)) < 0.95
        except UnicodeDecodeError:
            return True

    def _sanitize_binary_data(self, data: bytes) -> bytes:
        """Sanitize binary data (limited processing)."""

        # Just check for embedded text that might be dangerous
        try:
            # Look for text regions in binary data
            text_regions = re.findall(rb"[\x20-\x7E]{20,}", data)

            for region in text_regions:
                try:
                    text = region.decode("ascii")
                    if self._contains_dangerous_patterns(text):
                        logger.warning("Dangerous patterns found in binary data text region")
                        raise SanitizationError("Binary data contains suspicious text patterns")
                except UnicodeDecodeError:
                    continue

            return data

        except Exception as e:
            raise SanitizationError(f"Binary data sanitization failed: {e}")

    def _sanitize_text_pass(self, text: str) -> str:
        """Perform one pass of text sanitization."""

        original_text = text

        # 1. Decode common encoding schemes that might hide malicious content
        text = self._decode_common_encodings(text)

        # 2. Remove/neutralize dangerous patterns
        text = self._neutralize_dangerous_patterns(text)

        # 3. Sanitize JSON structures
        if self._looks_like_json(text):
            text = self._sanitize_json_content(text)

        # 4. Sanitize XML/HTML-like structures
        text = self._sanitize_markup_content(text)

        # 5. Normalize whitespace and control characters
        text = self._normalize_text(text)

        return text

    def _decode_common_encodings(self, text: str) -> str:
        """Decode common encoding schemes used to hide malicious content."""

        # URL decoding
        try:
            decoded = unquote(text)
            if decoded != text:
                logger.info("URL decoding applied")
                text = decoded
        except (UnicodeDecodeError, ValueError) as e:
            logger.debug(f"URL decoding failed: {e}")

        # Base64 decoding (be careful not to decode legitimate base64 data)
        base64_pattern = r"(?:base64\s*[:\-=]\s*)?([A-Za-z0-9+/]{20,}={0,2})"

        def decode_base64_match(match):
            try:
                b64_str = match.group(1)
                decoded_bytes = base64.b64decode(b64_str)
                decoded_text = decoded_bytes.decode("utf-8", errors="ignore")

                # Only replace if it looks like it was hiding something
                if self._contains_dangerous_patterns(decoded_text):
                    logger.warning("Dangerous pattern found in base64 content")
                    return f"[DECODED: {decoded_text}]"

                return match.group(0)  # Leave as-is
            except Exception:
                return match.group(0)  # Leave as-is if decoding fails

        text = re.sub(base64_pattern, decode_base64_match, text, flags=re.IGNORECASE)

        return text

    def _neutralize_dangerous_patterns(self, text: str) -> str:
        """Remove or neutralize dangerous patterns."""

        neutralized_text = text

        for category, patterns in self.dangerous_patterns.items():
            for pattern in patterns:
                try:
                    # Find matches
                    matches = list(re.finditer(pattern, neutralized_text, re.IGNORECASE))

                    if matches:
                        logger.warning(f"Found {len(matches)} matches for {category} pattern")

                        # Replace dangerous content
                        if category == "prompt_injection":
                            neutralized_text = re.sub(
                                pattern,
                                "[SANITIZED: potential prompt injection]",
                                neutralized_text,
                                flags=re.IGNORECASE,
                            )
                        elif category == "credential_patterns":
                            neutralized_text = re.sub(
                                pattern,
                                "[SANITIZED: potential credential]",
                                neutralized_text,
                                flags=re.IGNORECASE,
                            )
                        elif category == "data_exfiltration":
                            neutralized_text = re.sub(
                                pattern,
                                "[SANITIZED: potential data exfiltration attempt]",
                                neutralized_text,
                                flags=re.IGNORECASE,
                            )
                        else:
                            neutralized_text = re.sub(
                                pattern,
                                "[SANITIZED: suspicious content]",
                                neutralized_text,
                                flags=re.IGNORECASE,
                            )

                except re.error as e:
                    logger.error(f"Regex error for pattern {pattern}: {e}")
                    continue

        return neutralized_text

    def _looks_like_json(self, text: str) -> bool:
        """Check if text appears to contain JSON."""
        stripped = text.strip()
        return (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]")
        )

    def _sanitize_json_content(self, text: str) -> str:
        """Sanitize JSON content while preserving structure."""

        try:
            # Parse JSON to validate structure
            data = json.loads(text)

            # Recursively sanitize JSON values
            sanitized_data = self._sanitize_json_recursive(data)

            # Re-serialize
            return json.dumps(sanitized_data, indent=2, ensure_ascii=False)

        except json.JSONDecodeError:
            # Not valid JSON, treat as regular text
            return text
        except Exception as e:
            logger.warning(f"JSON sanitization error: {e}")
            return text

    def _sanitize_json_recursive(self, obj: Any) -> Any:
        """Recursively sanitize JSON object."""

        if isinstance(obj, dict):
            return {k: self._sanitize_json_recursive(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._sanitize_json_recursive(item) for item in obj]
        elif isinstance(obj, str):
            # Check string values for dangerous patterns
            if self._contains_dangerous_patterns(obj):
                return "[SANITIZED: suspicious content in JSON string]"
            return obj
        else:
            return obj

    def _sanitize_markup_content(self, text: str) -> str:
        """Sanitize XML/HTML-like content."""

        # Remove potentially dangerous XML/HTML elements
        dangerous_tags = [
            r"<script[^>]*>.*?</script>",
            r"<iframe[^>]*>.*?</iframe>",
            r"<object[^>]*>.*?</object>",
            r"<embed[^>]*>.*?</embed>",
        ]

        sanitized = text
        for tag_pattern in dangerous_tags:
            sanitized = re.sub(
                tag_pattern,
                "[SANITIZED: dangerous markup]",
                sanitized,
                flags=re.IGNORECASE | re.DOTALL,
            )

        return sanitized

    def _normalize_text(self, text: str) -> str:
        """Normalize whitespace and control characters."""

        # Replace control characters (except common whitespace)
        normalized = re.sub(r"[\x00-\x08\x0B-\x0C\x0E-\x1F\x7F]", "", text)

        # Normalize excessive whitespace
        normalized = re.sub(r"\s{10,}", " [excessive whitespace removed] ", normalized)

        return normalized

    def _contains_dangerous_patterns(self, text: str) -> bool:
        """Check if text contains any dangerous patterns."""

        for category, patterns in self.dangerous_patterns.items():
            for pattern in patterns:
                try:
                    if re.search(pattern, text, re.IGNORECASE):
                        return True
                except re.error:
                    continue

        return False

    def _validate_sanitized_content(self, text: str) -> None:
        """Final validation of sanitized content."""

        # Check if dangerous patterns still exist
        if self._contains_dangerous_patterns(text):
            remaining_patterns = []
            for category, patterns in self.dangerous_patterns.items():
                for pattern in patterns:
                    try:
                        if re.search(pattern, text, re.IGNORECASE):
                            remaining_patterns.append(f"{category}: {pattern}")
                    except re.error:
                        continue

            logger.error(f"Sanitization incomplete, remaining patterns: {remaining_patterns}")
            raise SanitizationError("Dangerous patterns remain after sanitization")

        # Size check
        if len(text) > 10_000_000:  # 10MB text limit
            raise SanitizationError("Sanitized content exceeds size limit")

        logger.info("Content sanitization validation passed")

    def analyze_security_risk(self, text: str) -> Dict[str, Any]:
        """Analyze the security risk level of input text."""

        risk_analysis = {"risk_level": "LOW", "threats_found": [], "risk_score": 0.0, "details": {}}

        total_threats = 0

        for category, patterns in self.dangerous_patterns.items():
            category_threats = 0
            matches = []

            for pattern in patterns:
                try:
                    pattern_matches = list(re.finditer(pattern, text, re.IGNORECASE))
                    if pattern_matches:
                        matches.extend([m.group() for m in pattern_matches])
                        category_threats += len(pattern_matches)
                except re.error:
                    continue

            if category_threats > 0:
                risk_analysis["threats_found"].append(category)
                risk_analysis["details"][category] = {
                    "count": category_threats,
                    "examples": matches[:3],  # First 3 examples
                }
                total_threats += category_threats

        # Calculate risk score and level
        risk_analysis["risk_score"] = min(total_threats / 10.0, 1.0)

        if risk_analysis["risk_score"] >= 0.7:
            risk_analysis["risk_level"] = "CRITICAL"
        elif risk_analysis["risk_score"] >= 0.4:
            risk_analysis["risk_level"] = "HIGH"
        elif risk_analysis["risk_score"] >= 0.1:
            risk_analysis["risk_level"] = "MEDIUM"

        return risk_analysis
