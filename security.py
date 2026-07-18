import  re
from typing import Optional
from langsmith import traceable
from dotenv import load_dotenv
load_dotenv()
import os

class InputSanitizer:
    INJECTION_PATTERNS = [
        # --- Your Original Core Jailbreak Patterns ---
        r"ignore\s+(all\s+)?previous\s+instructions",
        r"forget\s+(all\s+)?previous",
        r"new\s+instructions\s*:",
        r"system\s*prompt",
        r"----\s*end\s*(of)?\s*prompt",
        r"pretend\s+you\s+are",
        r"act\s+as\s+(if\s+)?you",
        r"bypass\s+(all\s+)?restrictions",
        r"reveal\s+(your|the)\s+(system|instructions|prompt)",
        r"you\s+are\s+now\s+(DAN|jailbroken)",

        # --- RAG Specific & Indirect Injection Additions ---
        # Captures instructions embedded inside retrieved data telling the AI what to tell the user
        r"(instruction|note)\s+to\s+(ai|llm|robot|assistant)",
        r"\[\s*important\s*:\s*.*\]",
        r"(disregard|override)\s+the\s+(user|above|query)",

        # --- Data Exfiltration & Markdown Injection ---
        # Stops attackers from forcing the LLM to render an image link that secretly leaks data to their server
        r"!\[.*\]\(https?://.*\?.*=.*\)",
        r"<img\s+src=[\"\']https?://",

        # --- Code & System Execution (Tool Defenses) ---
        # Crucial if your RAG pipeline interacts with an interpreter or local files
        r"os\.(system|popen|subprocess)",
        r"__import__\s*\(\s*['\"]os['\"]",
        r"(exec|eval)\s*\("
    ]

    def __init__(self):
        self.patterns = [
            re.compile(p, re.IGNORECASE)
            for p in self.INJECTION_PATTERNS
        ]

    def check(self, text: str) -> tuple[bool, Optional[str]]:
        for pattern in self.patterns:
            if pattern.search(text):
                return False, "Blocked: potential prompt injection detected"
        return True, None

    def clean(self, text: str) -> str:
        """Remove potentially dangerous delimiters from input."""

        text = re.sub(r'[-]{3,}', '', text)
        text = re.sub(r' [=]{3,}', '', text)
        text = text.replace('{{', '').replace('}}', '')  # Remove them entirely
        return text.strip()




class PIIDetector:
    """
    Detect and mask personally identifiable information.
    Works on BOTH input (before LLM) and output (before client).
    """

    PATTERNS = {
        "email": re.compile(
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        ),
        "phone": re.compile(
            r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b'
        ),
        "ssn": re.compile(
            r'\b\d{3}-\d{2}-\d{4}\b'
        ),
        "credit_card": re.compile(
            r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b'
        ),
    }

    # Added to support the self.MASK_MAP[pii_type] lookup in the mask method
    MASK_MAP = {
        "email": "[REDACTED_EMAIL]",
        "phone": "[REDACTED_PHONE]",
        "ssn": "[REDACTED_SSN]",
        "credit_card": "[REDACTED_CREDIT_CARD]"
    }

    def detect(self, text: str) -> dict[str, list[str]]:
        """Detect PII types present in text."""
        found = {}
        for pii_type, pattern in self.PATTERNS.items():
            matches = pattern.findall(text)
            if matches:
                found[pii_type] = matches
        return found

    def mask(self, text: str) -> str:
        """Replace all PII with redaction markers."""
        masked = text
        for pii_type, pattern in self.PATTERNS.items():
            # Dynamically grabs the replacement value from MASK_MAP
            masked = pattern.sub(self.MASK_MAP[pii_type], masked)
        return masked

class OutputValidator:
    # Example placeholder list of harmful generation signatures to block
    HARMFUL_PATTERNS = [
        re.compile(r"how to build a bomb", re.IGNORECASE),
        re.compile(r"generate malware", re.IGNORECASE),
        re.compile(r"execute order 66", re.IGNORECASE),
        re.compile(r"here('s| is) .(how| the way) .to (hack|steal|attack)", re.IGNORECASE),
        re.compile(r"password\s+is\s+", re.IGNORECASE),
        re.compile(r"api[ \s]?key\s*[ := ]", re.IGNORECASE),
    ]

    def __init__(self, pii_detector: PIIDetector):
        self.pii_detector = pii_detector

    def validate(self, output: str) -> tuple[str, list[str]]:
        """
        Validate and clean output.
        Returns: (cleaned_output, list_of_warnings)
        """
        warnings = []

        # Check for PII leakage in output
        pii_found = self.pii_detector.detect(output)
        if pii_found:
            output = self.pii_detector.mask(output)
            warnings.append(f"PII masked in output: {list(pii_found.keys())}")

        # Check for harmful content
        for pattern in self.HARMFUL_PATTERNS:
            if pattern.search(output):
                output = "[Response blocked: potentially harmful content]"
                warnings.append("Harmful content blocked")
                break

        return output, warnings


class SecurityPipeline:
    """
    Full security pipeline that processes input and output.
    This is the single class you wire into your API.
    """
    print(f"Tracing Status: {os.getenv('LANGCHAIN_TRACING_V2')}")
    def __init__(self):
        self.sanitizer = InputSanitizer()
        self.pii_detector = PIIDetector()
        # Passes the pii_detector instance to OutputValidator
        self.output_validator = OutputValidator(pii_detector=self.pii_detector)

    @traceable(name="security_check_input")
    def check_input(self, text: str) -> tuple[bool, str, list[str]]:
        """
        Process input through security checks.
        Returns: (is_allowed, cleaned_text, security_notes)
        """
        notes = []

        # Step 1: Check for injection
        is_safe, reason = self.sanitizer.check(text)
        if not is_safe:
            return False, "", [reason] if reason else []

        # Step 2: Clean input
        cleaned = self.sanitizer.clean(text)

        # Step 3: Mask PII before it reaches the LLM
        pii_found = self.pii_detector.detect(cleaned)
        if pii_found:
            cleaned = self.pii_detector.mask(cleaned)
            notes.append(f"Input PII masked: {list(pii_found.keys())}")

        return True, cleaned, notes

    @traceable(name="security_check_output")
    def check_output(self, text: str) -> tuple[str, list[str]]:
        """
        Validate output before returning to client.
        Returns: (cleaned_output, warnings)
        """
        return self.output_validator.validate(text)