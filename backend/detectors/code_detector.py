"""
PromptShield Layer 4: Python AST Code Security Analyzer
Inspects Python code snippets for hardcoded secrets in assignments and function calls.
Gracefully handles syntax errors.
"""

import ast
import re
import textwrap
from typing import List, Dict, Any, Tuple
from backend.detectors.regex_detector import DetectionFinding

SECRET_KEYWORD_PATTERNS = [
    "api_key", "apikey", "secret", "token", "password", "passwd",
    "auth_token", "private_key", "db_password", "database_url",
    "aws_secret", "client_secret", "access_key", "secret_key"
]


class CodeASTAnalyzer:
    """Extracts and parses code snippets using Python's ast module."""

    def __init__(self):
        self.secret_keywords = SECRET_KEYWORD_PATTERNS

    def _extract_code_candidates(self, text: str) -> List[Tuple[str, int]]:
        """Extracts markdown code fences and candidate code strings with base offsets."""
        candidates: List[Tuple[str, int]] = []

        # 1. Triple-backtick fenced blocks
        block_regex = re.compile(r"```(?:python|py)?\s*\n?(.*?)\n?\s*```", re.DOTALL)
        for match in block_regex.finditer(text):
            raw_snippet = match.group(1)
            candidates.append((textwrap.dedent(raw_snippet), match.start(1)))

        # 2. If no fenced blocks found, or as fallback, test the raw dedented text
        if not candidates:
            candidates.append((textwrap.dedent(text), 0))

        return candidates

    def _is_secret_name(self, name: str) -> bool:
        """Checks if variable or parameter name indicates a secret."""
        name_lower = name.lower()
        return any(kw in name_lower for kw in self.secret_keywords)

    def scan(self, text: str) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        if not text:
            return findings

        candidates = self._extract_code_candidates(text)

        for code_snippet, base_offset in candidates:
            try:
                tree = ast.parse(code_snippet)
            except (SyntaxError, ValueError, MemoryError):
                # Gracefully handle syntax errors
                continue

            for node in ast.walk(tree):
                # 1. Variable assignments (e.g. api_key = "...", password = "...")
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        target_name = ""
                        if isinstance(target, ast.Name):
                            target_name = target.id
                        elif isinstance(target, ast.Attribute):
                            target_name = target.attr

                        if self._is_secret_name(target_name):
                            val_str = None
                            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                                val_str = node.value.value

                            if val_str and len(val_str.strip()) >= 3:
                                match_idx = text.find(val_str)
                                if match_idx != -1:
                                    findings.append(
                                        DetectionFinding(
                                            type="API_KEY" if "key" in target_name.lower() or "token" in target_name.lower() else "PASSWORD",
                                            text=val_str,
                                            start=match_idx,
                                            end=match_idx + len(val_str),
                                            source="code",
                                            confidence=0.95,
                                            metadata={"variable": target_name}
                                        )
                                    )

                # 2. Function calls (e.g. Client(password="..."), connect(api_key="..."))
                elif isinstance(node, ast.Call):
                    # Inspect keyword arguments (kwargs)
                    for kw in node.keywords:
                        if kw.arg and self._is_secret_name(kw.arg):
                            val_str = None
                            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                val_str = kw.value.value

                            if val_str and len(val_str.strip()) >= 3:
                                match_idx = text.find(val_str)
                                if match_idx != -1:
                                    findings.append(
                                        DetectionFinding(
                                            type="API_KEY" if "key" in kw.arg.lower() or "token" in kw.arg.lower() else "PASSWORD",
                                            text=val_str,
                                            start=match_idx,
                                            end=match_idx + len(val_str),
                                            source="code",
                                            confidence=0.95,
                                            metadata={"keyword_arg": kw.arg}
                                        )
                                    )

                    # Inspect positional args if function name suggests credentials/login
                    func_name = ""
                    if isinstance(node.func, ast.Name):
                        func_name = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        func_name = node.func.attr

                    if any(auth_fn in func_name.lower() for auth_fn in ["login", "auth", "connect", "credential", "client"]):
                        for arg in node.args:
                            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                                val_str = arg.value
                                if len(val_str) >= 6 and not any(f.text == val_str for f in findings):
                                    match_idx = text.find(val_str)
                                    if match_idx != -1:
                                        findings.append(
                                            DetectionFinding(
                                                type="PASSWORD",
                                                text=val_str,
                                                start=match_idx,
                                                end=match_idx + len(val_str),
                                                source="code",
                                                confidence=0.90,
                                                metadata={"function": func_name}
                                            )
                                        )

        return findings
