"""
PromptShield Layer 4: Source Code & Credential Detection using Python AST
Inspects code snippets in prompts using Python's Abstract Syntax Tree (AST).
Detects hardcoded secrets, database credentials, API keys, and proprietary code structures.
"""

import ast
import re
from typing import List, Dict, Any
from backend.app.core.regex_detector import DetectionFinding
from backend.app.config import config


class CodeASTAnalyzer:
    """Parses and inspects code blocks for sensitive credentials and proprietary code."""

    def __init__(self):
        self.secret_keywords = set(k.lower() for k in config.code_secret_patterns)
        
        # Regex to detect code blocks (markdown ``` or indentation or code markers)
        self.code_block_regex = re.compile(
            r"```(?:python)?\s*([\s\S]*?)```|"
            r"(?:def\s+[a-zA-Z_]\w*\s*\(|class\s+[a-zA-Z_]\w*|import\s+[a-zA-Z_]|from\s+[a-zA-Z_].*import)"
            r"[\s\S]*",
            re.MULTILINE
        )
        
        # Connection string patterns
        self.conn_string_regex = re.compile(
            r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s\"'>]+\b",
            re.IGNORECASE
        )

    def _extract_code_candidate(self, text: str) -> List[tuple[str, int]]:
        """Extracts candidate code blocks along with their starting character offset."""
        candidates = []
        # Check for markdown code fences
        fence_matches = list(re.finditer(r"```(?:python)?\s*([\s\S]*?)```", text))
        if fence_matches:
            for m in fence_matches:
                candidates.append((m.group(1), m.start(1)))
            return candidates

        # Check if the entire text or a substantial portion resembles Python
        lines = text.strip().split("\n")
        code_like_lines = sum(
            1 for line in lines
            if re.match(r"^\s*(?:def|class|import|from|return|if|for|while|try|except|with|[a-zA-Z_]\w*\s*=)\b", line)
        )
        if code_like_lines >= 1 and (code_like_lines / max(len(lines), 1) >= 0.3 or "def " in text or "class " in text):
            candidates.append((text, 0))

        return candidates

    def scan(self, text: str) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        if not text:
            return findings

        # 1. Regex scan for database connection strings inside code or plain text
        for match in self.conn_string_regex.finditer(text):
            findings.append(
                DetectionFinding(
                    entity_type="DATABASE_URI",
                    matched_text=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    risk_score=0.90,
                    detector="code_ast_regex",
                    metadata={"category": "connection_string"}
                )
            )

        # 2. Extract code candidates and parse with Python AST
        candidates = self._extract_code_candidate(text)
        for code_snippet, base_offset in candidates:
            try:
                tree = ast.parse(code_snippet)
            except SyntaxError:
                # Not valid standalone Python code; skip AST tree walk
                continue

            # AST Visitor to find sensitive assignments and variables
            for node in ast.walk(tree):
                # Inspect variable assignments (e.g., API_KEY = "sk-..." or db_password = "...")
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        target_name = ""
                        if isinstance(target, ast.Name):
                            target_name = target.id
                        elif isinstance(target, ast.Attribute):
                            target_name = target.attr

                        target_lower = target_name.lower()
                        # Check if target variable name matches sensitive keywords
                        is_sensitive_var = any(kw in target_lower for kw in self.secret_keywords)

                        if is_sensitive_var:
                            # Check assigned value (string literal)
                            val_str = None
                            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                                val_str = node.value.value
                            
                            if val_str and len(val_str.strip()) > 3:
                                # Find location in original text
                                match_idx = text.find(val_str, base_offset)
                                if match_idx != -1:
                                    findings.append(
                                        DetectionFinding(
                                            entity_type="SOURCE_CODE_SECRET",
                                            matched_text=val_str,
                                            start=match_idx,
                                            end=match_idx + len(val_str),
                                            risk_score=0.95,
                                            detector="python_ast",
                                            metadata={
                                                "variable_name": target_name,
                                                "line_number": getattr(node, "lineno", None)
                                            }
                                        )
                                    )

                # Check if block contains proprietary source code definitions
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                    name = node.name
                    # Only add once if not already flagged
                    if not any(f.entity_type == "SOURCE_CODE_LOGIC" for f in findings):
                        findings.append(
                            DetectionFinding(
                                entity_type="SOURCE_CODE_LOGIC",
                                matched_text=f"def/class {name}",
                                start=base_offset,
                                end=base_offset + len(code_snippet),
                                risk_score=0.60,
                                detector="python_ast",
                                metadata={"construct": type(node).__name__, "name": name}
                            )
                        )

        return findings
