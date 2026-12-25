"""Module 2 (AST): Python AST-based SAST analyzer with inline suppression."""

from __future__ import annotations

import ast
from pathlib import Path

from ..http_client import SafeAsyncClient
from ..models import Finding, ScanContext, ScanResult, make_finding
from .base import BaseCheck

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}


class _PythonAstVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str, lines: list[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.findings: list[Finding] = []

    def _suppressed(self, lineno: int) -> bool:
        if 1 <= lineno <= len(self.lines):
            return "brahmastra: ignore" in self.lines[lineno - 1].lower()
        return False

    def _add(self, node: ast.AST, cid: str, title: str, std_key: str, desc: str) -> None:
        lineno = getattr(node, "lineno", 0)
        if self._suppressed(lineno):
            return
        self.findings.append(
            make_finding(
                check_id=cid,
                title=f"{title} in {self.rel_path}:{lineno}",
                module="Module 2",
                target=f"{self.rel_path}:{lineno}",
                standard_key=std_key,
                description=desc,
                evidence=self.lines[lineno - 1].strip()[:120] if 1 <= lineno <= len(self.lines) else "",
                remediation="Replace with a safe API or validate/parameterize inputs.",
            )
        )

    def visit_Call(self, node: ast.Call) -> None:
        name = ""
        if isinstance(node.func, ast.Name):
            name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            parent = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            name = f"{parent}.{node.func.attr}" if parent else node.func.attr

        if name in ("eval", "exec"):
            self._add(
                node, f"M2-AST-{name.upper()}", f"AST: dynamic `{name}()` call",
                "risky_code_pattern", f"Call to `{name}()` executes dynamic code.",
            )
        elif name in ("pickle.load", "pickle.loads"):
            self._add(
                node, "M2-AST-PICKLE", "AST: unsafe `pickle` deserialization",
                "risky_code_pattern", "Deserializing untrusted data with pickle enables arbitrary code execution.",
            )
        elif name in ("hashlib.md5", "hashlib.sha1"):
            self._add(
                node, "M2-AST-WEAKHASH", f"AST: weak hash `{name}()`",
                "weak_crypto", "MD5/SHA-1 are cryptographically weak for security-sensitive hashing.",
            )
        elif name.endswith(".execute") and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, ast.JoinedStr):
                self._add(
                    node, "M2-AST-SQLI-FSTR", "AST: f-string SQL query in `.execute()`",
                    "risky_code_pattern", "Interpolated f-string passed directly to DB `.execute()`.",
                )

        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self._add(
                    node, "M2-AST-SHELL", f"AST: `shell=True` in `{name}`",
                    "risky_code_pattern", "Passing `shell=True` risks OS command injection.",
                )
            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                self._add(
                    node, "M2-AST-TLS-VERIFY", f"AST: `verify=False` in `{name}`",
                    "tls_invalid", "TLS certificate verification is explicitly disabled.",
                )

        self.generic_visit(node)


class PythonAstSastCheck(BaseCheck):
    name = "python_ast_sast"
    module = "Module 2"
    requires_source = True
    order = 21

    async def run(
        self,
        ctx: ScanContext,
        client: SafeAsyncClient,
        result: ScanResult,
    ) -> list[Finding]:
        assert ctx.source_path is not None
        root = Path(ctx.source_path)
        if not root.exists():
            return []
        findings: list[Finding] = []
        from ..models import is_test_path, is_within_root
        from ..taint import MULTI_LANG_EXTS, analyze_multilang_taint, analyze_python_taint

        for path in root.rglob("*"):
            if not is_within_root(path, root) or not path.is_file():
                continue
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            rel_path = path.relative_to(root)
            if not ctx.include_tests and is_test_path(rel_path):
                continue
            ext = path.suffix.lower()
            if ext == ".py":
                try:
                    src = path.read_text(encoding="utf-8", errors="replace")
                    tree = ast.parse(src, filename=str(path))
                except (OSError, SyntaxError):
                    continue
                visitor = _PythonAstVisitor(str(rel_path), src.splitlines())
                visitor.visit(tree)
                findings.extend(visitor.findings)
                for tf in analyze_python_taint(src, str(rel_path)):
                    findings.append(
                        make_finding(
                            check_id=tf.check_id,
                            title=tf.title,
                            module="Module 2",
                            target=f"{tf.file}:{tf.line}",
                            standard_key="risky_code_pattern",
                            confidence="confirmed",
                            description=f"Taint flow traced from `{tf.source}` to `{tf.sink}` without a recognized sanitizer.",
                            evidence=tf.evidence,
                            remediation="Apply context-appropriate sanitization or parameterized APIs before passing untrusted data to this sink.",
                        )
                    )
            elif ext in MULTI_LANG_EXTS:
                try:
                    src = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                lang = ext.lstrip(".")
                for tf in analyze_multilang_taint(src, str(rel_path), lang):
                    findings.append(
                        make_finding(
                            check_id=tf.check_id,
                            title=tf.title,
                            module="Module 2",
                            target=f"{tf.file}:{tf.line}",
                            standard_key="risky_code_pattern",
                            confidence="potential",
                            description=f"Lexical taint flow ({lang}) traced from `{tf.source}` to `{tf.sink}` without a recognized sanitizer.",
                            evidence=tf.evidence,
                            remediation="Validate and encode untrusted inputs before passing them to dangerous sinks.",
                        )
                    )
        return findings
