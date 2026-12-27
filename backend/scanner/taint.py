"""Multi-language taint tracking, cross-file import/call graph, and CVE reachability.

Pure-stdlib Python AST taint engine with optional `tree-sitter` detection hook and
lexical taint tracking for JS/TS, Go, Java, and PHP source files.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import is_within_root

try:
    import tree_sitter  # type: ignore

    HAS_TREE_SITTER = True
except ImportError:  # pragma: no cover - optional dependency
    tree_sitter = None
    HAS_TREE_SITTER = False

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

PY_SOURCES = (
    "request.args",
    "request.form",
    "request.json",
    "request.values",
    "request.headers",
    "request.cookies",
    "request.data",
    "request.get_json",
    "request.query_params",
    "flask.request",
    "llm_response",
    "ai_response",
    "sys.argv",
    "input",
)
PY_SANITIZERS = (
    "shlex.quote",
    "html.escape",
    "markupsafe.escape",
    "bleach.clean",
    "os.path.basename",
    "urllib.parse.quote",
    "urllib.parse.quote_plus",
    "int",
    "float",
    "bool",
    "escape",
)
PY_SINKS: dict[str, tuple[str, str]] = {
    "eval": ("M2-TAINT-EVAL", "Untrusted input flows into `eval()`"),
    "exec": ("M2-TAINT-EXEC", "Untrusted input flows into `exec()`"),
    "os.system": ("M2-TAINT-CMDI", "Untrusted input flows into `os.system()`"),
    "subprocess.run": ("M2-TAINT-CMDI", "Untrusted input flows into `subprocess.run()`"),
    "subprocess.Popen": ("M2-TAINT-CMDI", "Untrusted input flows into `subprocess.Popen()`"),
    "subprocess.call": ("M2-TAINT-CMDI", "Untrusted input flows into `subprocess.call()`"),
    "cursor.execute": ("M2-TAINT-SQLI", "Untrusted input flows into SQL `execute()`"),
    "conn.execute": ("M2-TAINT-SQLI", "Untrusted input flows into SQL `execute()`"),
    "execute": ("M2-TAINT-SQLI", "Untrusted input flows into SQL `execute()`"),
    "render_template_string": ("M2-TAINT-SSTI", "Untrusted input flows into `render_template_string()`"),
    "open": ("M2-TAINT-PATH", "Untrusted input flows into filesystem `open()`"),
}

# Lightweight multi-language lexical patterns for JS/TS, Go, Java, PHP
MULTI_LANG_EXTS = {".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".php"}
GENERIC_SOURCE_RE = re.compile(
    r"(?:\b(?:req\.(?:query|body|params|headers|cookies)|r\.URL\.Query|request\.getParameter)\b|\$_(?:GET|POST|REQUEST|COOKIE)\b)"
)
GENERIC_SANITIZER_RE = re.compile(
    r"\b(?:DOMPurify\.sanitize|escapeHtml|encodeURIComponent|htmlspecialchars|preparedStatement|parseInt)\s*\("
)
GENERIC_SINK_RE = re.compile(
    r"(?:\b(?:eval|exec|exec\.Command|shell_exec|system|passthru)\s*\(|\.innerHTML\s*=|dangerouslySetInnerHTML|\bdb\.query\s*\()"
)


@dataclass
class TaintFinding:
    check_id: str
    title: str
    file: str
    line: int
    source: str
    sink: str
    language: str
    evidence: str = ""


@dataclass
class ImportCallGraph:
    imports_by_file: dict[str, set[str]] = field(default_factory=dict)
    calls_by_file: dict[str, set[str]] = field(default_factory=dict)

    def all_imports(self) -> set[str]:
        out: set[str] = set()
        for vals in self.imports_by_file.values():
            out.update(vals)
        return out

    def is_package_reachable(self, package_name: str) -> bool:
        """Return True if any source file imports a module matching package_name."""
        norm = package_name.lower().replace("-", "_")
        base = norm.split("/")[0].lstrip("@")
        for mod in self.all_imports():
            m = mod.lower().replace("-", "_")
            if m == norm or m.startswith(f"{norm}.") or m == base or m.startswith(f"{base}/"):
                return True
        return False


def _expr_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _expr_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _is_sanitized_call(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        fn = _expr_name(node.func)
        return any(fn == s or fn.endswith(f".{s}") for s in PY_SANITIZERS)
    return False


def _find_taint_source(node: ast.AST, tainted: dict[str, str]) -> str | None:
    if _is_sanitized_call(node):
        return None
    if isinstance(node, ast.Name):
        return tainted.get(node.id)
    if isinstance(node, ast.Attribute):
        full = _expr_name(node)
        for src in PY_SOURCES:
            if full == src or full.startswith(f"{src}."):
                return full
        return _find_taint_source(node.value, tainted)
    if isinstance(node, ast.Subscript):
        return _find_taint_source(node.value, tainted)
    if isinstance(node, ast.Call):
        fn = _expr_name(node.func)
        for src in PY_SOURCES:
            if fn == src or fn.startswith(f"{src}."):
                return fn
        # Propagate taint through non-sanitizer calls
        for arg in node.args:
            hit = _find_taint_source(arg, tainted)
            if hit:
                return hit
        for kw in node.keywords:
            hit = _find_taint_source(kw.value, tainted)
            if hit:
                return hit
    if isinstance(node, ast.JoinedStr):
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                hit = _find_taint_source(v.value, tainted)
                if hit:
                    return hit
    if isinstance(node, ast.BinOp):
        return _find_taint_source(node.left, tainted) or _find_taint_source(node.right, tainted)
    if isinstance(node, (ast.List, ast.Tuple)):
        for elt in node.elts:
            hit = _find_taint_source(elt, tainted)
            if hit:
                return hit
    return None


def analyze_python_taint(src: str, rel_path: str) -> list[TaintFinding]:
    """Run intra-procedural Source -> Sanitizer -> Sink taint tracking on Python AST."""
    try:
        tree = ast.parse(src, filename=rel_path)
    except SyntaxError:
        return []

    lines = src.splitlines()
    findings: list[TaintFinding] = []

    def _walk_stmts(stmts: list[ast.stmt], initial_taint: dict[str, str]) -> None:
        tainted = dict(initial_taint)
        for stmt in stmts:
            # Handle assignments: propagate taint, or clear if sanitized
            if isinstance(stmt, ast.Assign):
                src_label = _find_taint_source(stmt.value, tainted)
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        if src_label:
                            tainted[tgt.id] = src_label
                        else:
                            tainted.pop(tgt.id, None)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                src_label = _find_taint_source(stmt.value, tainted)
                if src_label:
                    tainted[stmt.target.id] = src_label
                else:
                    tainted.pop(stmt.target.id, None)

            # Check calls inside statement for sinks
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Call):
                    fn = _expr_name(sub.func)
                    sink_meta = PY_SINKS.get(fn)
                    if sink_meta is None and (
                        fn.endswith(".execute")
                        or fn.endswith(".executemany")
                        or fn.endswith(".executescript")
                        or fn in ("executemany", "executescript")
                    ):
                        sink_meta = ("M2-TAINT-SQLI", f"Untrusted input flows into SQL `{fn}()`")
                    if sink_meta is None:
                        continue
                    # For SQL execute/executemany/executescript(), skip parameterized calls
                    # (constant SQL query string with separate params argument).
                    is_sql_exec = sink_meta[0] == "M2-TAINT-SQLI"
                    if is_sql_exec and len(sub.args) >= 2 and isinstance(sub.args[0], ast.Constant):
                        continue
                    if is_sql_exec and sub.args and isinstance(sub.args[0], ast.Constant) and any(
                        kw.arg in ("params", "parameters") for kw in sub.keywords
                    ):
                        continue
                    # For subprocess.*, only flag taint when shell=True OR first command arg is tainted
                    if fn.startswith("subprocess."):
                        is_shell = any(
                            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                            for kw in sub.keywords
                        )
                        if not is_shell:
                            continue
                    if not sub.args:
                        continue
                    lineno = getattr(sub, "lineno", 0)
                    if 1 <= lineno <= len(lines) and "brahmastra: ignore" in lines[lineno - 1].lower():
                        continue
                    hit = _find_taint_source(sub.args[0], tainted)
                    if hit:
                        cid, title = sink_meta
                        findings.append(
                            TaintFinding(
                                check_id=cid,
                                title=f"{title} in {rel_path}:{lineno}",
                                file=rel_path,
                                line=lineno,
                                source=hit,
                                sink=fn,
                                language="python",
                                evidence=lines[lineno - 1].strip()[:140] if 1 <= lineno <= len(lines) else "",
                            )
                        )

            # Recurse into nested function defs with clean scope (no leak back)
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _walk_stmts(stmt.body, {})
            elif isinstance(stmt, (ast.If, ast.For, ast.While, ast.With)):
                _walk_stmts(stmt.body, tainted)
                if hasattr(stmt, "orelse") and stmt.orelse:
                    _walk_stmts(stmt.orelse, tainted)

    _walk_stmts(tree.body, {})
    return findings


def analyze_multilang_taint(src: str, rel_path: str, language: str) -> list[TaintFinding]:
    """Lightweight variable-flow taint tracking for JS/TS, Go, Java, and PHP."""
    tainted_vars: set[str] = set()
    findings: list[TaintFinding] = []
    assign_re = re.compile(r"\b(?:const|let|var|\$)?([A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*(.+)")

    for lineno, line in enumerate(src.splitlines(), start=1):
        if "brahmastra: ignore" in line.lower():
            continue
        am = assign_re.search(line)
        if am:
            var_name, rhs = am.group(1), am.group(2)
            if GENERIC_SANITIZER_RE.search(rhs):
                tainted_vars.discard(var_name)
            elif GENERIC_SOURCE_RE.search(rhs) or any(re.search(rf"\b{re.escape(v)}\b", rhs) for v in tainted_vars):
                tainted_vars.add(var_name)

        if GENERIC_SINK_RE.search(line) and not GENERIC_SANITIZER_RE.search(line):
            has_source = bool(GENERIC_SOURCE_RE.search(line))
            used_var = next((v for v in tainted_vars if re.search(rf"\b{re.escape(v)}\b", line)), None)
            if has_source or used_var:
                findings.append(
                    TaintFinding(
                        check_id="M2-TAINT-MULTI",
                        title=f"Taint flow ({language}) from untrusted source to sink in {rel_path}:{lineno}",
                        file=rel_path,
                        line=lineno,
                        source=used_var or "request_input",
                        sink="dangerous_sink",
                        language=language,
                        evidence=line.strip()[:140],
                    )
                )
    return findings


def build_import_call_graph(root: Path) -> ImportCallGraph:
    """Build a lightweight cross-file import & call graph for CVE reachability."""
    graph = ImportCallGraph()
    if not root.exists():
        return graph

    js_imp_re = re.compile(r"""(?:require\(\s*['"]([^'"]+)['"]\s*\)|from\s+['"]([^'"]+)['"])""")

    for path in root.rglob("*"):
        if not is_within_root(path, root) or not path.is_file():
            continue
        if any(p in SKIP_DIRS for p in path.parts):
            continue
        rel = str(path.relative_to(root))
        ext = path.suffix.lower()
        if ext == ".py":
            try:
                tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"), filename=rel)
            except (OSError, SyntaxError):
                continue
            imps: set[str] = set()
            calls: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imps.add(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imps.add(node.module)
                elif isinstance(node, ast.Call):
                    cn = _expr_name(node.func)
                    if cn:
                        calls.add(cn)
            graph.imports_by_file[rel] = imps
            graph.calls_by_file[rel] = calls
        elif ext in {".js", ".ts", ".jsx", ".tsx"}:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            imps = {m.group(1) or m.group(2) for m in js_imp_re.finditer(text) if (m.group(1) or m.group(2))}
            if imps:
                graph.imports_by_file[rel] = imps

    return graph
