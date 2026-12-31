"""OSS hygiene checks: zero personal leaks, zero device-injector code, zero runtime deps."""

from __future__ import annotations

import ast
import re
import sys
import urllib.parse
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent

_TEXT_EXTENSIONS = frozenset(
    {".py", ".md", ".toml", ".txt", ".json", ".yml", ".yaml", ".ini", ".cfg", ".sh"}
)
_EXACT_FILENAMES = frozenset({"LICENSE", ".gitignore"})

_ALLOWED_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net", "localhost"})
_ALLOWED_URL_HOSTS = frozenset(
    {
        "127.0.0.1",
        "::1",
        "localhost",
        "example.com",
        "form.example.com",
        "hooks.example.com",
        "api.example.com",
        "evil.example.com",
        "attacker.example.com",
        "challenges.cloudflare.com",
        "developers.cloudflare.com",
        "dash.cloudflare.com",
        "github.com",
        "opensource.org",
    }
)
_ALLOWED_SLACK_PLACEHOLDERS = frozenset({"U0EXAMPLE1", "C0EXAMPLE1"})

# Constructed dynamically so this hygiene test never introduces banned tokens literally.
_DISALLOWED_AUTOMATION_PATTERNS = (
    re.compile(r"\b" + "a" + "db" + r"\b", re.IGNORECASE),
    re.compile("and" + "roid" + "[-_ ]debug[-_ ]bridge", re.IGNORECASE),
    re.compile("key" + "stroke", re.IGNORECASE),
    re.compile("scr" + "cpy", re.IGNORECASE),
    re.compile("xdo" + "tool", re.IGNORECASE),
    re.compile("ydo" + "tool", re.IGNORECASE),
    re.compile("droid" + "cdp", re.IGNORECASE),
    re.compile("ui" + "automator", re.IGNORECASE),
    re.compile("u" + "input", re.IGNORECASE),
    re.compile(r"\bin" + r"put\s+te" + r"xt\b", re.IGNORECASE),
)

_PERSONAL_PATH_RE = re.compile(
    r"(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_URL_RE = re.compile(
    r"https?://(?:[A-Za-z0-9._-]+(?::[^@\s\"'<>`]+)?@)?(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::\d+)?"
)
_TAILSCALE_IP_RE = re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")
_RFC1918_IP_RE = re.compile(
    r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
_SLACK_ID_RE = re.compile(r"\b[CDGU][0-9A-Z]{8,11}\b")
_SECRET_PATTERNS = (
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b0x4AAA[A-Za-z0-9_-]{12,}\b"),
)


def _iter_repo_files() -> list[Path]:
    files: list[Path] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(REPO_ROOT).parts
        if any(
            part in {".git", "__pycache__", ".pytest_cache", "build", "dist"}
            or part.endswith(".egg-info")
            for part in rel_parts
        ):
            continue
        if path.suffix in _TEXT_EXTENSIONS or path.name in _EXACT_FILENAMES:
            files.append(path)
    return files


def test_no_personal_leaks_or_secrets() -> None:
    violations: list[str] = []
    for path in _iter_repo_files():
        rel = str(path.relative_to(REPO_ROOT))
        text = path.read_text(encoding="utf-8", errors="replace")

        for match in _PERSONAL_PATH_RE.finditer(text):
            violations.append(f"{rel}: personal path {match.group(0)!r}")

        for match in _EMAIL_RE.finditer(text):
            domain = match.group(1).lower()
            if domain not in _ALLOWED_EMAIL_DOMAINS:
                violations.append(f"{rel}: non-example email {match.group(0)!r}")

        for match in _URL_RE.finditer(text):
            raw_url = match.group(0).rstrip(".,;:")
            parsed = urllib.parse.urlparse(raw_url)
            host = (parsed.hostname or "").lower()
            if host and host not in _ALLOWED_URL_HOSTS:
                violations.append(f"{rel}: non-allowlisted URL host {host!r}")

        for match in _TAILSCALE_IP_RE.finditer(text):
            violations.append(f"{rel}: Tailscale/CGNAT IP {match.group(0)!r}")

        for match in _RFC1918_IP_RE.finditer(text):
            violations.append(f"{rel}: private RFC1918 IP {match.group(0)!r}")

        for match in _SLACK_ID_RE.finditer(text):
            token = match.group(0)
            if token not in _ALLOWED_SLACK_PLACEHOLDERS and any(ch.isdigit() for ch in token):
                violations.append(f"{rel}: possible Slack ID {token!r}")

        for pat in _SECRET_PATTERNS:
            for match in pat.finditer(text):
                violations.append(f"{rel}: secret-like token {match.group(0)[:12]!r}...")

    assert not violations, "OSS hygiene violations found:\n" + "\n".join(violations)


def test_zero_device_input_injector_code() -> None:
    violations: list[str] = []
    for path in _iter_repo_files():
        rel = str(path.relative_to(REPO_ROOT))
        text = path.read_text(encoding="utf-8", errors="replace")
        for pat in _DISALLOWED_AUTOMATION_PATTERNS:
            match = pat.search(text)
            if match:
                violations.append(f"{rel}: disallowed automation token {match.group(0)!r}")
    assert not violations, "Disallowed automation/injector references found:\n" + "\n".join(
        violations
    )


def _parse_pyproject_dependencies(text: str) -> list[str]:
    if tomllib is not None:
        pyproject = tomllib.loads(text)
        return list(pyproject.get("project", {}).get("dependencies", []))
    # Stdlib fallback for Python 3.10 without tomli installed.
    in_project = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_project = stripped == "[project]"
            continue
        if in_project and stripped.startswith("dependencies"):
            _, rhs = stripped.split("=", 1)
            parsed = ast.literal_eval(rhs.strip())
            assert isinstance(parsed, list)
            return list(parsed)
    raise AssertionError("[project].dependencies not found in pyproject.toml")


def test_zero_external_runtime_dependencies() -> None:
    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    deps = _parse_pyproject_dependencies(pyproject_text)
    assert deps == [], f"Expected zero runtime dependencies, found {deps}"

    stdlib = sys.stdlib_module_names
    pkg_dir = REPO_ROOT / "secure_forms"
    non_stdlib: list[str] = []
    for py_file in sorted(pkg_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top not in stdlib and top != "secure_forms":
                        non_stdlib.append(f"{py_file.name}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top = node.module.split(".", 1)[0]
                    if top not in stdlib and top != "secure_forms":
                        non_stdlib.append(f"{py_file.name}: from {node.module}")
    assert not non_stdlib, "Non-stdlib runtime imports detected:\n" + "\n".join(non_stdlib)
