#!/usr/bin/env python3
"""Supply-chain guard for pull requests.

Scans only what a pull request adds (files and added lines against the base
branch) for the shapes malicious contributions usually take, and fails CI on
them:

* binaries, archives, pickles, compiled code, symlinks and Python start-up
  hooks (``sitecustomize.py``, ``*.pth``, ``setup.py``);
* obfuscated execution (``exec``/``eval`` of decoded data, ``marshal.loads``,
  ``__import__("base64")``) and long encoded blobs;
* piping a download into a shell or interpreter;
* invisible Unicode that makes code read differently from how it runs
  ("Trojan Source": bidi controls and zero-width characters);
* workflow changes that hand secrets or a write token to fork code
  (``pull_request_target``, ``workflow_run``) or interpolate attacker-controlled
  text into a ``run:`` step.

Changes to sensitive paths (CI, packaging, Dockerfiles, the executor and auth)
and risky-but-legitimate calls are reported as warnings for the reviewer.

It is a tripwire, not a proof of safety: a careful reviewer still reads every
diff. Run locally with ``python scripts/pr_guard.py --base origin/main``.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

BLOCKED_EXTENSIONS = {
    ".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".pyc", ".pyo", ".pyd",
    ".whl", ".egg", ".jar", ".class", ".pkl", ".pickle", ".joblib", ".npy", ".npz",
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".deb", ".rpm",
    ".apk", ".msi", ".dmg", ".iso", ".img", ".wasm",
}
# Binary files that are fine to add (documentation images and fonts).
ALLOWED_BINARY_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".woff", ".woff2"}
INSTALL_HOOKS = {"setup.py", "sitecustomize.py", "usercustomize.py"}

# The guard and its tests necessarily contain every pattern below.
SELF_FILES = {"scripts/pr_guard.py", "tests/test_pr_guard.py"}
# Files whose job is to hold attack signatures as data (detection rules and their
# tests). String-shaped rules only warn there, as they do on a tests/ line that
# does not itself start a process; execution rules block everywhere.
SIGNATURE_DATA_FILES = {
    "collectors/threat_detector.py",
    "tests/test_threat_detection.py",
    "services/pii_scrubber.py",
    "tests/test_pii_scrubber.py",
    "agent/prompts.py",
    "tools/code_review.py",
    "tools/executor.py",
    "tools/safety.py",
}
# Prose: commands in documentation are shown, not run.
DOC_EXTENSIONS = {".md", ".rst", ".txt"}
SENSITIVE_PREFIXES = (
    ".github/", "docker/", "scripts/", "middleware/Dockerfile", "middleware/requirements",
    "pyproject.toml", "requirements", ".gitleaks.toml", ".trivyignore.yaml",
    "tools/executor.py", "tools/safety.py", "tools/ssh_utils.py", "tools/containment.py",
    "api/api_auth.py", "api/webhook_auth.py", "services/approval_store.py",
    "services/org_config.py", "tests/test_pr_guard.py", "tests/conftest.py",
)
CODE_EXTENSIONS = {
    ".py", ".sh", ".bash", ".zsh", ".ps1", ".js", ".mjs", ".cjs", ".ts", ".yml", ".yaml",
    ".toml", ".cfg", ".ini", ".json", ".tf",
}

_DECODERS = r"(b64decode|b32decode|b85decode|a85decode|decodebytes|decompress|unhexlify|fromhex|marshal\.loads|codecs\.decode)"

# (rule id, regex, message, string_shaped) – string-shaped rules only warn in SIGNATURE_DATA_FILES.
BLOCKING_LINE_RULES: List[Tuple[str, "re.Pattern[str]", str, bool]] = [
    ("obfuscated-exec", re.compile(r"\b(exec|eval)\s*\(.*" + _DECODERS), "exec/eval of decoded data", False),
    ("obfuscated-exec", re.compile(r"\b(exec|eval)\s*\(\s*(compile\s*\()?\s*(base64|zlib|marshal|bz2|lzma|codecs|binascii)\."),
     "exec/eval of decoded data", False),
    ("marshal-loads", re.compile(r"\bmarshal\.loads\s*\("), "marshal.loads runs hidden bytecode", False),
    ("dynamic-import", re.compile(r"__import__\(\s*['\"](base64|zlib|marshal|codecs|socket|subprocess|ctypes|pty)['\"]\s*\)"),
     "__import__ of an obfuscation, network or process module", False),
    ("pipe-to-shell", re.compile(r"\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"),
     "download piped into a shell", True),
    ("pipe-to-shell", re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?python[0-9.]*\b(?!\s+-m\s+json\.tool)"),
     "download piped into python", True),
    ("pipe-to-shell", re.compile(r"\b(iex|Invoke-Expression)\b.*\b(DownloadString|iwr|Invoke-WebRequest)\b", re.I),
     "download executed by PowerShell", True),
]
ENCODED_BLOB = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")
INVISIBLE_UNICODE = re.compile("[\u202a-\u202e\u2066-\u2069\u200b-\u200d\u2060\ufeff]")
WORKFLOW_TRIGGERS = re.compile(r"^\s*(pull_request_target|workflow_run)\s*:")
WORKFLOW_INJECTION = re.compile(
    r"\$\{\{\s*(github\.event\.(pull_request|issue|comment|review|review_comment|head_commit|commits|discussion)"
    r"[^}]*\.(title|body|head\.ref|head\.label|message|name|email)|github\.head_ref)\s*\}\}"
)
WARNING_LINE_RULES: List[Tuple[str, "re.Pattern[str]", str]] = [
    ("shell-true", re.compile(r"shell\s*=\s*True"), "subprocess with shell=True"),
    ("os-system", re.compile(r"\bos\.(system|popen)\s*\("), "os.system/os.popen"),
    ("pickle", re.compile(r"\b(pickle|dill|cloudpickle|joblib)\.loads?\s*\("), "unpickling runs arbitrary code"),
    ("yaml-load", re.compile(r"\byaml\.load\s*\((?!.*SafeLoader)"), "yaml.load without SafeLoader"),
    ("ctypes", re.compile(r"\bimport ctypes\b|\bfrom ctypes\b"), "ctypes (native code)"),
    ("chmod-777", re.compile(r"chmod\s+(-R\s+)?777|0o777"), "world-writable permissions"),
]
# A test line that actually starts a process, as opposed to holding an attack string as data.
EXECUTES = re.compile(r"\b(subprocess\.|os\.(system|popen|exec\w*|spawn\w*)\s*\(|Popen\s*\(|pty\.spawn|asyncio\.create_subprocess)")
TEST_NETWORK = re.compile(r"\b(requests\.(get|post|put|delete|request)|httpx\.(get|post|Client|AsyncClient)|urllib\.request|socket\.(socket|create_connection)|aiohttp\.ClientSession)\b")


@dataclass
class Finding:
    level: str  # "error" or "warning"
    path: str
    line: Optional[int]
    rule: str
    message: str

    def annotation(self) -> str:
        location = f"file={self.path}" + (f",line={self.line}" if self.line else "")
        return f"::{self.level} {location},title=PR Guard ({self.rule})::{self.message}"


def _git(*args: str) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def _ext(path: str) -> str:
    name = path.rsplit("/", 1)[-1].lower()
    if name == "dockerfile" or name.startswith("dockerfile."):
        return ".dockerfile"
    return os.path.splitext(name)[1]


def _is_comment(ext: str, text: str) -> bool:
    """A whole-line comment is text, not code (a usage example cannot run)."""
    stripped = text.lstrip()
    if ext in {".py", ".sh", ".bash", ".zsh", ".ps1", ".yml", ".yaml", ".toml", ".cfg", ".ini", ".tf", ".dockerfile"}:
        return stripped.startswith("#") and not stripped.startswith("#!")
    if ext in {".js", ".mjs", ".cjs", ".ts"}:
        return stripped.startswith("//")
    return False


def changed_files(base: str) -> List[Tuple[str, str, str]]:
    """(status, new mode, path) for added/modified/type-changed files."""
    out = _git("diff", "--raw", "--no-renames", "--diff-filter=AMT", "-z", base)
    parts = out.decode("utf-8", "surrogateescape").split("\0")
    files = []
    for meta, path in zip(parts[0::2], parts[1::2]):
        if not meta.startswith(":"):
            continue
        fields = meta[1:].split()
        files.append((fields[4], fields[1], path))
    return files


def binary_files(base: str) -> set:
    out = _git("diff", "--numstat", "--no-renames", "--diff-filter=AMT", "-z", base)
    found = set()
    for record in out.decode("utf-8", "surrogateescape").split("\0"):
        fields = record.split("\t")
        if len(fields) == 3 and fields[0] == "-" and fields[1] == "-":
            found.add(fields[2])
    return found


def added_lines(base: str) -> Iterable[Tuple[str, int, str]]:
    out = _git("diff", "--no-color", "--no-ext-diff", "--no-renames", "-U0", "--diff-filter=AMT", base)
    path, line_no = None, 0
    for raw in out.decode("utf-8", "replace").splitlines():
        if raw.startswith("+++ "):
            path = raw[6:] if raw.startswith("+++ b/") else None
        elif raw.startswith("@@"):
            match = re.search(r"\+(\d+)", raw)
            line_no = int(match.group(1)) if match else 0
        elif raw.startswith("+") and path is not None:
            yield path, line_no, raw[1:]
            line_no += 1


def scan(base: str, head: str = "HEAD") -> List[Finding]:
    base = f"{base}...{head}"
    findings: List[Finding] = []
    binaries = binary_files(base)

    for status, mode, path in changed_files(base):
        name = path.rsplit("/", 1)[-1]
        ext = _ext(path)
        if mode == "120000":
            findings.append(Finding("error", path, None, "symlink", "symlinks are not accepted (they can expose files outside the repo)"))
        if ext in BLOCKED_EXTENSIONS:
            findings.append(Finding("error", path, None, "binary-artifact", f"{ext} files (binaries, archives, pickles, compiled code) are not accepted"))
        elif path in binaries and ext not in ALLOWED_BINARY_EXTENSIONS:
            findings.append(Finding("error", path, None, "binary-artifact", "binary content is only accepted for images and fonts"))
        if status == "A" and (name in INSTALL_HOOKS or ext == ".pth"):
            findings.append(Finding("error", path, None, "install-hook", f"{name} runs code at install or interpreter start-up"))
        if status == "A" and mode == "100755":
            findings.append(Finding("warning", path, None, "executable", "new executable file"))
        if path.startswith(SENSITIVE_PREFIXES):
            findings.append(Finding("warning", path, None, "sensitive-path", "changes CI, packaging, images or a security boundary: review closely"))

    for path, line_no, text in added_lines(base):
        if path in SELF_FILES:
            continue
        ext = _ext(path)
        # Detection rules and the tests of the executor's blocklist hold attack strings as data.
        signature_data = (
            path in SIGNATURE_DATA_FILES
            or ext in DOC_EXTENSIONS
            or _is_comment(ext, text)
            or (path.startswith("tests/") and not EXECUTES.search(text))
        )

        if INVISIBLE_UNICODE.search(text):
            findings.append(Finding("error", path, line_no, "invisible-unicode", "bidi control or zero-width character (code may not read the way it runs)"))

        for rule, pattern, message, string_shaped in BLOCKING_LINE_RULES:
            if pattern.search(text):
                level = "warning" if (signature_data and string_shaped) else "error"
                findings.append(Finding(level, path, line_no, rule, message))

        if (ext in CODE_EXTENSIONS or ext == ".dockerfile") and ENCODED_BLOB.search(text):
            level = "warning" if signature_data else "error"
            findings.append(Finding(level, path, line_no, "encoded-blob", "long base64-like blob in source"))

        if path.startswith(".github/workflows/"):
            if WORKFLOW_TRIGGERS.search(text):
                findings.append(Finding("error", path, line_no, "privileged-trigger", "pull_request_target/workflow_run give fork code secrets or a write token"))
            if WORKFLOW_INJECTION.search(text):
                findings.append(Finding("error", path, line_no, "workflow-injection", "attacker-controlled text interpolated into the workflow; pass it through env instead"))

        if ext == ".py":
            for rule, pattern, message in WARNING_LINE_RULES:
                if pattern.search(text):
                    findings.append(Finding("warning", path, line_no, rule, message))
            if path.startswith("tests/") and TEST_NETWORK.search(text):
                findings.append(Finding("warning", path, line_no, "test-network", "tests should not reach the network"))
    return findings


def _summary(findings: List[Finding]) -> str:
    errors = [f for f in findings if f.level == "error"]
    warnings = [f for f in findings if f.level == "warning"]
    lines = ["## PR Guard", ""]
    if not findings:
        return "\n".join(lines + ["No findings."])
    lines.append(f"**{len(errors)} blocking**, {len(warnings)} for review.")
    lines.append("")
    lines.append("| Level | File | Line | Rule | Finding |")
    lines.append("|---|---|---|---|---|")
    for f in errors + warnings:
        lines.append(f"| {f.level} | `{f.path}` | {f.line or ''} | {f.rule} | {f.message} |")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    default_base = f"origin/{os.environ['GITHUB_BASE_REF']}" if os.getenv("GITHUB_BASE_REF") else "origin/main"
    parser.add_argument("--base", default=default_base, help="base ref to diff against (default: %(default)s)")
    parser.add_argument("--head", default="HEAD", help="ref to scan (default: %(default)s)")
    args = parser.parse_args(argv)

    findings = scan(args.base, args.head)
    for finding in findings:
        print(finding.annotation())
    summary = _summary(findings)
    print(summary)
    step_summary = os.getenv("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as handle:
            handle.write(summary + "\n")
    return 1 if any(f.level == "error" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
