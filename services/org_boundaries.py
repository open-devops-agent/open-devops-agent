"""Keep per-org settings inside the org's own boundary.

An org admin token can store settings for its org (``PUT /orgs/{org}/config``). Three
kinds of value would otherwise let that org reach things that belong to the platform
or to other orgs, or loosen the platform's safety settings:

- **File paths** (``KUBECONFIG``, ``GOOGLE_APPLICATION_CREDENTIALS``). The agent opens
  whatever file is named: the platform's own kubeconfig, the pod's service-account
  token, or another org's file. An org may name a file only under
  ``ORG_FILE_ROOT/<org_id>/``, a directory the platform operator fills. Without
  ``ORG_FILE_ROOT`` an org can't set file paths at all.
- **Addresses** (every ``*_URL`` / ``*_ENDPOINT`` key and ``EMAIL_SMTP_HOST``). The agent
  calls them from inside the platform network. Cloud metadata, link-local, multicast,
  unspecified and reserved addresses are always refused. Loopback and private
  networks are refused unless the operator sets ``ORG_URL_ALLOW_PRIVATE=true``
  (for a self-hosted Prometheus or Ollama on a single-team install).
- **Tighten-only settings** (``AUTO_APPLY``). An org may turn auto-apply off, but on
  only when the platform's ceiling allows it: ``MAX_ORG_AUTO_APPLY``, or the platform's
  own ``AUTO_APPLY`` when that is unset. Read from the operator's environment only.
  (``ALLOWED_NAMESPACES`` is tighten-only too: the tools check the platform list and
  the org's list, so an org list can only narrow it.)

All are checked when settings are saved, whatever ``CREDENTIAL_VALIDATION`` says,
and again every time the settings are used, so a value stored before this check,
or a hostname whose DNS has changed since, is dropped with a warning instead of used.

Values from the process environment are the operator's own and are not checked.

A hostname is checked by resolving it. A name that doesn't resolve is allowed,
because the HTTP client can't reach it either. Changing DNS between this check
and the client's own lookup is not covered here: block metadata endpoints at the
network level as well (IMDSv2 with a hop limit of 1, an egress NetworkPolicy).
"""
from __future__ import annotations

import ipaddress
import os
import socket
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import structlog

from services.org_env import platform_getenv

log = structlog.get_logger()

FILE_PATH_KEYS = frozenset({"KUBECONFIG", "GOOGLE_APPLICATION_CREDENTIALS"})
HOST_KEYS = frozenset({"EMAIL_SMTP_HOST"})

# Credential endpoints of cloud instance metadata services. Some are not link-local
# (AWS's IPv6 address is unique-local, Alibaba's is in shared address space), so they
# are listed by address and refused even when private networks are allowed.
METADATA_ADDRESSES = frozenset(
    ipaddress.ip_address(address)
    for address in ("169.254.169.254", "169.254.170.2", "fd00:ec2::254", "100.100.100.200")
)

_RESOLVE_TTL_SEC = 60.0
_resolved: Dict[str, Tuple[float, List[ipaddress._BaseAddress]]] = {}


def is_url_key(key: str) -> bool:
    return key.endswith(("_URL", "_ENDPOINT"))


def org_file_root() -> Optional[str]:
    root = os.getenv("ORG_FILE_ROOT", "").strip()
    return root or None


def private_networks_allowed() -> bool:
    return os.getenv("ORG_URL_ALLOW_PRIVATE", "false").strip().lower() in ("1", "true", "yes")


def _within(path: str, directory: str) -> bool:
    try:
        return os.path.commonpath([path, directory]) == directory
    except ValueError:  # different drives on Windows
        return False


def file_path_problem(org_id: str, value: str) -> Optional[str]:
    """Why ``value`` may not be used as a file path for ``org_id``, or None."""
    root = org_file_root()
    if root is None:
        return "file paths can only be set by the platform operator (ORG_FILE_ROOT is not set)"
    org_dir = os.path.realpath(os.path.join(root, org_id))
    if not _within(org_dir, os.path.realpath(root)) or org_dir == os.path.realpath(root):
        return "the org id does not name a directory under ORG_FILE_ROOT"
    # KUBECONFIG may list several files, separated like PATH.
    for part in str(value).split(os.pathsep):
        if not part:
            continue
        if not os.path.isabs(part):
            return "must be an absolute path under ORG_FILE_ROOT/<org_id>/"
        if not _within(os.path.realpath(part), org_dir):
            return "must be a file under ORG_FILE_ROOT/<org_id>/"
    return None


def _addresses(host: str) -> List[ipaddress._BaseAddress]:
    now = time.monotonic()
    cached = _resolved.get(host)
    if cached and cached[0] > now:
        return cached[1]
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, ValueError, OSError):
        infos = []
    addresses = []
    for info in infos:
        try:
            addresses.append(ipaddress.ip_address(str(info[4][0]).split("%", 1)[0]))
        except ValueError:
            continue
    _resolved[host] = (now + _RESOLVE_TTL_SEC, addresses)
    return addresses


def _address_problem(address: ipaddress._BaseAddress) -> Optional[str]:
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address in METADATA_ADDRESSES:
        return "is a cloud metadata address"
    # Before the reserved check: Python counts IPv6 ::1 as both loopback and reserved.
    if address.is_loopback:
        return None if private_networks_allowed() else "is a loopback address (set ORG_URL_ALLOW_PRIVATE=true to allow)"
    if address.is_link_local or address.is_multicast or address.is_unspecified or address.is_reserved:
        return "is a link-local, multicast, unspecified or reserved address"
    if private_networks_allowed():
        return None
    if address.is_private or not address.is_global:
        return "is a private or internal address (set ORG_URL_ALLOW_PRIVATE=true to allow)"
    return None


def host_problem(host: str) -> Optional[str]:
    """Why the agent may not connect to ``host`` for an org, or None."""
    host = (host or "").strip().strip("[]").rstrip(".")
    if not host:
        return None
    for address in _addresses(host):
        problem = _address_problem(address)
        if problem:
            return f"host {problem}"
    return None


def url_problem(value: str) -> Optional[str]:
    try:
        host = urlsplit(str(value).strip()).hostname
    except ValueError:
        return None  # malformed URLs are reported by validate_credentials
    return host_problem(host) if host else None


def auto_apply_ceiling() -> bool:
    """Whether an org may turn AUTO_APPLY on. Anything but ``true`` is off."""
    ceiling = (platform_getenv("MAX_ORG_AUTO_APPLY") or "").strip() or platform_getenv("AUTO_APPLY", "false")
    return str(ceiling).lower() == "true"


def auto_apply_problem(value: object) -> Optional[str]:
    if auto_apply_ceiling() or str(value).strip().lower() == "false":
        return None
    return "can only be false: the platform caps it (MAX_ORG_AUTO_APPLY, or AUTO_APPLY when that is unset)"


def effective_auto_apply(org_value: Optional[object]) -> Dict[str, object]:
    """AUTO_APPLY for an org that stored ``org_value`` (None: not set), where it comes from, and the ceiling."""
    ceiling = auto_apply_ceiling()
    if org_value is not None and str(org_value).strip() and auto_apply_problem(org_value) is None:
        return {"value": str(org_value).lower() == "true", "source": "org", "ceiling": ceiling}
    platform = str(platform_getenv("AUTO_APPLY", "false")).lower() == "true"
    return {"value": ceiling and platform, "source": "platform", "ceiling": ceiling}


def cap_auto_apply(settings: Dict[str, object]) -> Dict[str, object]:
    """``settings`` with AUTO_APPLY pinned off under an off ceiling, so the platform's own value can't show through."""
    if auto_apply_ceiling():
        return settings
    if str(settings.get("AUTO_APPLY", platform_getenv("AUTO_APPLY", "false"))).strip().lower() == "false":
        return settings
    return {**settings, "AUTO_APPLY": "false"}


def boundary_problems(org_id: str, settings: Dict[str, object]) -> Dict[str, str]:
    """``{key: reason}`` for settings that reach outside the org or above a platform ceiling.

    Values are never echoed.
    """
    problems: Dict[str, str] = {}
    for key, raw in settings.items():
        value = str(raw)
        if key in FILE_PATH_KEYS:
            problem = file_path_problem(org_id, value)
        elif key in HOST_KEYS:
            problem = host_problem(value)
        elif is_url_key(key):
            problem = url_problem(value)
        elif key == "AUTO_APPLY":
            problem = auto_apply_problem(value)
        else:
            problem = None
        if problem:
            problems[key] = problem
    return problems


def enforce_boundaries(org_id: str, settings: Dict[str, object]) -> Dict[str, object]:
    """``settings`` without the values that reach outside the org, each one logged."""
    problems = boundary_problems(org_id, settings)
    for key, reason in problems.items():
        log.warning("org_setting_refused", org_id=org_id, key=key, reason=reason)
    return {key: value for key, value in settings.items() if key not in problems}
