"""Hostname checks for repository URLs.

A substring test such as ``"github.com" in url`` also accepts
``https://evil.example/github.com/x`` or ``https://github.com.evil.example``.
These helpers compare the parsed hostname instead (CodeQL
py/incomplete-url-substring-sanitization).
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

_SCP_LIKE = re.compile(r"^[\w.+-]+@([^:/\s]+):")  # git@github.com:org/repo.git


def url_host(url: str) -> str:
    """Lower-case hostname of an http(s), ssh or scp-style git URL; "" if there is none."""
    text = (url or "").strip()
    if not text:
        return ""
    scp = _SCP_LIKE.match(text)
    if scp:
        return scp.group(1).lower().rstrip(".")
    if "://" not in text:
        text = "//" + text  # "github.com/org/repo" has a host but no scheme
    try:
        return (urlsplit(text).hostname or "").rstrip(".")
    except ValueError:
        return ""


def host_is(host: str, *domains: str) -> bool:
    """True when ``host`` is one of ``domains`` or a subdomain of one."""
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def self_hosted(host: str, label: str, public_domain: str) -> bool:
    """A self-hosted instance named like ``github.example.com``.

    The first label must be ``label``, but a host that merely starts with the
    public domain (``github.com.evil.example``) is not accepted as one.
    """
    if not host or "." not in host or host.split(".", 1)[0] != label:
        return False
    return not host.startswith(public_domain + ".")
