"""Which namespaces a kubectl command acts on (GHSA-g799-4cp3-9hqh).

ALLOWED_NAMESPACES used to be checked only for the literal "-n <ns>" spelling.
kubectl parses flags with spf13/pflag, which also accepts "--namespace=ns",
"--namespace ns", "-nns", "-n=ns" and "-n" inside a group of short flags
("-in ns"), and a command with no namespace flag acts on the kubeconfig's
default namespace. This module reads every spelling.

``kubectl_scope_problem`` returns:

- ``("blocked", reason)`` when the command names a namespace that is not allowed;
- ``("approval", reason)`` when the command alone does not say which namespaces
  it acts on (all namespaces, no namespace for a namespaced resource, manifests
  from files or URLs, raw API paths, another cluster, context or identity, or
  flags this parser cannot read): a human has to approve it;
- ``None`` when every namespace it acts on is named and allowed, or it only
  touches cluster-scoped resources.
"""
from __future__ import annotations

import os
import re
import shlex
from typing import Callable, Iterable, List, Optional, Tuple

Verdict = Optional[Tuple[str, str]]

_SEPARATORS = re.compile(r"&&|\|\||;|\n|\r|&|\|")

# Flags that point kubectl at another kubeconfig, cluster, context or identity:
# with them the namespace check no longer says anything about what is touched.
_TARGET_FLAGS = frozenset({
    "--kubeconfig", "--context", "--cluster", "--server", "--user", "--token",
    "--as", "--as-group", "--as-uid", "--username", "--password",
    "--client-certificate", "--client-key", "--certificate-authority",
    "--insecure-skip-tls-verify", "--tls-server-name",
})
_FILE_FLAGS = frozenset({"--filename", "--kustomize"})

# Short flags that always take a value: the rest of the group is that value.
_SHORT_WITH_VALUE = frozenset("olL")
# Short flags that never take a value.
_SHORT_BOOLEAN = frozenset("itwRqh")

# Subcommands that never act inside a namespace.
_CLUSTER_SUBCOMMANDS = frozenset({
    "version", "cluster-info", "api-resources", "api-versions", "explain", "completion",
})
# Cluster-scoped kinds (plural, singular and short names), for get/describe/top.
_CLUSTER_KINDS = frozenset({
    "nodes", "node", "no",
    "namespaces", "namespace", "ns",
    "persistentvolumes", "persistentvolume", "pv",
    "storageclasses", "storageclass", "sc",
    "clusterroles", "clusterrole",
    "clusterrolebindings", "clusterrolebinding",
    "customresourcedefinitions", "customresourcedefinition", "crd", "crds",
    "priorityclasses", "priorityclass", "pc",
    "ingressclasses", "ingressclass",
    "runtimeclasses", "runtimeclass",
    "csidrivers", "csidriver", "csinodes", "csinode",
    "volumeattachments", "volumeattachment",
    "apiservices", "apiservice",
    "mutatingwebhookconfigurations", "mutatingwebhookconfiguration",
    "validatingwebhookconfigurations", "validatingwebhookconfiguration",
    "certificatesigningrequests", "certificatesigningrequest", "csr",
    "componentstatuses", "componentstatus", "cs",
})


class _Parsed:
    def __init__(self) -> None:
        self.namespaces: List[str] = []
        self.all_namespaces = False
        self.positionals: List[str] = []
        self.short_file_flag = False
        # A flag we cannot classify was followed by a bare word that may be its
        # value, so the positional arguments cannot be trusted.
        self.positionals_uncertain = False
        self.undetermined: Optional[str] = None

    def unclear(self, reason: str) -> None:
        if self.undetermined is None:
            self.undetermined = reason


def _parse_short_group(group: str, rest: List[str], parsed: _Parsed) -> None:
    """Read one "-abc" group the way pflag does; consume a separate value from ``rest``."""
    body = group[1:]
    for index, flag in enumerate(body):
        tail = body[index + 1:]
        if flag == "n":
            value = tail[1:] if tail.startswith("=") else tail
            if not value:
                value = rest.pop(0) if rest else ""
            parsed.namespaces.append(value)
            return
        if flag == "A":
            if tail.startswith("="):
                if tail[1:].lower() not in ("false", "0", "f"):
                    parsed.all_namespaces = True
                return
            parsed.all_namespaces = True
            continue
        if flag in _SHORT_WITH_VALUE:
            if not tail:
                rest.pop(0) if rest else None
            return
        if flag in _SHORT_BOOLEAN:
            continue
        if flag == "s":
            parsed.unclear("it names another API server (-s)")
            return
        if flag in "fk":
            parsed.short_file_flag = True
        # A flag this parser does not know: it may take the rest as its value.
        if "n" in tail or "A" in tail:
            parsed.unclear(f"the flag group {group!r} cannot be read safely; write -n/--namespace separately")
        if not tail and rest and not rest[0].startswith("-"):
            parsed.positionals_uncertain = True
        return


def _parse_args(args: List[str]) -> _Parsed:
    parsed = _Parsed()
    rest = list(args)
    while rest:
        arg = rest.pop(0)
        if arg == "--":
            break  # the container command of exec/run/debug
        if arg.startswith("--"):
            name, has_value, value = arg.partition("=")
            lowered = name.lower()
            if lowered == "--namespace":
                parsed.namespaces.append(value if has_value else (rest.pop(0) if rest else ""))
            elif lowered == "--all-namespaces":
                if not has_value or value.lower() not in ("false", "0", "f"):
                    parsed.all_namespaces = True
            elif lowered in _TARGET_FLAGS:
                parsed.unclear(f"it selects another cluster, context or identity ({name})")
            elif lowered in _FILE_FLAGS:
                parsed.unclear(f"its objects come from {name}, which may name any namespace")
            elif lowered == "--raw":
                parsed.unclear("--raw reads an arbitrary API path")
            elif not has_value and rest and not rest[0].startswith("-"):
                parsed.positionals_uncertain = True
            continue
        if arg.startswith("-") and len(arg) > 1:
            _parse_short_group(arg, rest, parsed)
            continue
        parsed.positionals.append(arg)
    return parsed


def _is_cluster_scoped(positionals: List[str]) -> bool:
    if not positionals:
        return False
    subcommand = positionals[0].lower()
    if subcommand in _CLUSTER_SUBCOMMANDS:
        return True
    if subcommand in ("get", "describe", "top") and len(positionals) > 1:
        kinds = [part.split("/", 1)[0].split(".", 1)[0].lower() for part in positionals[1].split(",")]
        return all(kind in _CLUSTER_KINDS for kind in kinds if kind) and any(kinds)
    return False


def _kubectl_argvs(command: str) -> Iterable[Optional[List[str]]]:
    """The arguments after each kubectl in ``command``; None where a part cannot be parsed."""
    for part in _SEPARATORS.split(command):
        if "kubectl" not in part.lower():
            continue
        try:
            tokens = shlex.split(part)
        except ValueError:
            yield None
            continue
        for index, token in enumerate(tokens):
            if os.path.basename(token).lower() in ("kubectl", "kubectl.exe"):
                yield tokens[index + 1:]
                break
        else:
            yield None


def kubectl_scope_problem(command: str, namespace_refusal: Callable[[str], Optional[str]]) -> Verdict:
    """Check every kubectl invocation in ``command`` against the namespace rules.

    ``namespace_refusal(ns)`` returns why ``ns`` is not allowed, or None.
    """
    needs_approval: Optional[str] = None
    for args in _kubectl_argvs(command):
        if args is None:
            needs_approval = needs_approval or "the kubectl command cannot be parsed to check its namespace"
            continue
        parsed = _parse_args(args)
        for namespace in parsed.namespaces:
            refusal = namespace_refusal(namespace)
            if refusal:
                return ("blocked", refusal)
        subcommand = parsed.positionals[0].lower() if parsed.positionals else ""
        if parsed.short_file_flag and subcommand != "logs":
            parsed.unclear("its objects come from -f/-k, which may name any namespace")
        if parsed.undetermined:
            needs_approval = needs_approval or parsed.undetermined
        elif parsed.all_namespaces:
            needs_approval = needs_approval or "it acts on all namespaces (-A/--all-namespaces)"
        elif not parsed.namespaces and (
            parsed.positionals_uncertain or not _is_cluster_scoped(parsed.positionals)
        ):
            needs_approval = needs_approval or (
                "it names no namespace, so it acts on the kubeconfig's default; add -n <namespace>"
            )
    return ("approval", needs_approval) if needs_approval else None
