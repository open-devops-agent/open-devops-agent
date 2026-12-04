"""
SSH command helpers — strict host key checking by default.
"""
import functools
import logging
import os
import shlex
import stat
import tempfile
from typing import List

log = logging.getLogger(__name__)

# `sun_path` holds the whole socket path and is 104 bytes on macOS and the
# BSDs (108 on Linux), terminator included, so 103 characters fit. `%C`
# always expands to 40 hex characters, so a directory longer than 62
# characters leaves no room for the socket name and ssh exits with
# "ControlPath too long" before it connects. macOS puts
# `$TMPDIR` under /var/folders/... (about 49 characters), which is already
# too long with the default `gettempdir()`. A path that cannot fit has to
# cost the reuse, never the connection.
_MAX_CONTROL_PATH = 104
_CONTROL_HASH_LENGTH = 40


def _strict_host_key_checking() -> bool:
    return os.getenv("SSH_STRICT_HOST_KEY_CHECKING", "true").lower() != "false"


def _multiplexing_enabled(platform_name: str | None = None) -> bool:
    """Whether to reuse one connection per command batch.

    Default is on, except on Windows: OpenSSH for Windows 9.5p2 accepts
    `ControlMaster` but aborts on `ControlPath` with
    `getsockname failed: Not a socket`, and it does so even with
    `ControlMaster=no`, so the option cannot simply be left inert there.
    Set `SSH_MULTIPLEXING=1` to force it on a Windows host that runs a
    Cygwin/MSYS ssh, which does support connection sharing.
    """
    setting = os.getenv("SSH_MULTIPLEXING", "auto").strip().lower()
    if setting in ("0", "false", "no", "off"):
        return False
    if setting in ("1", "true", "yes", "on"):
        return True
    return (os.name if platform_name is None else platform_name) != "nt"


@functools.lru_cache(maxsize=1)
def _default_control_directory() -> str:
    """A socket directory no other local user can guess or get to first.

    `tempfile.mkdtemp` picks a random name and creates the directory atomically
    with mode 0700. A name built from the pid — `devops-agent-ssh-8123` — is
    guessable, and on a multi-user host another user can create it first: with
    0777 our `makedirs(exist_ok=True)` accepts it and the `chmod` then fails,
    and with 0700 they own the directory and can place a socket at the `%C`
    path, which `ControlMaster=auto` connects to as if it were our master.
    One directory per process is enough: `%C` still keeps one socket per target.
    """
    # /tmp keeps the path short enough for `sun_path`. On macOS `$TMPDIR`
    # is ~49 characters under /var/folders, and 49 + 1 + 40 overruns the 104
    # bytes ssh allows, which makes every SSH command fail outright rather
    # than merely lose the reuse. `mkdtemp` is safe in a world-writable
    # sticky directory because it creates the name atomically.
    # The `nt` guard is there because `/tmp` on Windows resolves against the
    # current drive and can point at an unrelated `D:\tmp`.
    # `# nosec B108` is the one place bandit is wrong about this file: B108
    # flags a hardcoded temporary directory, and /tmp is hardcoded on purpose.
    # It is the shortest path a POSIX host is guaranteed to have, and the
    # point of choosing it is that it is short. `mkdtemp` still creates the
    # name atomically, which is what makes a shared /tmp safe.
    if os.name != "nt" and os.path.isdir("/tmp"):  # nosec B108
        return tempfile.mkdtemp(prefix="devops-agent-ssh-", dir="/tmp")  # nosec B108
    return tempfile.mkdtemp(prefix="devops-agent-ssh-")


def _configured_control_directory(directory: str) -> str:
    """Return `directory` once it is proven to be a private directory we own.

    `lstat` rather than `stat`, so a symlink is rejected instead of followed:
    whoever controls the target could repoint it after the check. A directory
    owned by another user is rejected for the same reason as a guessable name —
    the sockets inside it are theirs to answer for. Anything left is narrowed to
    0700, because `mkdir` applies its mode only when it creates the directory.
    """
    try:
        info = os.lstat(directory)
    except FileNotFoundError:
        # One level, so `mkdir` and not `makedirs`: what exists afterwards is
        # checked below either way, and `mkdir` is the narrower thing to do.
        os.mkdir(directory, 0o700)
        info = os.lstat(directory)

    if not stat.S_ISDIR(info.st_mode):
        raise NotADirectoryError(f"{directory} is not a directory")
    getuid = getattr(os, "getuid", None)
    if getuid is not None and info.st_uid != getuid():
        raise PermissionError(f"{directory} is owned by another user")
    if stat.S_IMODE(info.st_mode) != 0o700:
        os.chmod(directory, 0o700)
    return directory


def _control_path() -> str:
    """Control socket path, inside a directory only this process can open.

    `%C` is ssh's own hash of local host, remote host, port and user, so one
    directory still yields one socket per target.
    """
    directory = os.getenv("SSH_CONTROL_DIR", "").strip()
    if directory:
        directory = _configured_control_directory(directory)
    else:
        directory = _default_control_directory()
    return os.path.join(directory, "%C")


def format_ssh_target(host: str) -> str:
    """Apply SSH_REMOTE_USER when host has no user@ prefix."""
    host = host.strip()
    remote_user = os.getenv("SSH_REMOTE_USER", "").strip()
    if remote_user and "@" not in host:
        return f"{remote_user}@{host}"
    return host


def build_ssh_argv(host: str, remote_command: str) -> List[str]:
    """Build SSH argv for remote command execution (no shell on local side)."""
    target = format_ssh_target(host)
    argv = [
        "ssh",
        "-o",
        f"ConnectTimeout={os.getenv('SSH_CONNECT_TIMEOUT', '10')}",
    ]

    if _multiplexing_enabled():
        # A collection runs about twenty commands against one host. Sharing a
        # single master socket turns that into one handshake instead of twenty,
        # which also keeps fail2ban and MaxStartups from reading the agent as a
        # brute-force attempt.
        try:
            control_path = _control_path()
        except OSError as error:
            # A socket in a directory another user can reach or own is a session
            # they can take over: `ControlMaster=auto` connects to it and sends
            # the command through it, and those commands include the approved
            # remediation steps `tools/executor.py` runs. Reuse is an
            # optimisation, so give it up rather than the command.
            log.warning("SSH connection reuse disabled: %s", error)
        else:
            # `%C` is still a placeholder here; count what ssh will make of it.
            resolved = len(control_path) - len("%C") + _CONTROL_HASH_LENGTH
            if resolved >= _MAX_CONTROL_PATH:
                log.warning(
                    "SSH connection reuse disabled: control path would be %d bytes,"
                    " over the %d ssh allows",
                    resolved,
                    _MAX_CONTROL_PATH,
                )
            else:
                argv.extend(
                    [
                        "-o",
                        "ControlMaster=auto",
                        "-o",
                        f"ControlPath={control_path}",
                        "-o",
                        "ControlPersist=60",
                    ]
                )

    if _strict_host_key_checking():
        known_hosts = os.getenv("SSH_KNOWN_HOSTS", "").strip()
        if known_hosts:
            argv.extend(["-o", f"UserKnownHostsFile={known_hosts}"])
        argv.extend(["-o", "StrictHostKeyChecking=yes"])
    else:
        argv.extend(["-o", "StrictHostKeyChecking=no"])

    argv.extend([target, remote_command])
    return argv


def build_ssh_command(host: str, remote_command: str) -> str:
    """Human-readable SSH command string (for logs and display)."""
    return " ".join(shlex.quote(part) for part in build_ssh_argv(host, remote_command))
