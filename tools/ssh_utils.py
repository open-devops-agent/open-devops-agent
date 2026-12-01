"""
SSH command helpers — strict host key checking by default.
"""
import os
import shlex
import stat
import tempfile
from typing import List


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


def _control_path() -> str:
    """Control socket path, inside a directory only this process can open.

    `%C` is ssh's own hash of local host, remote host, port and user, so one
    directory still yields one socket per target.
    """
    directory = os.getenv("SSH_CONTROL_DIR", "").strip()
    if not directory:
        directory = os.path.join(
            tempfile.gettempdir(), f"devops-agent-ssh-{os.getpid()}"
        )
    os.makedirs(directory, mode=0o700, exist_ok=True)
    if stat.S_IMODE(os.stat(directory).st_mode) != 0o700:
        # `makedirs` applies the mode only when it creates the directory, and
        # `SSH_CONTROL_DIR` may point at one that already exists and is wider
        # than that. A socket another user can reach is a session they can take
        # over, so tighten it either way.
        os.chmod(directory, 0o700)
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
        argv.extend(
            [
                "-o",
                "ControlMaster=auto",
                "-o",
                f"ControlPath={_control_path()}",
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
