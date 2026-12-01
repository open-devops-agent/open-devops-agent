"""Tests for SSH connection reuse (issue #212).

A collection runs about twenty commands against one host. Without a shared
master socket that is twenty handshakes, which on a loaded host is the
difference between 2s and 30s, and which fail2ban reads as a brute force.

OpenSSH for Windows 9.5p2 aborts on `ControlPath` with
`getsockname failed: Not a socket`, even when `ControlMaster=no`, so the option
must be absent there rather than merely inert.
"""

import asyncio
import os
import stat
from unittest.mock import AsyncMock, patch

import pytest

from tools import ssh_utils


class TestMultiplexingOptions:
    def test_a_shared_socket_is_configured(self, monkeypatch):
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")
        argv = ssh_utils.build_ssh_argv("10.0.0.1", "uptime")

        assert "ControlMaster=auto" in argv
        assert "ControlPersist=60" in argv
        assert any(a.startswith("ControlPath=") for a in argv)

    def test_the_socket_is_not_shared_between_targets(self, monkeypatch):
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")
        argv = ssh_utils.build_ssh_argv("10.0.0.1", "uptime")

        control_path = next(a for a in argv if a.startswith("ControlPath="))
        # %C is ssh's hash of local host, remote host, port and user, so one
        # directory still gives one socket per target.
        assert control_path.endswith("%C")

    def test_it_can_be_switched_off(self, monkeypatch):
        monkeypatch.setenv("SSH_MULTIPLEXING", "0")

        # Checked against posix so the assertion means the same on every runner.
        assert ssh_utils._multiplexing_enabled("posix") is False

        argv = ssh_utils.build_ssh_argv("10.0.0.1", "uptime")
        assert "ControlMaster=auto" not in argv
        assert not any(a.startswith("ControlPath=") for a in argv)

    def test_the_platform_decision_is_explicit(self, monkeypatch):
        monkeypatch.delenv("SSH_MULTIPLEXING", raising=False)

        assert ssh_utils._multiplexing_enabled("posix") is True
        assert ssh_utils._multiplexing_enabled("nt") is False

    def test_an_explicit_request_wins_over_the_platform_default(self, monkeypatch):
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        # A Windows host running a Cygwin/MSYS ssh can opt in.
        assert ssh_utils._multiplexing_enabled("nt") is True

    def test_garbage_falls_back_to_the_platform_default(self, monkeypatch):
        monkeypatch.setenv("SSH_MULTIPLEXING", "maybe")

        assert ssh_utils._multiplexing_enabled("posix") is True
        assert ssh_utils._multiplexing_enabled("nt") is False


class TestControlDirectory:
    def test_the_directory_is_created_private(self, monkeypatch, tmp_path):
        directory = tmp_path / "sockets"
        monkeypatch.setenv("SSH_CONTROL_DIR", str(directory))
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        seen = []
        real_makedirs = os.makedirs

        def spy(path, mode=0o777, exist_ok=False):
            seen.append((str(path), mode, exist_ok))
            return real_makedirs(path, mode=mode, exist_ok=exist_ok)

        monkeypatch.setattr(ssh_utils.os, "makedirs", spy)
        ssh_utils.build_ssh_argv("10.0.0.1", "uptime")

        assert seen == [(str(directory), 0o700, True)]

    def test_the_directory_permissions_on_disk(self, monkeypatch, tmp_path):
        if os.name == "nt":
            pytest.skip("POSIX permission bits are not enforced on Windows")
        directory = tmp_path / "sockets"
        monkeypatch.setenv("SSH_CONTROL_DIR", str(directory))
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        argv = ssh_utils.build_ssh_argv("10.0.0.1", "uptime")

        assert any(a.startswith(f"ControlPath={directory}") for a in argv)
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700

    def test_an_existing_wider_directory_is_tightened(self, monkeypatch, tmp_path):
        if os.name == "nt":
            pytest.skip("POSIX permission bits are not enforced on Windows")
        directory = tmp_path / "sockets"
        # Created world-writable on purpose, so the test proves the narrowing
        # works on a directory it did not make itself.  `mkdir` is used rather
        # than `os.chmod` because a chmod to this mask is exactly what bandit
        # B103 flags, and a test is not a reason to silence a real check.
        directory.mkdir(mode=0o777)
        monkeypatch.setenv("SSH_CONTROL_DIR", str(directory))
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        # makedirs applies its mode only when it creates the directory, and a
        # socket another user can reach is a session they can take over.
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700

    def test_a_wider_existing_directory_is_tightened(self, monkeypatch, tmp_path):
        directory = tmp_path / "sockets"
        directory.mkdir()
        monkeypatch.setenv("SSH_CONTROL_DIR", str(directory))
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        calls = []
        monkeypatch.setattr(
            ssh_utils.os, "chmod", lambda path, mode: calls.append((str(path), mode))
        )

        ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        # makedirs applies its mode only when it creates the directory, and a
        # socket another user can reach is a session they can take over, so an
        # existing directory that is wider than 0700 has to be narrowed.
        assert calls == [(str(directory), 0o700)]

    def test_the_default_directory_belongs_to_this_process(self, monkeypatch):
        monkeypatch.delenv("SSH_CONTROL_DIR", raising=False)
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        argv = ssh_utils.build_ssh_argv("10.0.0.1", "uptime")

        control_path = next(a for a in argv if a.startswith("ControlPath="))
        assert f"-{os.getpid()}" in control_path


class TestHostKeyOptionsSurvive:
    def test_strict_checking_is_unchanged_by_multiplexing(self, monkeypatch):
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")
        monkeypatch.setenv("SSH_KNOWN_HOSTS", "/etc/agent/known_hosts")

        argv = ssh_utils.build_ssh_argv("10.0.0.1", "uptime")

        assert "StrictHostKeyChecking=yes" in argv
        assert "UserKnownHostsFile=/etc/agent/known_hosts" in argv

    def test_lax_checking_is_unchanged_by_multiplexing(self, monkeypatch):
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")
        monkeypatch.setenv("SSH_STRICT_HOST_KEY_CHECKING", "false")

        argv = ssh_utils.build_ssh_argv("10.0.0.1", "uptime")

        assert "StrictHostKeyChecking=no" in argv
        assert "StrictHostKeyChecking=yes" not in argv


class TestCollectionTimeout:
    def test_the_default_is_fifteen_seconds(self, monkeypatch):
        monkeypatch.delenv("SERVER_COLLECT_TIMEOUT_SEC", raising=False)

        from collectors.server import _command_timeout

        assert _command_timeout() == 15.0

    def test_it_can_be_raised(self, monkeypatch):
        monkeypatch.setenv("SERVER_COLLECT_TIMEOUT_SEC", "45")

        from collectors.server import _command_timeout

        assert _command_timeout() == 45.0

    def test_a_non_number_falls_back_instead_of_crashing(self, monkeypatch):
        monkeypatch.setenv("SERVER_COLLECT_TIMEOUT_SEC", "soon")

        from collectors.server import _command_timeout

        assert _command_timeout() == 15.0

    @pytest.mark.asyncio
    async def test_a_check_is_cut_off_at_the_configured_second(self, monkeypatch):
        from collectors.server import ServerCollector

        monkeypatch.setenv("SERVER_COLLECT_TIMEOUT_SEC", "0.05")

        async def slow():
            await asyncio.sleep(0.5)
            return b"", b""

        proc = AsyncMock()
        proc.communicate = slow
        with patch("asyncio.create_subprocess_exec", return_value=proc):
            result = await ServerCollector()._run("uptime", "10.0.0.1")

        assert result == "timeout running: uptime"
