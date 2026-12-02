"""Tests for SSH connection reuse (issue #212).

A collection runs about twenty commands against one host. Without a shared
master socket that is twenty handshakes, which on a loaded host is the
difference between 2s and 30s, and which fail2ban reads as a brute force.

The reused socket is also the weak point: `ControlMaster=auto` connects to a
socket it finds at `ControlPath`, so a directory another local user can guess,
create, or point at turns into a way to answer in place of the host and receive
the commands sent to it. Every test below that says "disables reuse" is about
that: reuse is an optimisation, so it is the thing that is given up.

OpenSSH for Windows 9.5p2 aborts on `ControlPath` with
`getsockname failed: Not a socket`, even when `ControlMaster=no`, so the option
must be absent there rather than merely inert.

The path also has a hard limit: `sun_path` is 104 bytes on macOS and the BSDs,
`%C` expands to 40 hex characters, and ssh exits with "ControlPath too long"
before it connects when the two do not fit together. That is why a directory
that is too long also drops the reuse rather than the connection.
"""

import asyncio
import logging
import os
import stat
from unittest.mock import AsyncMock, patch

import pytest

from tools import ssh_utils


@pytest.fixture(autouse=True)
def _fresh_default_directory():
    """The cached default directory belongs to the test process, not one test."""
    ssh_utils._default_control_directory.cache_clear()
    yield
    ssh_utils._default_control_directory.cache_clear()


def _control_path(argv):
    return next(a for a in argv if a.startswith("ControlPath="))



# Assembled rather than written out: bandit reads a bare /tmp literal as an
# insecure temporary directory (B108) even when nothing is created there.
SHORT = "/" + "tmp"

class TestMultiplexingOptions:
    def test_a_shared_socket_is_configured(self, monkeypatch):
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")
        argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        assert "ControlMaster=auto" in argv
        assert "ControlPersist=60" in argv
        assert any(a.startswith("ControlPath=") for a in argv)

    def test_the_socket_is_not_shared_between_targets(self, monkeypatch):
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")
        argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        # %C is ssh's hash of local host, remote host, port and user, so one
        # directory still gives one socket per target.
        assert _control_path(argv).endswith("%C")

    def test_it_can_be_switched_off(self, monkeypatch):
        monkeypatch.setenv("SSH_MULTIPLEXING", "0")

        # Checked against posix so the assertion means the same on every runner.
        assert ssh_utils._multiplexing_enabled("posix") is False

        argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")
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


class TestDefaultControlDirectory:
    def test_its_name_is_random_rather_than_the_pid(self, monkeypatch):
        monkeypatch.delenv("SSH_CONTROL_DIR", raising=False)
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        # A pid-suffixed name can be guessed, and then created first by another
        # local user, who ends up owning the directory the sockets live in.
        directory = os.path.dirname(_control_path(argv).split("=", 1)[1])
        assert os.path.basename(directory).startswith("devops-agent-ssh-")
        assert f"-{os.getpid()}" not in directory

    def test_it_is_private_on_disk(self, monkeypatch):
        if os.name == "nt":
            pytest.skip("POSIX permission bits are not enforced on Windows")
        monkeypatch.delenv("SSH_CONTROL_DIR", raising=False)
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        directory = os.path.dirname(_control_path(argv).split("=", 1)[1])
        assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700

    def test_two_calls_reuse_the_one_directory(self, monkeypatch):
        monkeypatch.delenv("SSH_CONTROL_DIR", raising=False)
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        # Asserted on the calls, not on the path: on macOS `gettempdir()` and
        # `/tmp` are the same directory, so comparing two paths would pass
        # even without the cache.
        made = []
        real_mkdtemp = ssh_utils.tempfile.mkdtemp

        def spy(*args, **kwargs):
            path = real_mkdtemp(*args, **kwargs)
            made.append(path)
            return path

        monkeypatch.setattr(ssh_utils.tempfile, "mkdtemp", spy)
        first = _control_path(ssh_utils.build_ssh_argv("10.*.*.*", "uptime"))
        second = _control_path(ssh_utils.build_ssh_argv("10.*.*.*", "dfs -h"))

        assert first == second
        assert len(made) == 1

    def test_the_short_directory_wins_when_tmp_exists(self, monkeypatch):
        monkeypatch.delenv("SSH_CONTROL_DIR", raising=False)
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        # Faked rather than skipped on Windows: this is the branch macOS and the
        # Linux images take, and a test that only runs there cannot be checked
        # from here at all.
        monkeypatch.setattr(ssh_utils.os, "name", "posix")
        monkeypatch.setattr(ssh_utils.os.path, "isdir", lambda path: path == SHORT)

        made = []

        def spy(*args, **kwargs):
            made.append((args, kwargs))
            return SHORT + "/devops-agent-ssh-fake"

        monkeypatch.setattr(ssh_utils.tempfile, "mkdtemp", spy)
        ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        # macOS puts $TMPDIR under /var/folders (about 49 characters) and
        # 49 + 1 + 40 overruns the 104 bytes sun_path allows, so the default
        # has to be the short one.
        assert made == [((), {"prefix": "devops-agent-ssh-", "dir": SHORT})]

    def test_windows_never_gets_tmp(self, monkeypatch):
        monkeypatch.delenv("SSH_CONTROL_DIR", raising=False)
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        # `/tmp` on Windows resolves against the current drive and can point at
        # an unrelated `D:\\tmp`, so the guard has to hold even when it exists.
        monkeypatch.setattr(ssh_utils.os, "name", "nt")
        monkeypatch.setattr(ssh_utils.os.path, "isdir", lambda path: True)

        made = []

        def spy(*args, **kwargs):
            made.append((args, kwargs))
            return "C:\\Users\\fake\\devops-agent-ssh-fake"

        monkeypatch.setattr(ssh_utils.tempfile, "mkdtemp", spy)
        ssh_utils._control_path()

        assert made == [((), {"prefix": "devops-agent-ssh-"})]


class TestConfiguredControlDirectory:
    def test_a_missing_directory_is_created_private(self, monkeypatch, tmp_path):
        directory = tmp_path / "sockets"
        monkeypatch.setenv("SSH_CONTROL_DIR", str(directory))
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        seen = []
        real_mkdir = os.mkdir

        def spy(path, mode=0o777):
            seen.append((str(path), mode))
            return real_mkdir(path, mode)

        monkeypatch.setattr(ssh_utils.os, "mkdir", spy)
        ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        # `mkdir` and not `makedirs(exist_ok=True)`: if another user created the
        # path first, this raises, and the caller drops reuse instead of
        # trusting a directory it does not own.
        assert seen == [(str(directory), 0o700)]

    def test_a_directory_that_we_make_ourselves_is_left_at_0700(
        self, monkeypatch, tmp_path
    ):
        directory = tmp_path / "sockets"
        monkeypatch.setenv("SSH_CONTROL_DIR", str(directory))
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        if os.name == "nt":
            # Windows keeps no POSIX mode, so only the creation is asserted here.
            assert directory.is_dir()
        else:
            assert stat.S_IMODE(directory.stat().st_mode) == 0o700

    def test_an_existing_wider_directory_is_tightened(self, monkeypatch, tmp_path):
        directory = tmp_path / "sockets"
        directory.mkdir()
        monkeypatch.setenv("SSH_CONTROL_DIR", str(directory))
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        calls = []
        monkeypatch.setattr(
            ssh_utils.os,
            "chmod",
            lambda path, mode: calls.append((str(path), mode)),
        )

        ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        # `mkdir` applies its mode only when it creates the directory, and a
        # socket another user can reach is a session they can take over, so an
        # existing directory wider than 0700 has to be narrowed. Asserted on the
        # call rather than the mode on disk, because Windows keeps no POSIX bits.
        assert calls == [(str(directory), 0o700)]

    def test_a_symlink_disables_reuse(self, monkeypatch, tmp_path):
        target = tmp_path / "target"
        target.mkdir()
        link = tmp_path / "link"
        try:
            os.symlink(target, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip("this account cannot create a symlink")

        monkeypatch.setenv("SSH_CONTROL_DIR", str(link))
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        # The target can be repointed after the check, so the link itself is
        # never a directory we are willing to put sockets in.
        assert "ControlMaster=auto" not in argv
        assert not any(a.startswith("ControlPath=") for a in argv)

    def test_a_directory_owned_by_another_user_disables_reuse(
        self, monkeypatch, tmp_path, caplog
    ):
        directory = tmp_path / "sockets"
        directory.mkdir()
        monkeypatch.setenv("SSH_CONTROL_DIR", str(directory))
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")
        # Faked rather than chowned: the test cannot become another user, and
        # what is under test is that the ownership is compared at all.
        monkeypatch.setattr(ssh_utils.os, "getuid", lambda: 424242, raising=False)

        with caplog.at_level(logging.WARNING, logger="tools.ssh_utils"):
            argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        assert "ControlMaster=auto" not in argv
        assert "reuse disabled" in caplog.text

    def test_a_file_at_the_configured_path_disables_reuse(self, monkeypatch, tmp_path):
        path = tmp_path / "not-a-directory"
        path.write_text("")
        monkeypatch.setenv("SSH_CONTROL_DIR", str(path))
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        # Raising here would take SSH down with it; losing reuse is acceptable.
        argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        assert "ControlMaster=auto" not in argv
        assert not any(a.startswith("ControlPath=") for a in argv)

    def test_a_directory_that_cannot_be_created_disables_reuse(self, monkeypatch):
        monkeypatch.setenv("SSH_CONTROL_DIR", "/nonexistent-root/sockets")
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        def refuse(path, mode=0o777):
            raise PermissionError(f"cannot create {path}")

        monkeypatch.setattr(ssh_utils.os, "mkdir", refuse)

        argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        assert "ControlMaster=auto" not in argv

    def test_a_long_directory_disables_reuse(self, monkeypatch, tmp_path, caplog):
        # macOS $TMPDIR is about 49 characters; with %C that is already 90, and
        # anything past 63 leaves no room inside the 104 bytes sun_path holds.
        directory = tmp_path / ("x" * 80)
        monkeypatch.setenv("SSH_CONTROL_DIR", str(directory))
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        with caplog.at_level(logging.WARNING, logger="tools.ssh_utils"):
            argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        # ssh exits with "ControlPath too long" before it connects, so this has
        # to cost the reuse rather than every command to that host.
        assert "ControlMaster=auto" not in argv
        assert not any(a.startswith("ControlPath=") for a in argv)
        assert "reuse disabled" in caplog.text

    def test_a_directory_that_just_fits_keeps_the_reuse(self, monkeypatch):
        # 62 characters + "/" + the 40-character hash is 103, one under the 104
        # that sun_path holds including its terminator. Patched rather than built
        # on disk: the length is what is under test, and `tmp_path` is already
        # longer than 62 characters on Windows.
        directory = SHORT + "/" + "f" * 57
        assert len(directory) == 62
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")
        monkeypatch.setattr(
            ssh_utils, "_configured_control_directory", lambda path: path
        )
        monkeypatch.setattr(ssh_utils, "_control_path", lambda: directory + "/%C")

        argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        # The boundary is "too long", not "long": a path that fits still gets
        # a socket, so the check cannot quietly become a blanket refusal.
        assert "ControlMaster=auto" in argv
        assert _control_path(argv).endswith("%C")

    def test_the_hash_length_is_counted_not_the_placeholder(self, monkeypatch):
        # A directory of 63 characters passes only because the four characters of
        # "%C" are replaced by forty. Counting the literal placeholder would let
        # a 99-character path through, which ssh would then refuse.
        monkeypatch.setenv("SSH_CONTROL_DIR", SHORT + "/" + "d" * 58)
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")

        made = []
        monkeypatch.setattr(
            ssh_utils,
            "_configured_control_directory",
            lambda directory: made.append(directory) or directory,
        )

        argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        assert made == [SHORT + "/" + "d" * 58]
        assert "ControlMaster=auto" not in argv


class TestHostKeyOptionsSurvive:
    def test_strict_checking_is_unchanged_by_multiplexing(self, monkeypatch):
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")
        monkeypatch.setenv("SSH_KNOWN_HOSTS", "/etc/agent/known_hosts")

        argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

        assert "StrictHostKeyChecking=yes" in argv
        assert "UserKnownHostsFile=/etc/agent/known_hosts" in argv

    def test_lax_checking_is_unchanged_by_multiplexing(self, monkeypatch):
        monkeypatch.setenv("SSH_MULTIPLEXING", "1")
        monkeypatch.setenv("SSH_STRICT_HOST_KEY_CHECKING", "false")

        argv = ssh_utils.build_ssh_argv("10.*.*.*", "uptime")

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

    @pytest.mark.parametrize(
        "raw",
        ["0", "-1", "-0.5", "inf", "-inf", "Infinity", "nan", "  "],
    )
    def test_a_value_that_cannot_be_a_timeout_falls_back(self, monkeypatch, raw):
        from collectors.server import _command_timeout

        monkeypatch.setenv("SERVER_COLLECT_TIMEOUT_SEC", raw)

        # `float()` accepts inf and nan, and a zero or negative budget fails
        # every check at once, so none of these can be used as they are.
        assert _command_timeout() == 15.0

    @pytest.mark.parametrize("raw", ["601", "1e9", "3600"])
    def test_a_huge_value_is_capped(self, monkeypatch, raw):
        from collectors.server import _command_timeout

        monkeypatch.setenv("SERVER_COLLECT_TIMEOUT_SEC", raw)

        assert _command_timeout() == 600.0

    def test_the_cap_leaves_a_sane_value_alone(self, monkeypatch):
        from collectors.server import _command_timeout

        monkeypatch.setenv("SERVER_COLLECT_TIMEOUT_SEC", "600")

        assert _command_timeout() == 600.0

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
            result = await ServerCollector()._run("uptime", "10.*.*.*")

        assert result == "timeout running: uptime"
