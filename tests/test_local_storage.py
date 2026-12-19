"""STORAGE_PROVIDER=local keeps data on disk across restarts (#196)."""
from __future__ import annotations

import errno
import json
import os
import stat
import threading

import pytest

from storage import local_storage
from storage.factory import get_storage
from storage.local_storage import LocalStorage
from storage.memory_storage import MemoryStorage


@pytest.fixture
def local_provider(monkeypatch, tmp_path):
    monkeypatch.setenv("STORAGE_PROVIDER", "local")
    monkeypatch.setenv("STORAGE_PATH", str(tmp_path))
    get_storage.cache_clear()
    yield tmp_path
    get_storage.cache_clear()


@pytest.fixture
def store(tmp_path):
    return LocalStorage(root=str(tmp_path / "data"))


@pytest.fixture
def umask():
    """Set the process umask for one test and restore it afterwards."""
    saved = os.umask(0o022)
    yield os.umask
    os.umask(saved)


def _files(root) -> dict:
    """Every file under root (symlinks not followed) with its bytes, for before/after checks."""
    found = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            if os.path.isdir(path) or os.path.islink(path):
                found[path] = None
            else:
                with open(path, "rb") as handle:
                    found[path] = handle.read()
    return found


# ─── factory ────────────────────────────────────────────────────────────────

def test_local_provider_data_survives_a_restart(local_provider):
    record = {"incident_id": "inc-1", "status": "pending", "steps": [1, 2, 3]}
    get_storage().put_json("a/b.json", record)

    get_storage.cache_clear()  # what a process restart does to the cached backend

    assert get_storage().get_json("a/b.json") == record


def test_local_provider_defaults_to_data_in_the_working_directory(monkeypatch, tmp_path):
    monkeypatch.setenv("STORAGE_PROVIDER", "local")
    monkeypatch.delenv("STORAGE_PATH", raising=False)
    monkeypatch.chdir(tmp_path)
    get_storage.cache_clear()
    try:
        get_storage().put_json("org/x.json", {"v": 1})
    finally:
        get_storage.cache_clear()
    assert json.loads((tmp_path / "data" / "org" / "x.json").read_text()) == {"v": 1}


def test_an_empty_storage_path_means_the_default_not_the_working_directory(monkeypatch, tmp_path):
    monkeypatch.setenv("STORAGE_PROVIDER", "local")
    monkeypatch.setenv("STORAGE_PATH", "")
    monkeypatch.chdir(tmp_path)
    get_storage.cache_clear()
    try:
        assert get_storage().root == os.path.realpath(tmp_path / "data")
    finally:
        get_storage.cache_clear()


def test_a_storage_path_reached_through_a_symlink_works(tmp_path):
    (tmp_path / "disk").mkdir()
    os.symlink(tmp_path / "disk", tmp_path / "data")
    store = LocalStorage(root=str(tmp_path / "data"))
    store.put_json("acme/x.json", {"v": 1})
    assert store.get_json("acme/x.json") == {"v": 1}
    assert store.list_keys("") == ["acme/x.json"]
    assert json.loads((tmp_path / "disk" / "acme" / "x.json").read_text()) == {"v": 1}


def test_memory_provider_is_unchanged(monkeypatch):
    monkeypatch.delenv("STORAGE_PROVIDER", raising=False)
    get_storage.cache_clear()
    try:
        assert isinstance(get_storage(), MemoryStorage)
    finally:
        get_storage.cache_clear()


# ─── same semantics as MemoryStorage ─────────────────────────────────────────

def _run_script(backend) -> list:
    """One sequence of calls; LocalStorage must answer every step as MemoryStorage does."""
    results = []
    record = results.append
    record(backend.get_json("acme/queue/pending/missing.json"))
    record(backend.get_bytes("acme/queue/pending/missing.json"))
    record(backend.exists("acme/queue/pending/missing.json"))
    record(backend.delete("acme/queue/pending/missing.json"))
    record(backend.list_keys("acme/"))
    record(backend.put_json("acme/queue/pending/inc-1.json", {"id": "inc-1", "n": [1, 2]}))
    record(backend.put_json("acme/queue/pending/inc-2.json", {"id": "inc-2"}))
    record(backend.put_json("acme/queue/processing/inc-3.json", {"id": "inc-3"}))
    record(backend.put_bytes("acme/logs/2026/01/inc-1/run.log", b"\x00\x01binary", "text/plain"))
    record(backend.put_json("acme-two/config/credentials.json", {"k": "v"}))
    record(backend.put_json("top.json", [1, "two"]))
    prefixes = (
        "", "acme", "acme/", "acme/qu", "acme/queue/pending/", "acme/queue/pending/inc-1",
        "acme-", "acme/logs/2026/01/inc-1/run.log", "nope/", "to",
    )
    for prefix in prefixes:
        record((prefix, backend.list_keys(prefix)))
    record(backend.get_json("acme/queue/pending/inc-1.json"))
    record(backend.get_bytes("acme/logs/2026/01/inc-1/run.log"))
    record(backend.exists("acme/queue/pending/inc-1.json"))
    record(backend.exists("acme/queue/pending"))  # a "directory" is not an object
    record(backend.get_bytes("acme/queue"))
    record(backend.delete("acme/queue"))
    record(backend.put_json_if_absent("acme/claims/inc-1.json", {"owner": "a"}))
    record(backend.put_json_if_absent("acme/claims/inc-1.json", {"owner": "b"}))
    record(backend.get_json("acme/claims/inc-1.json"))
    record(backend.put_json("acme/queue/pending/inc-1.json", {"id": "inc-1", "n": "overwritten"}))
    record(backend.get_json("acme/queue/pending/inc-1.json"))
    record(backend.delete("acme/queue/pending/inc-2.json"))
    record(backend.delete("acme/queue/pending/inc-2.json"))
    record(backend.exists("acme/queue/pending/inc-2.json"))
    record(backend.get_json("acme/queue/pending/inc-2.json"))
    record(backend.put_json_if_absent("acme/queue/pending/inc-2.json", {"id": "again"}))
    record(backend.list_keys(""))
    return results


def test_local_storage_answers_like_memory_storage(store):
    assert _run_script(store) == _run_script(MemoryStorage())


def test_a_new_instance_on_the_same_root_sees_every_object(tmp_path):
    first = LocalStorage(root=str(tmp_path))
    _run_script(first)
    second = LocalStorage(root=str(tmp_path))
    assert second.list_keys("") == first.list_keys("")
    for key in first.list_keys(""):
        assert second.get_bytes(key) == first.get_bytes(key)


# ─── atomic writes ───────────────────────────────────────────────────────────

def test_a_failed_write_leaves_the_previous_object_whole(store, monkeypatch):
    store.put_json("acme/queue/pending/inc-1.json", {"id": "inc-1", "version": 1})

    def crash(fd):
        raise OSError("disk failed mid-write")

    monkeypatch.setattr(local_storage.os, "fsync", crash)
    for write in (store.put_json, store.put_json_if_absent):
        with pytest.raises(OSError):
            write(
                "acme/queue/pending/inc-1.json",
                {"id": "inc-1", "version": 2, "pad": "x" * 100_000},
            )
    with pytest.raises(OSError):
        store.put_json_if_absent("acme/queue/pending/new.json", {"id": "new"})
    monkeypatch.undo()

    assert store.get_json("acme/queue/pending/inc-1.json") == {"id": "inc-1", "version": 1}
    assert not store.exists("acme/queue/pending/new.json")
    assert store.list_keys("") == ["acme/queue/pending/inc-1.json"]
    assert sorted(os.listdir(os.path.join(store.root, "acme/queue/pending"))) == ["inc-1.json"]


def test_temporary_files_left_by_a_crash_are_never_listed(store, monkeypatch):
    store.put_json("acme/queue/pending/inc-1.json", {"v": 1})

    def crash(src, dst):
        raise KeyboardInterrupt  # the process dies between writing and publishing

    # A dead process cleans nothing up.
    monkeypatch.setattr(local_storage, "_remove", lambda path: None)
    monkeypatch.setattr(local_storage.os, "replace", crash)
    monkeypatch.setattr(local_storage.os, "link", crash)
    for write in (store.put_json, store.put_json_if_absent):
        for key in ("acme/queue/pending/inc-1.json", "acme/queue/pending/inc-2.json"):
            with pytest.raises(KeyboardInterrupt):
                write(key, {"v": 2})
    monkeypatch.undo()

    on_disk = os.listdir(os.path.join(store.root, "acme/queue/pending"))
    assert len(on_disk) > 1  # the crash really left temporary files behind
    assert store.list_keys("") == ["acme/queue/pending/inc-1.json"]
    assert store.list_keys("acme/queue/pending/") == ["acme/queue/pending/inc-1.json"]
    assert store.get_json("acme/queue/pending/inc-1.json") == {"v": 1}


def test_concurrent_writers_and_readers_only_ever_see_whole_objects(store):
    key = "acme/checkpoints/inc-1.json"
    payloads = [{"writer": n, "pad": str(n) * 200_000} for n in range(4)]
    store.put_json(key, payloads[0])
    errors, seen = [], set()
    done = threading.Event()

    def write(payload):
        try:
            for _ in range(15):
                store.put_json(key, payload)
        except Exception as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)

    def read():
        while not done.is_set():
            try:
                value = store.get_json(key)
                seen.add(value["writer"])
                assert value == payloads[value["writer"]]
                assert store.list_keys("acme/checkpoints/") == [key]
            except Exception as exc:  # noqa: BLE001 - collected and asserted below
                errors.append(exc)
                return

    readers = [threading.Thread(target=read) for _ in range(2)]
    writers = [threading.Thread(target=write, args=(p,)) for p in payloads]
    for thread in readers + writers:
        thread.start()
    for thread in writers:
        thread.join()
    done.set()
    for thread in readers:
        thread.join()

    assert errors == []
    assert store.get_json(key) in payloads
    assert seen
    assert os.listdir(os.path.dirname(os.path.join(store.root, key))) == ["inc-1.json"]


@pytest.mark.parametrize("round_", range(5))
def test_put_json_if_absent_has_exactly_one_winner_whose_object_is_whole(store, round_):
    key = f"acme/queue/processing/inc-{round_}.json"
    writers = 8
    barrier = threading.Barrier(writers)
    results, errors = {}, []

    def claim(n):
        try:
            barrier.wait()
            results[n] = store.put_json_if_absent(key, {"owner": n, "pad": str(n) * 100_000})
            value = store.get_json(key)  # whatever a loser reads must be the winner's whole object
            assert value is not None and value["pad"] == str(value["owner"]) * 100_000
        except Exception as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)

    threads = [threading.Thread(target=claim, args=(n,)) for n in range(writers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    winners = [n for n, created in results.items() if created is True]
    assert len(winners) == 1 and sorted(results) == list(range(writers))
    assert store.get_json(key) == {"owner": winners[0], "pad": str(winners[0]) * 100_000}
    assert store.list_keys("acme/queue/processing/") == [key]
    assert os.listdir(os.path.join(store.root, "acme/queue/processing")) == [f"inc-{round_}.json"]


@pytest.mark.parametrize(
    "failure",
    [PermissionError(errno.EPERM, "hard links not permitted"),
     OSError(errno.EOPNOTSUPP, "hard links not supported")],
)
def test_a_claim_that_fails_for_another_reason_raises_instead_of_reporting_a_duplicate(
    store, monkeypatch, failure
):
    def cannot_link(src, dst):
        raise failure

    monkeypatch.setattr(local_storage.os, "link", cannot_link)
    with pytest.raises(OSError) as raised:
        store.put_json_if_absent("acme/claims/inc-1.json", {"owner": "a"})
    monkeypatch.undo()
    assert raised.value is failure
    assert not store.exists("acme/claims/inc-1.json")
    assert os.listdir(os.path.join(store.root, "acme/claims")) == []


def test_put_json_if_absent_never_overwrites(store):
    store.put_bytes("acme/claims/inc-1.json", b'{"owner": "first"}')
    assert store.put_json_if_absent("acme/claims/inc-1.json", {"owner": "second"}) is False
    assert store.get_json("acme/claims/inc-1.json") == {"owner": "first"}


def test_only_object_files_remain_on_disk_after_any_write(store):
    """list_keys hides temporary files, so look at the directory itself."""
    claims = os.path.join(store.root, "acme/claims")
    assert store.put_json_if_absent("acme/claims/inc-1.json", {"owner": "a"}) is True
    assert os.listdir(claims) == ["inc-1.json"]
    assert store.put_json_if_absent("acme/claims/inc-1.json", {"owner": "b"}) is False
    assert os.listdir(claims) == ["inc-1.json"]
    store.put_json("acme/claims/inc-2.json", {"owner": "c"})
    assert sorted(os.listdir(claims)) == ["inc-1.json", "inc-2.json"]

    # Renaming into place fails when the key names a directory that holds other keys.
    store.put_json("acme/claims/inc-3/part.json", {"owner": "d"})
    with pytest.raises(OSError):
        store.put_json("acme/claims/inc-3", {"owner": "e"})
    assert sorted(os.listdir(claims)) == ["inc-1.json", "inc-2.json", "inc-3"]
    assert os.listdir(os.path.join(claims, "inc-3")) == ["part.json"]


# ─── permissions ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("mask", [0o000, 0o022, 0o077, 0o277])
def test_objects_are_0600_and_created_directories_0700_whatever_the_umask(tmp_path, umask, mask):
    umask(mask)
    root = tmp_path / "new" / "data"
    store = LocalStorage(root=str(root))
    store.put_json("acme/config/credentials.json", {"token": "x"})
    store.put_bytes("acme/logs/run.log", b"log")
    store.put_json_if_absent("acme/claims/inc-1.json", {"owner": "a"})
    umask(0o022)

    for key in store.list_keys(""):
        assert stat.S_IMODE(os.stat(os.path.join(store.root, key)).st_mode) == 0o600, key
    acme = root / "acme"
    created = [tmp_path / "new", root, acme, acme / "config", acme / "logs", acme / "claims"]
    for directory in created:
        assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700, directory


# ─── containment ─────────────────────────────────────────────────────────────

@pytest.fixture
def jail(tmp_path):
    """A storage root beside outside directories, with symlinks inside the root pointing out.

    ``data-evil`` shares the root's name as a string prefix, so only a check that requires
    the separator after the root tells it apart from ``data``.
    """
    store = LocalStorage(root=str(tmp_path / "data"))
    store.put_json("acme/kept.json", {"kept": True})
    for name in ("outside", "data-evil"):
        outside = tmp_path / name
        outside.mkdir()
        (outside / "secret.json").write_text('{"secret": true}')
        os.symlink(outside, os.path.join(store.root, f"{name}-dirlink"))
        filelink = os.path.join(store.root, "acme", f"{name}-filelink.json")
        os.symlink(outside / "secret.json", filelink)
    return store, [tmp_path / "outside", tmp_path / "data-evil"]


HOSTILE_KEYS = [
    "../outside/secret.json",
    "acme/../../outside/secret.json",
    "acme/../kept.json",
    "../../../../../../outside/secret.json",
    "./acme/kept.json",
    "acme/./kept.json",
    "acme//kept.json",
    "/acme/kept.json",
    "acme/",
    "",
    ".",
    "..",
    "../data-evil/secret.json",
    "outside-dirlink/secret.json",
    "outside-dirlink/new.json",
    "acme/outside-filelink.json",
    "data-evil-dirlink/secret.json",
    "data-evil-dirlink/new.json",
    "acme/data-evil-filelink.json",
    "acme/kept.json\x00",
    "acme/.tmp-reserved",
]

WRITES = {
    "put_bytes": lambda s, k: s.put_bytes(k, b"pwned"),
    "put_json": lambda s, k: s.put_json(k, {"pwned": True}),
    "put_json_if_absent": lambda s, k: s.put_json_if_absent(k, {"pwned": True}),
    "delete": lambda s, k: s.delete(k),
    "get_bytes": lambda s, k: s.get_bytes(k),
    "get_json": lambda s, k: s.get_json(k),
    "exists": lambda s, k: s.exists(k),
}


@pytest.mark.parametrize("method", sorted(WRITES))
@pytest.mark.parametrize("key", HOSTILE_KEYS)
def test_a_hostile_key_raises_and_touches_nothing(jail, tmp_path, method, key):
    store, outsides = jail
    before = _files(tmp_path)
    with pytest.raises(ValueError):
        WRITES[method](store, key)
    assert _files(tmp_path) == before
    for outside in outsides:
        assert (outside / "secret.json").read_text() == '{"secret": true}'


@pytest.mark.parametrize("prefix", [
    "../", "../outside/", "acme/../../outside/", "/", "/acme/", "..", ".", "acme/..", "./",
    "outside-dirlink/", "outside-dirlink/se", "data-evil-dirlink/", "data-evil-dirlink/se",
    "../data-evil/", "acme//", "acme/.tmp-x/",
])
def test_a_hostile_prefix_raises(jail, prefix):
    store, _ = jail
    with pytest.raises(ValueError):
        store.list_keys(prefix)


def test_listing_never_reports_files_outside_the_root(jail):
    store, _ = jail
    assert store.list_keys("") == ["acme/kept.json"]
    assert store.list_keys("acme/") == ["acme/kept.json"]
    assert store.list_keys("acme/data") == []
    assert store.list_keys("data") == []
    assert store.list_keys("out") == []


# ─── consuming an approval payload ───────────────────────────────────────────

APPROVAL = {"reference": "approval-1", "command": "kubectl rollout restart deploy/api"}


def test_a_matching_consume_removes_the_object_and_leaves_no_file(store):
    store.put_json("acme/approvals/a.json", APPROVAL)
    assert store.consume_json_if_equal("acme/approvals/a.json", APPROVAL) is True
    assert store.get_json("acme/approvals/a.json") is None
    assert os.listdir(os.path.join(store.root, "acme/approvals")) == []
    assert store.consume_json_if_equal("acme/approvals/a.json", APPROVAL) is False
    assert store.consume_json_if_equal("acme/approvals/missing.json", APPROVAL) is False


def test_a_mismatching_consume_never_moves_the_object(store, monkeypatch):
    store.put_json("acme/approvals/a.json", APPROVAL)
    before = store.get_bytes("acme/approvals/a.json")
    moves = []
    for name in ("replace", "rename", "link", "unlink"):
        real = getattr(os, name)
        def spy(*args, _real=real, _name=name):
            moves.append(_name)
            return _real(*args)

        monkeypatch.setattr(local_storage.os, name, spy)
    other = {**APPROVAL, "command": "rm -rf /srv"}
    assert store.consume_json_if_equal("acme/approvals/a.json", other) is False
    monkeypatch.undo()
    assert moves == []
    assert store.get_bytes("acme/approvals/a.json") == before
    assert os.listdir(os.path.join(store.root, "acme/approvals")) == ["a.json"]


def test_an_object_replaced_before_the_claim_is_put_back(store, monkeypatch):
    """The compare passed, then another writer replaced the object before the rename."""
    key = "acme/approvals/a.json"
    store.put_json(key, APPROVAL)
    replacement = {"consumed": True}
    real_mkstemp = local_storage.tempfile.mkstemp
    pending = [True]

    def replace_then_mkstemp(*args, **kwargs):
        if pending:
            pending.clear()
            store.put_json(key, replacement)
        return real_mkstemp(*args, **kwargs)

    monkeypatch.setattr(local_storage.tempfile, "mkstemp", replace_then_mkstemp)
    assert store.consume_json_if_equal(key, APPROVAL) is False
    monkeypatch.undo()
    assert store.get_json(key) == replacement
    assert os.listdir(os.path.join(store.root, "acme/approvals")) == ["a.json"]


def _consume_in_another_process(root, key, expected, barrier, results):
    store = LocalStorage(root=root)
    barrier.wait(timeout=60)
    results.put(store.consume_json_if_equal(key, expected))


def test_exactly_one_process_consumes_a_payload(tmp_path):
    import multiprocessing

    context = multiprocessing.get_context("spawn")
    store = LocalStorage(root=str(tmp_path / "data"))
    key = "acme/approvals/a.json"
    store.put_json(key, APPROVAL)
    processes_count = 4
    barrier, results = context.Barrier(processes_count), context.Queue()
    processes = [
        context.Process(
            target=_consume_in_another_process,
            args=(store.root, key, APPROVAL, barrier, results),
        )
        for _ in range(processes_count)
    ]
    for process in processes:
        process.start()
    outcomes = [results.get(timeout=120) for _ in processes]
    for process in processes:
        process.join(timeout=60)

    assert sorted(outcomes) == [False] * (processes_count - 1) + [True]
    assert store.get_json(key) is None
    assert os.listdir(os.path.join(store.root, "acme/approvals")) == []
