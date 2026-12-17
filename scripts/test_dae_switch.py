"""Exercise offline operations with real dpkg-deb archives and an isolated DAE."""
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "firmware/oec/rootfs/usr/local/bin/ty-dae-switch"


def load_switch():
    loader = importlib.machinery.SourceFileLoader("switch", str(HELPER))
    spec = importlib.util.spec_from_loader("switch", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def make_deb(directory, version, architecture="arm64"):
    root = directory / "build"
    (root / "DEBIAN").mkdir(parents=True, exist_ok=True)
    (root / "DEBIAN/control").write_text(
        f"Package: dae\nVersion: {version}\nArchitecture: {architecture}\n"
        "Maintainer: Test <test@example.org>\nDescription: fixture\n")
    binary = root / "usr/bin/dae"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text('#!/bin/sh\n[ "$1" = validate ] && [ "$2" = -c ] && grep -q ok "$3"\n# ' + version)
    binary.chmod(0o755)
    dest = directory / f"dae-linux-arm64-v{version}.deb"
    subprocess.run(["dpkg-deb", "--root-owner-group", "--build", root, dest], check=True, stdout=subprocess.DEVNULL)
    return hashlib.sha256(dest.read_bytes()).hexdigest()


class SwitchTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.m = m = load_switch()
        m.DAE = root / "dae"
        m.CONFIG = root / "config.dae"
        m.COMPAT = root / "compat.py"
        m.CACHE = root / "cache"
        m.private_dir(m.CACHE)
        (root / "ty-gateway").mkdir()
        (root / "ty-gateway/managed.dae").write_text("private")
        m.CONFIG.write_text("ok")
        m.COMPAT.touch()
        self.old = b"original"
        m.DAE.write_bytes(self.old)
        m.PINS = {v: make_deb(root, v) for v in m.PINS}
        self.mute = contextlib.redirect_stdout(io.StringIO())
        self.mute.__enter__()
        self.addCleanup(self.mute.__exit__, None, None, None)
        m.cache_packages(root)
        self.state = "inactive"
        self.commands = []
        m.property_of_unit = lambda k: self.state if k == "ActiveState" else "42"
        m.service = self.service
        m.check_running = lambda: self.assertEqual(self.state, "active")

    def service(self, action):
        self.commands.append(action)
        self.state = "inactive" if action == "stop" else "active"

    def test_offline_both_directions_while_off(self):
        for version in self.m.PINS:
            (self.root / self.m.name(version)).unlink()
        for version in ("2.1.3", "2.1.1", "2.1.3"):
            self.m.switch(version)
            self.assertTrue(self.m.DAE.read_text().endswith(version))
        self.assertEqual(self.commands, [])
        self.assertEqual(self.m.CONFIG.read_text(), "ok")
        self.assertEqual((self.root / "ty-gateway/managed.dae").read_text(), "private")

    def test_active_and_repeat(self):
        self.state = "active"
        for v in ("2.1.3", "2.1.3", "2.1.1"):
            self.m.switch(v)
        self.assertEqual(self.commands, ["stop", "start"] * 2)
        self.assertEqual(self.state, "active")

    def test_bad_cache_never_stops_service(self):
        self.state = "active"
        (self.m.CACHE / self.m.name("2.1.1")).write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.m.switch("2.1.1")
        self.assertEqual(self.commands, [])
        self.assertEqual(self.m.DAE.read_bytes(), self.old)

    def test_wrong_architecture_no_partial_cache(self):
        old = self.m.CACHE / self.m.name("2.1.1")
        inode = old.stat().st_ino
        self.m.PINS["2.1.3"] = make_deb(self.root, "2.1.3", "amd64")
        with self.assertRaisesRegex(ValueError, "Architecture"):
            self.m.cache_packages(self.root)
        self.assertEqual(old.stat().st_ino, inode)

    def test_bad_config_is_rejected_before_stop(self):
        self.state = "active"
        self.m.CONFIG.write_text("invalid private data")
        with self.assertRaises(subprocess.CalledProcessError) as result:
            self.m.switch("2.1.3")
        self.assertNotIn("private", str(result.exception))
        self.assertEqual(self.m.DAE.read_bytes(), self.old)
        self.assertEqual(self.commands, [])

    def test_failed_postcheck_restores_inactive_binary(self):
        with patch.object(self.m, "validate", side_effect=[None, RuntimeError("invalid")]):
            with self.assertRaisesRegex(RuntimeError, "invalid"), contextlib.redirect_stderr(io.StringIO()):
                self.m.switch("2.1.3")
        self.assertEqual(self.m.DAE.read_bytes(), self.old)
        self.assertEqual(self.commands, [])

    def test_start_failure_and_compat_failure_restore_running_binary(self):
        for cause in ("start", "compat"):
            with self.subTest(cause=cause):
                self.commands.clear()
                self.state = "active"

                def service(action):
                    self.service(action)
                    if cause == "start" and action == "start":
                        raise RuntimeError("start")

                def check():
                    if self.m.DAE.read_bytes() != self.old:
                        raise RuntimeError("compat")
                self.m.service = service
                self.m.check_running = check
                with self.assertRaisesRegex(RuntimeError, cause), contextlib.redirect_stderr(io.StringIO()):
                    self.m.switch("2.1.3")
                self.assertEqual(self.m.DAE.read_bytes(), self.old)
                self.assertEqual(self.commands, ["stop", "start", "restart"])
                self.assertEqual(self.state, "active")

    def test_locked_and_symlink_cache(self):
        lock = self.root / "busy"
        with self.m.exclusive(lock), self.assertRaises(BlockingIOError):
            with self.m.exclusive(lock):
                self.fail("lock was bypassed")
        bad = self.m.CACHE / self.m.name("2.1.3")
        bad.unlink()
        bad.symlink_to(self.root / bad.name)
        with self.assertRaises(ValueError):
            self.m.switch("2.1.3")

    def test_pid_and_compat_check(self):
        m = load_switch()
        m.DAE = Path(f"/proc/{os.getpid()}/exe")
        m.property_of_unit = lambda k: str(os.getpid()) if k == "MainPID" else "active"
        with patch.object(m, "run") as call, patch.object(m.time, "sleep"):
            m.check_running()
            call.assert_called_once_with("/usr/bin/python3", m.COMPAT, str(os.getpid()), "--check")
        m.DAE = self.m.DAE
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            m.check_running()


class BootstrapTest(unittest.TestCase):
    def test_version_selection_and_rejection_before_install(self):
        template = (ROOT / "scripts/bootstrap-oec.template.sh").read_text()
        header = template.split("prepare_device() {")[0] + 'echo "$dae_version"\n'
        for channel, args, expected in [
                ("pilot", [], "2.1.3"), ("pilot", ["--dae-version", "2.1.1"], "2.1.1"),
                ("pilot", ["--dae-version", "2.1.3"], "2.1.3"), ("stable", [], "2.1.1"),
                ("pilot", ["--dae-version", "2.1.2"], None), ("pilot", ["--dae-version"], None),
                ("pilot", ["--dae-version", "2.1.1"] * 2, None),
                ("stable", ["--dae-version", "2.1.3"], None)]:
            with self.subTest(channel=channel, args=args):
                result = subprocess.run(["bash", "-s", "--", *args], text=True, capture_output=True,
                                        input=header.replace("@RELEASE_CHANNEL@", channel))
                self.assertEqual(result.returncode, 0 if expected else 2)
                self.assertEqual(result.stdout.strip(), expected or "")

    def test_unapproved_cli_arguments(self):
        for args in ([], ["2.1.2"], ["../other"], ["2.1.1", "--cache-from", "."]):
            result = subprocess.run(["/usr/bin/python3", "-I", HELPER, *args], capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"usage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
