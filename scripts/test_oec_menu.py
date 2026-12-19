import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
OLD = {1: b"ROCK123", 3: bytes.fromhex("02AABBCCDD00")}
NEW = {1: b"TYTEST", 3: bytes.fromhex("02AABBCCDD01")}


class TestMenu(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        d = self.root = Path(td.name)
        m = self.m = runpy.run_path(str(HERE / "ty-oec"))["main"].__globals__
        self.inputs = []
        self.run = Mock()
        for key in ("BIN", "EXEC", "BOOT", "CACHE", "DT", "NET"):
            m[key] = d / key
            m[key].mkdir()
        for key in ("FETCH", "KEY", "AGENT", "RK", "FACTORY_HOLD", "INSTALL_LOCK", "BOOT_ID", "RK_STATE"):
            m[key] = d / key
        m["BOOT_ID"].write_text("old-boot")
        m.update(ask=lambda q: self.inputs.pop(0), run=self.run, live_mac=lambda: "02AABBCCDD00")
        silence = contextlib.redirect_stdout(io.StringIO())
        silence.__enter__()
        self.addCleanup(silence.__exit__, None, None, None)

    def test_shell_bundle_has_exact_python_and_no_unquoted_expansion(self):
        file = runpy.run_path(str(HERE / "build-oec-menu.py"))["build"]()
        subprocess.run(["bash", "-n"], input=file, check=True)
        payload = file.split(b"<<'TY_OEC_MENU_EOF'\n")[1].split(b"\nTY_OEC_MENU_EOF\n")[0] + b"\n"
        self.assertEqual(payload, (HERE / "ty-oec").read_bytes())
        self.assertIn(hashlib.sha256(payload).hexdigest().encode(), file)
        subprocess.run(["/usr/bin/python3", "-I", HERE / "ty-oec", "--help"], stdout=subprocess.PIPE, check=True)

    def test_numbered_installs(self):
        self.m["fetch"] = Mock(return_value="bootstrap")
        self.inputs.extend(["y"] * 3)
        for key, version, args in (("4", "1.0.1", ["--dae-version", "2.1.3"]),
                                   ("5", "1.0.1", ["--dae-version", "2.1.1"]),
                                   ("6", "1.0.0", [])):
            self.m["dispatch"](key)
            self.assertEqual(self.m["fetch"].call_args.args[-1], version)
            self.run.assert_called_with("bash", "bootstrap", *args)

    def test_no_reinstall(self):
        self.m["FETCH"].touch()
        with self.assertRaises(RuntimeError):
            self.m["dispatch"]("4")
        self.run.assert_not_called()

    def test_download_mismatch(self):
        def fake(*args):
            Path(args[-2]).write_bytes(b"wrong")
        self.run.side_effect = fake
        with self.assertRaises(RuntimeError):
            self.m["fetch"](self.root, "bootstrap-oec.sh")
        self.assertEqual(self.run.call_count, 1)

    def test_no_implicit_action(self):
        self.inputs.extend(["", "", "no", ""])
        for key in ("4", "5", "6", "8", "8; reboot", "", "x"):
            self.m["dispatch"](key)
        self.run.assert_not_called()

    def test_handoff_guard(self):
        self.m["helper"] = lambda _: contextlib.nullcontext("tool")
        self.m["dispatch"]("7")
        self.run.assert_called_once_with("/usr/bin/python3", "-I", "tool", "--check")
        self.inputs.append("RESET")
        with self.assertRaises(SystemExit):
            self.m["dispatch"]("8")
        self.run.assert_called_with("/usr/bin/python3", "-I", "tool")
        self.m["FACTORY_HOLD"].touch()
        with self.assertRaises(RuntimeError):
            self.m["dispatch"]("10")

    def test_installed_and_temporary_helpers(self):
        m = self.m
        m["existing"] = lambda: None
        name = "ty-factory-reset"
        m["stage"] = Mock(return_value=self.root)
        tool = self.root / name
        raw = (HERE.parent / "firmware/oec/rootfs/usr/local/bin" / name).read_bytes()
        tool.write_bytes(raw)
        m["dispatch"]("7")
        self.run.assert_called_with("/usr/bin/python3", "-I", tool, "--check")
        self.assertFalse((m["BIN"] / name).exists())
        tool.write_bytes(b"changed")
        with self.assertRaises(RuntimeError):
            m["dispatch"]("7")
        (m["BIN"] / name).write_bytes(raw)
        m["dispatch"]("7")
        self.assertEqual(m["stage"].call_count, 2)

    def test_offline_switch(self):
        m = self.m
        m.update(existing=lambda: None, installed=lambda: "1.0.1 Preview",
                 helper=lambda _: contextlib.nullcontext("tool"))
        self.inputs.extend(["2", "y"])
        m["digest"] = lambda p: m["PINS"][p.name]
        m["dispatch"]("9")
        self.run.assert_called_once_with("/usr/bin/python3", "-I", "tool", "2.1.1")

    def test_only_two_fields_and_correct_abi(self):
        m = self.m
        memory = OLD.copy()
        def ioctl(fd, cmd, buf, mutable):
            magic, item, length = struct.unpack_from("<IHH", buf)
            self.assertEqual((magic, fd, mutable), (0x56524551, 42, True))
            self.assertIn(item, (1, 3))
            if cmd == 0x40047601:
                self.assertEqual(length, 128)
                struct.pack_into("<H", buf, 6, len(memory[item]))
                buf[8:8+len(memory[item])] = memory[item]
            else:
                self.assertEqual(cmd, 0x40047602)
                memory[item] = bytes(buf[8:8+length])
            return 0
        with patch("fcntl.ioctl", side_effect=ioctl):
            m["change_ids"](42, OLD, NEW)
            self.assertEqual(memory, NEW)
            with self.assertRaises(RuntimeError):
                m["field"](42, 4, b"test")

    def test_invalid_mac_and_encoding(self):
        m = self.m
        for invalid in ("001122334455", "FF1122334455", "02AABB", "invalid"):
            with self.assertRaises(RuntimeError):
                m["request_ids"](OLD, "", invalid)
        self.assertEqual(m["request_ids"](OLD, "TYTEST", "02:aa:bb:cc:dd:01"), NEW)
        padded = {1: b"ROCK\x00\x00", 3: b"02aabbccdd00"}
        self.assertEqual(m["request_ids"](padded, "TY", "02aabbccdd01"),
                         {1: b"TY\x00\x00\x00\x00", 3: b"02AABBCCDD01"})
        with self.assertRaises(RuntimeError):
            m["request_ids"](padded, "TOOLONG", "")

    def test_restore_if_second_write_fails(self):
        memory = OLD.copy()
        def field(fd, key, value=None):
            if value is not None:
                memory[key] = value
                if value == NEW[3]:
                    raise OSError
            return memory[key]
        self.m["field"] = field
        with self.assertRaises(RuntimeError):
            self.m["change_ids"](42, OLD, NEW)
        self.assertEqual(memory, OLD)

    def test_refuses_existing_device_before_open(self):
        self.m["AGENT"].mkdir()
        self.m["vendor"] = Mock()
        with self.assertRaises(RuntimeError):
            self.m["dispatch"]("3")
        self.m["vendor"].assert_not_called()

    def test_backup_confirmation_reboot_and_live_mac(self):
        m = self.m
        m.update(fresh=lambda: None, emmc=lambda: "cid", vendor=lambda **kwargs: contextlib.nullcontext(42),
                 read_ids=lambda fd: OLD, change_ids=Mock())
        self.inputs.extend(["TYTEST", "02AABBCCDD01", "no", "TYTEST", "02AABBCCDD01", "WRITE 02AABBCCDD00"])
        m["dispatch"]("3")
        m["change_ids"].assert_not_called()
        with patch("os.sync"):
            m["dispatch"]("3")
        m["change_ids"].assert_called_once_with(42, OLD, NEW)
        backup = m["RK_STATE"] / "pending.json"
        self.assertEqual(json.loads(backup.read_text())["original"]["1"], OLD[1].hex())
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(RuntimeError):
            m["dispatch"]("4")
        m["BOOT_ID"].write_text("new-boot")
        m["read_ids"] = lambda fd: NEW
        with self.assertRaises(RuntimeError):
            m["verify_boot"]()
        m["live_mac"] = lambda: "02AABBCCDD01"
        m["verify_boot"]()
