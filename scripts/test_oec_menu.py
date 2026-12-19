import contextlib
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
OLD = {1: b"ROCK123", 3: bytes.fromhex("02AABBCCDD00")}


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
        for key in ("FETCH", "KEY", "AGENT", "RK", "FACTORY_HOLD"):
            m[key] = d / key
        m.update(ask=lambda q: self.inputs.pop(0), run=self.run, wired=lambda *args: (self.root / "eth0", "02AABBCCDD00"),
                 cloned=lambda _: None, vendor_values=lambda: ("ROCK123", "02AABBCCDD00"),
                 BOOT_FILES=(self.root / "armbianEnv.txt",), optional=lambda *args: "")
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
        self.inputs.extend(["02:aa:bb:cc:dd:00", "y"] * 3)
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
        self.inputs.extend(["02AABBCCDD00", ""] * 3 + ["no"])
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

    def test_only_read_requests_for_two_fields(self):
        m = self.m
        def ioctl(fd, cmd, buf, mutable):
            magic, item, length = struct.unpack_from("<IHH", buf)
            self.assertEqual((magic, fd, mutable, cmd, length), (0x56524551, 42, True, 0x40047601, 128))
            self.assertIn(item, (1, 3))
            struct.pack_into("<H", buf, 6, len(OLD[item]))
            buf[8:8+len(OLD[item])] = OLD[item]
            return 0
        with patch("fcntl.ioctl", side_effect=ioctl):
            for key in OLD:
                self.assertEqual(m["read_field"](42, key), OLD[key])
            with self.assertRaises(RuntimeError):
                m["read_field"](42, 4)
        source = (HERE / "ty-oec").read_text()
        self.assertNotIn("0x40047602", source)
        self.assertNotIn("O_RDWR", source)
        self.assertIn("os.open(RK, os.O_RDONLY", source)

    def test_check_rk_tool_mac(self):
        self.inputs.extend(["02-aa-bb-cc-dd-00", "02:aa:bb:cc:dd:01"])
        self.m["dispatch"]("2")
        self.m["dispatch"]("3")
        with self.assertRaises(RuntimeError):
            self.m["dispatch"]("3")
        self.run.assert_not_called()

    def test_no_vendor_no_guess(self):
        self.m["vendor_values"] = lambda: (None, None)
        self.m["dispatch"]("2")
        self.inputs.append("02:aa:bb:cc:dd:01")
        with self.assertRaises(RuntimeError):
            self.m["dispatch"]("4")
        self.run.assert_not_called()

    def test_random_or_mismatch_prevents_enrollment(self):
        self.m["cloned"] = lambda _: "random"
        with self.assertRaises(RuntimeError):
            self.m["dispatch"]("4")
        self.m["cloned"] = lambda _: None
        self.m["vendor_values"] = lambda: (None, "02AABBCCDD01")
        with self.assertRaises(RuntimeError):
            self.m["dispatch"]("5")
        self.inputs.append("02AABBCCDD00")
        self.m["vendor_values"] = lambda: (None, None)
        self.m["install_identity"]()
        self.run.assert_not_called()

    def test_redacted_boot_settings(self):
        path = self.m["BOOT_FILES"][0]
        path.write_text("console=tty1 ethaddr=02:AA:BB:CC:DD:00 key=secret\n"
                        "extraargs=mac_addr=02-aA-bB-cc-dD-02\n"
                        "# mac=02AABBCCDD03\n")
        self.assertEqual(list(self.m["boot_settings"]()), [(path, "02AABBCCDD00"), (path, "02AABBCCDD02")])
        self.inputs.append("")
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.m["dispatch"]("3")
        self.assertNotIn("secret", output.getvalue())

    def test_physical_interface_and_no_default_route(self):
        m = runpy.run_path(str(HERE / "ty-oec"))["main"].__globals__
        m["NET"] = self.root / "NET"
        nic = m["NET"] / "eth0"
        (nic / "device").mkdir(parents=True)
        (nic / "type").write_text("1")
        (nic / "address").write_text("02:aa:bb:cc:dd:00\n")
        with patch("subprocess.check_output", return_value=b"[]"):
            self.assertEqual(m["wired"](False), (nic, "02AABBCCDD00"))
            with self.assertRaises(RuntimeError):
                m["wired"]()
        with patch("subprocess.check_output", return_value=b'[{"dev":"eth0"}]'):
            self.assertEqual(m["wired"](), (nic, "02AABBCCDD00"))
        with patch("subprocess.check_output", return_value=b'[{"dev":"other"}]'):
            with self.assertRaises(RuntimeError):
                m["wired"]()
