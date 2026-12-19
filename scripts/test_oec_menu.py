import base64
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


def release(version, preview=False, draft=False):
    names = ["release.json", "ty-gateway-oec-overlay.tar.gz", "ty-release-fetch-linux-arm64", "bootstrap-oec.sh"]
    if preview and version != "0.8.14":
        names.extend(["dae-linux-arm64-v2.1.1.deb", "dae-linux-arm64-v2.1.3.deb"])
    return dict(tag_name="v" + version, prerelease=preview, draft=draft, published_at="2026-01-01",
                assets=[dict(name=n, state="uploaded", size=20, digest="sha256:"+"a"*64) for n in names])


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
        self.original = runpy.run_path(str(HERE / "ty-oec"))["main"].__globals__
        m.update(page=lambda _: [release("1.1.9"), release("0.8.14", True), release("1.1.10", True)],
                 prepare_script=Mock(return_value=("bootstrap", "--dae-version)")), remember_install=Mock())
        m["catalog"] = lambda: m["read_catalog"](m["page"])
        m["local_kit"] = Mock(return_value=[])
        silence = contextlib.redirect_stdout(io.StringIO())
        silence.__enter__()
        self.addCleanup(silence.__exit__, None, None, None)

    def test_short_command_install_and_update(self):
        m = self.m
        command = m["BIN"] / "oec"
        menu = m["BIN"] / "ty-oec"
        temp = m["BIN"] / ".ty-oec.fixture"
        m["__file__"] = str(temp)
        with patch("shutil.which", return_value=None):
            for revision in ("first", "updated"):
                temp.write_text(revision)
                temp.chmod(0o700)
                m["save_menu"]()
                self.assertEqual(menu.read_text(), revision)
                self.assertEqual(menu.stat().st_mode & 0o777, 0o700)
                self.assertEqual(command.stat().st_mode & 0o777, 0o755)
                self.assertEqual(command.read_bytes(), m["OEC_COMMAND"])
        subprocess.run(["/bin/sh", "-n", command], check=True)

    def test_short_command_preserves_foreign_file_and_symlink(self):
        m = self.m
        command = m["BIN"] / "oec"
        temp = m["BIN"] / ".ty-oec.fixture"
        m["__file__"] = str(temp)
        temp.write_text("new")
        menu = m["BIN"] / "ty-oec"
        menu.write_text("old")
        with patch("shutil.which", return_value=None):
            command.write_text("other")
            with self.assertRaises(RuntimeError):
                m["save_menu"]()
            self.assertEqual(command.read_text(), "other")
            command.unlink()
            command.symlink_to(self.root / "missing")
            with self.assertRaises(RuntimeError):
                m["save_menu"]()
            self.assertTrue(command.is_symlink())
        with patch("shutil.which", return_value="/usr/bin/oec"):
            with self.assertRaises(RuntimeError):
                m["save_menu"]()
        self.assertEqual(menu.read_text(), "old")
        self.assertEqual(temp.read_text(), "new")

    def test_short_command_rollback(self):
        m = self.m
        temp = m["BIN"] / ".ty-oec.fixture"
        m["__file__"] = str(temp)
        temp.touch()
        with patch("shutil.which", return_value=None), patch("os.replace", side_effect=OSError):
            with self.assertRaises(OSError):
                m["save_menu"]()
        self.assertFalse((m["BIN"] / "oec").exists())

    def test_shell_bundle_has_exact_python_and_no_unquoted_expansion(self):
        file = runpy.run_path(str(HERE / "build-oec-menu.py"))["build"]()
        subprocess.run(["bash", "-n"], input=file, check=True)
        installer = HERE / "install-oec-menu.sh"
        self.assertIn(hashlib.sha256(file).hexdigest(), installer.read_text())
        subprocess.run(["bash", "-n", installer], check=True)
        payload = file.split(b"<<'TY_OEC_MENU_EOF'\n")[1].split(b"\nTY_OEC_MENU_EOF\n")[0] + b"\n"
        self.assertEqual(payload, (HERE / "ty-oec").read_bytes())
        self.assertIn(hashlib.sha256(payload).hexdigest().encode(), file)
        subprocess.run(["/usr/bin/python3", "-I", HERE / "ty-oec", "--help"], stdout=subprocess.PIPE, check=True)

    def mock_install(self):
        m = self.m
        m.update(check_version=Mock(), apply_dae=Mock(), dae_binary=Mock(return_value="candidate"))
        self.dae_rows = [self.official("2.1.3"), self.official("2.1.2"), self.official("2.1.1")]
        m["dae_api"] = Mock(side_effect=lambda url: self.dae_rows[0] if url == "/latest" else self.dae_rows)
        self.m["page"] = Mock(side_effect=self.m["page"])
        orig = self.m["page"]
        def named(n):
            rows = orig(n)
            for release in rows:
                for a in release["assets"]:
                    if a["name"] in m["PINS"] and a["name"].endswith(".deb"):
                        a["digest"] = "sha256:" + m["PINS"][a["name"]]
            return rows
        m["page"] = Mock(side_effect=named)
        return m

    def official(self, version):
        item = release(version)
        item["assets"] = [dict(name="dae-linux-arm64.deb",size=20,state="uploaded",
                               digest="sha256:" + self.m["DAE_PINS"].get(version, "b"*64))]
        return item

    def test_wizard_early_exit(self):
        m = self.mock_install()
        confirm = Mock()
        for answers in (["0"], ["y","n"], ["",""], ["", "y","0"], ["n","0"]):
            self.inputs.extend(answers)
            self.assertIsNone(m["install"](confirm))
        self.assertFalse(self.inputs)
        for fn in (m["page"], m["dae_api"], m["prepare_script"], self.run, confirm):
            fn.assert_not_called()

    def test_fresh_install_order_and_native_dae(self):
        m = self.mock_install()
        confirm = Mock()
        self.inputs.extend(["", "y", "2", "1", "y"])
        self.assertEqual(m["install"](confirm), "done")
        confirm.assert_called_once()
        m["dae_api"].assert_called_once_with("/latest")
        self.assertEqual(m["prepare_script"].call_args.args[-1][:2], ("1.1.10","pilot"))
        self.run.assert_called_once_with("bash","bootstrap","--dae-version","2.1.3")
        m["dae_binary"].assert_not_called()
        m["check_version"].assert_called_once_with(m["DAE_BIN"],"2.1.3")
        self.assertFalse(self.inputs)

    def test_stable_latest_and_historical_manual(self):
        m = self.mock_install()
        for answers, ty, dae in ((["n","1","1","y"],"1.1.9","2.1.3"),
                                 (["y","y","3","v0.8.14","2","2","y"],"0.8.14","2.1.2"),
                                 (["y","y","3","1","2","v2.1.2","y"],"1.1.10","2.1.2")):
            self.inputs.extend(answers)
            m["dispatch"]("4")
            self.assertEqual(m["prepare_script"].call_args.args[-1][0], ty)
            self.run.assert_called_with("bash","bootstrap")
            m["apply_dae"].assert_called_with("candidate", dae)
        self.assertFalse(self.inputs)

    def test_dae_select_latest_manual_and_pagination(self):
        m = self.mock_install()
        bad = self.official("9.0.9")
        bad["prerelease"] = True
        other = self.official("9.0.8")
        other["assets"][0]["digest"] = None
        arm = self.official("4.0.0")
        arm["assets"][0]["name"] = "dae-linux-amd64.deb"
        m["dae_api"] = Mock(side_effect=[[bad,other,arm]*3+[self.official("2.9.9")],
                                         [self.official("2.10.0")]])
        self.inputs.extend(["2","1"])
        self.assertEqual(m["select_dae"]()[0],"2.10.0")
        self.assertEqual(m["dae_api"].call_count, 2)
        m["dae_api"] = Mock(return_value=bad)
        self.inputs.extend(["1"])
        with self.assertRaises(RuntimeError):
            m["select_dae"]()
        changed = self.official("2.1.3")
        changed["assets"][0]["digest"] = "sha256:"+"0"*64
        with self.assertRaises(RuntimeError):
            m["dae_release"](changed)

    def test_cancel_no_download_or_persistent_changes(self):
        m = self.mock_install()
        confirm = Mock()
        for answers in (["n","3","0"], ["n","1","0"], ["n","2","2","0"], ["n","2","1","n"]):
            self.inputs.extend(answers)
            self.assertIsNone(m["install"](confirm))
        for fn in (m["prepare_script"],m["dae_binary"],self.run,confirm):
            fn.assert_not_called()
        self.inputs.extend(["n","1","2","2.1.1;id"])
        with self.assertRaises(RuntimeError):
            m["install"](confirm)
        self.run.assert_not_called()

    def test_identity_changes_after_confirmation(self):
        m = self.mock_install()
        m["vendor_values"] = Mock(side_effect=[("SN1",None),("SN2",None)])
        self.inputs.extend(["y","y","1","1","y"])
        with self.assertRaisesRegex(RuntimeError, "已变化"):
            m["install"]()
        self.run.assert_not_called()

    def test_confirmed_only_after_explicit_yes(self):
        m = self.mock_install()
        m["vendor_values"] = lambda: (None,None)
        self.inputs.extend(["", "n"])
        m["dispatch"]("4")
        m["page"].assert_not_called()
        self.run.assert_not_called()

    def test_incomplete_preparation_and_failed_binary(self):
        m = self.mock_install()
        def boot(*cmd):
            (m["BOOT"]/"state").write_text("complete")
            raise subprocess.CalledProcessError(3,cmd)
        self.run.side_effect = boot
        self.inputs.extend(["n","1","1","y"])
        m["apply_dae"].side_effect = RuntimeError("invalid DAE")
        with self.assertRaisesRegex(RuntimeError, "TY 已安装"):
            m["install"]()
        m["apply_dae"].assert_called_once()
        m["remember_install"].assert_called_once()

    def test_deb_size_hash_metadata_and_elf(self):
        from test_dae_switch import make_deb
        m = self.original
        version = "2.9.1"
        pin = make_deb(self.root, version)
        pkg = self.root / f"dae-linux-arm64-v{version}.deb"
        m["run"] = lambda *cmd: cmd[-2].write_bytes(pkg.read_bytes())
        size = pkg.stat().st_size
        for bad, pattern in [((version,pin,size+1),"校验失败"), ((version,"0"*64,size),"校验失败"),
                             (("2.9.0",pin,size),"架构或版本"), ((version,pin,size),"ARM64")]:
            with self.assertRaisesRegex(RuntimeError,pattern):
                m["dae_binary"](self.root,bad)

    def test_inactive_dae_validation_and_rollback(self):
        m = self.m
        binary = self.root / "candidate"
        binary.write_bytes(b"new")
        dae = self.root / "dae"
        dae.write_bytes(b"old")
        config = self.root / "config.dae"
        config.touch()
        (self.root / "ty-gateway").mkdir()
        (self.root / "ty-gateway/managed.dae").touch()
        m.update(DAE_BIN=dae, DAE_CONFIG=config, UPDATE=self.root/"update",
                 LOCKS=[self.root / "lock"], validate_dae=Mock(), optional=lambda *a:"active")
        with self.assertRaises(RuntimeError):
            m["apply_dae"](binary,"2.1.2")
        m["optional"] = lambda *a:"inactive"
        m["validate_dae"].side_effect=[None,RuntimeError("bad config")]
        with self.assertRaisesRegex(RuntimeError,"bad config"):
            m["apply_dae"](binary,"2.1.2")
        self.assertEqual(dae.read_bytes(),b"old")
        m["validate_dae"].side_effect=None
        m["apply_dae"](binary,"2.1.2")
        self.assertEqual(dae.read_bytes(),b"new")
        self.run.assert_not_called()

    def test_exact_release_by_id_and_version(self):
        self.inputs.extend(["2", "1.1.9", "v1.1.9", "0", "", "999", "v1.2.3/other", "v0.0.5"])
        for _ in range(3):
            self.assertEqual(self.m["select_release"]("6")[:2], ("1.1.9", "stable"))
        for _ in range(2):
            self.assertIsNone(self.m["select_release"]("6"))
        for _ in range(3):
            with self.assertRaises(RuntimeError):
                self.m["select_release"]("6")

    def test_pagination_and_channel_isolation(self):
        pages = [[{"draft": True}] * 99 + [release("1.1.9")],
                 [release("1.1.10"), release("2.0.0", True), release("9.0.0", True, True)]]
        self.m["page"] = lambda n: pages[n-1]
        self.assertEqual(self.m["select_release"]("4")[:2], ("2.0.0", "pilot"))
        self.assertEqual(self.m["select_release"]("5")[:2], ("1.1.10", "stable"))
        with self.assertRaises(RuntimeError):
            self.m["select_release"]("5", "1.1.10")
        pages[1].clear()
        with self.assertRaises(RuntimeError):
            self.m["select_release"]("4")

    def test_partial_catalog_never_treated_as_latest(self):
        def page(n):
            if n == 1:
                return [release("1.0.1")] * 100
            raise OSError
        self.m["page"] = page
        with self.assertRaises(RuntimeError):
            self.m["select_release"]("5")
        self.run.assert_not_called()

    def test_skip_invalid_tags_missing_packages_and_drafts(self):
        bad = release("5.0.0")
        bad["assets"][0]["digest"] = None
        missing = release("5.0.1")
        missing["assets"].pop()
        test = [bad, missing, release("0.5.0"), release("8.0.1", True, True), release("bad/../../0"),
                release("5.0.2-rc1"), release("1.02.1"), release("99.0.0", True, True)]
        self.m["page"] = lambda _: test
        self.assertEqual([r[0] for r in self.m["catalog"]()], ["0.5.0"])

    def test_upgrade_guards(self):
        self.m.update(existing=lambda: None, installed=lambda: "1.1.9", stage=Mock(return_value=self.root))
        self.inputs.extend(["3", "0.8.14", "2", "1", "y"])
        for _ in range(2):
            with self.assertRaises(RuntimeError):
                self.m["dispatch"]("11")
        self.run.assert_not_called()
        self.m["dispatch"]("11")
        args = self.run.call_args.args
        self.assertEqual(args[1:6], ("apply-local", "--channel", "pilot", "--expect-version", "1.1.10"))

    def test_receipt_tracks_verifier(self):
        m = self.original
        m.update(BOOT=self.root / "BOOT", FETCH=self.root / "fetch", KEY=self.root / "public")
        m["KEY"].write_bytes(m["PUB"])
        m["FETCH"].write_bytes(b"verified executable")
        m["remember_install"](("2.0.0", "stable", {m["VERIFIER"]: m["digest"](m["FETCH"])}))
        self.assertEqual(m["installed"](), "2.0.0")
        m["FETCH"].write_bytes(b"different executable")
        self.assertEqual(m["installed"](), "未知版本")

    def test_future_installer_must_match_signed_template(self):
        m = self.original
        prep = runpy.run_path(str(HERE / "prepare-oec-bootstrap.py"))
        source = prep["TEMPLATE"].read_text()
        for channel in ("pilot", "stable"):
            version = "2.3.4"
            row = version, channel, {m["VERIFIER"]: "f" * 64, m["SCRIPT"]: "1" * 64}
            data = prep["render_bootstrap_template"](source, {"channel":channel,"version":version},
                                                      "f"*64, m["PUB"], channel=="stable")
            script = self.root / "bootstrap"
            script.write_text(data)
            m.update(get_asset=lambda *a: script, verify_bundle=lambda *a: {},
                     signed_sources=lambda *a: {"bootstrap_template":hashlib.sha256(source.encode()).hexdigest()})
            self.assertEqual(m["prepare_script"](self.root, row)[1], data)
            script.write_text(data + "\necho unexpected\n")
            with self.assertRaises(RuntimeError):
                m["prepare_script"](self.root, row)
            script.write_text(data.replace("2.3.4", "3.0.0"))
            with self.assertRaises(RuntimeError):
                m["prepare_script"](self.root, row)

    def test_manifest_must_be_signed_and_bound_to_tag(self):
        m = self.original
        raw = {"format_version":1, "product":"ty-gateway", "platform":"linux-arm64",
               "channel":"pilot", "version":"1.2.3", "sha256":"a"*64, "size":123,
               "artifact":"releases/1.2.3/" + m["OVERLAY"]}
        row = ("1.2.3", "pilot", {m["OVERLAY"]: "a"*64})
        file = self.root / "bundle"
        file.write_text(json.dumps({"format_version":1, "signature":base64.b64encode(bytes(64)).decode(),
                                   "manifest":base64.b64encode(json.dumps(raw).encode()).decode()}))
        m["get_asset"] = lambda *args: file
        with self.assertRaises(RuntimeError):
            m["verify_bundle"](self.root, row)
        with patch("subprocess.run"):
            self.assertEqual(m["verify_bundle"](self.root, row), raw)
            for invalid in [("1.2.4","pilot",row[2]), ("1.2.3","stable",row[2]),
                            ("1.2.3","pilot",{m["OVERLAY"]:"b"*64})]:
                with self.assertRaises(RuntimeError):
                    m["verify_bundle"](self.root, invalid)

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
        self.inputs.extend(["0", "0"])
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
        (m["BIN"] / "ty-dae-switch").touch()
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
        self.inputs.extend(["", "n"])
        self.m["dispatch"]("4")
        self.run.assert_not_called()

    def test_random_or_mismatch_prevents_enrollment(self):
        self.inputs.append("")
        self.m["cloned"] = lambda _: "random"
        with self.assertRaises(RuntimeError):
            self.m["dispatch"]("4")
        self.m["cloned"] = lambda _: None
        self.m["vendor_values"] = lambda: (None, "02AABBCCDD01")
        self.inputs.append("n")
        with self.assertRaises(RuntimeError):
            self.m["dispatch"]("4")
        self.inputs.append("y")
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
