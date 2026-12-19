"""No production Cloud calls, service managers or real device paths."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "firmware/oec/rootfs/usr/local/bin/ty-factory-reset"
CODE = "024466881122"
DEVICE = {"mac": CODE, "id": "a" * 32}
URL = "https://example.invalid"


class FakeAdmin:
    def __init__(self):
        self.device = dict(DEVICE, serial=CODE, config_version=4, subscription_id="customer")
        self.row = dict(mac=CODE, claim_mode="mac", expires_at="2099-12-31T01:02:03Z",
                        subscription_id="customer")
        self.writes = []

    def call(self, action, body=None):
        if action == "devices/lookup":
            assert body == {"kind": "serial", "value": CODE}
            return {"device": self.device} if self.device else None
        if action == "devices/deactivate":
            self.writes.append(body)
            assert body == {"mac": CODE, "device_id": DEVICE["id"], "expected_version": 4,
                            "confirm": "DEACTIVATE_DEVICE"}
            self.device = None
            return {"ok": True, "enrollment": self.row}
        assert action == "enrollments"
        return {"enrollments": [self.row]}


class FactoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.cloud = FakeAdmin()
        self.f = runpy.run_path(str(TOOL))["main"].__globals__
        f = self.f
        for key in ("ETC", "AGENT", "LOCAL", "NETWORK", "DAE", "BOOT", "UPDATE",
                    "RUN", "SYSTEM", "NET", "TEMP", "LIB"):
            f[key] = self.root / key
            f[key].mkdir(mode=0o700)
        (f["RUN"] / "systemd/system").mkdir(parents=True)
        (f["NET"] / "eth0").mkdir()
        (f["NET"] / "eth0/address").write_text("02:44:66:88:11:22\n")
        (f["BOOT"] / "state").write_text("complete\n")
        (f["DAE"] / "config.dae").write_text(f["INITIAL"])
        (f["DAE"] / "ty-gateway").mkdir()
        (f["DAE"] / "ty-gateway/subscription.raw").write_text("secret")
        (f["DAE"] / "ty-gateway/node-probe-restore.json").write_text("secret")
        (f["DAE"] / "config.dae.ty-gateway-before").write_text("secret")
        (f["ETC"] / "agent.env").write_text(
            f"TY_AGENT_AUTO_ENROLL=1\nTY_AGENT_STATE_DIR={f['AGENT']}\nTY_CLOUD_URL={URL}:8443\n")
        (f["ETC"] / "local.env").write_text(f"TY_LOCAL_STATE_DIR={f['LOCAL']}\n")
        self.creds = f["AGENT"] / "credentials.json"
        self.creds.write_text(json.dumps(dict(device_id=DEVICE["id"], serial=CODE, mac=CODE,
                                                device_secret="secret", server=URL + ":8443")))
        (f["AGENT"] / "pending-enrollment.json").write_text("secret")
        (f["AGENT"] / "frpc-auto.toml").write_text("secret")
        (f["LOCAL"] / "local-admin.json").write_text("secret")
        (f["NETWORK"] / "lan.conf").write_text("secret")
        (f["NETWORK"] / "lan-transaction.json").write_text('{"pending":false}')
        self.backup = f["UPDATE"] / "backups/old/files"
        self.backup.mkdir(parents=True)
        (self.backup / "credentials.json").write_text("secret")
        (f["UPDATE"] / "current.json").write_text(json.dumps(
            dict(format_version=1, version="1.0.1", channel="pilot", backup_dir="old", previous={})))
        self.cache = f["LIB"] / "ty-gateway-dae"
        self.cache.mkdir()
        (self.cache / "2.1.1.deb").write_text("old")
        self.calls = []
        self.method = "auto"
        self.fail = False
        f.update(command=self.command, OWNER=os.getuid())
        sync = patch("os.sync")
        sync.start()
        self.addCleanup(sync.stop)

    def command(self, *args):
        self.calls.append(args)
        if args[0] == "systemctl":
            if args[1] == "show":
                return "disabled" if args[3] == "UnitFileState" else "inactive"
            if args[1] == "is-enabled":
                return "enabled"
            return ""
        if args[0] == "ip":
            return '[{"dev":"eth0"}]'
        if args[0] == "nmcli":
            return {"GENERAL.CON-UUID": "a" * 36, "ipv4.method": self.method,
                    "connection.autoconnect": "yes", "ipv4.ignore-auto-dns": "no",
                    "ipv4.dns": "", "ipv4.addresses": ""}[args[2]]
        assert args[0] == "/usr/bin/dae" and args[1] == "validate"
        if self.fail:
            raise RuntimeError("DAE validation failed")
        return ""

    def run_reset(self, typed=CODE):
        f = self.f
        with patch("builtins.input", return_value=typed), contextlib.redirect_stdout(io.StringIO()):
            identity, server = f["preflight"]()
            with f["exclusive"]():
                f["authorize"](self.cloud, identity, f["preflight"])
                f["seal"](identity, server)

    def test_seal(self):
        f = self.f
        (f["AGENT"] / "external-link").symlink_to(self.cache)
        self.run_reset()
        self.assertEqual(len(self.cloud.writes), 1)
        self.assertEqual(self.calls[-1], ("systemctl", "poweroff"))
        self.assertIn(("systemctl", "disable", "ty-gateway-lan.service", "dae.service"), self.calls)
        self.assertTrue((self.cache / "2.1.1.deb").is_file())
        self.assertFalse((f["BOOT"] / "factory.pending").exists())
        self.assertFalse(list(f["SYSTEM"].rglob("*.conf")))
        self.assertEqual(len(list(f["RUN"].rglob("*.conf"))), len(f["UNITS"]))
        self.assertEqual([p.name for p in f["AGENT"].iterdir()], [".initialized"])
        self.assertFalse(any(f["LOCAL"].iterdir()))
        self.assertFalse(any(f["NETWORK"].iterdir()))
        self.assertFalse(self.backup.exists())
        self.assertNotIn("backup_dir", json.loads((f["UPDATE"] / "current.json").read_text()))
        self.assertEqual((f["DAE"] / "ty-gateway/managed.dae").read_text(), f["DIRECT"])
        self.assertFalse(any(b"secret" in p.read_bytes() for p in self.root.rglob("*") if p.is_file()))
        self.assertFalse(any(a[1] in ("start", "restart", "reboot") for a in self.calls))

    def test_interrupted_wipe_can_resume_without_repeating_cloud_delete(self):
        self.fail = True
        with self.assertRaisesRegex(RuntimeError, "DAE validation"):
            self.run_reset()
        self.assertFalse(self.creds.exists())
        self.assertTrue((self.f["BOOT"] / "factory.pending").is_file())
        self.assertTrue(list(self.f["SYSTEM"].rglob("*.conf")))
        self.assertNotIn(("systemctl", "poweroff"), self.calls)
        self.fail = False
        self.run_reset()
        self.assertEqual(len(self.cloud.writes), 1)
        self.assertEqual(self.calls[-1], ("systemctl", "poweroff"))

    def test_incorrect_confirmation_never_revokes(self):
        with self.assertRaises(RuntimeError):
            self.run_reset("024466881123")
        self.assertEqual(self.cloud.writes, [])
        self.assertTrue(self.creds.exists())

    def test_same_mac_different_cloud_id(self):
        self.cloud.device["id"] = "b" * 32
        with self.assertRaises(RuntimeError):
            self.run_reset()
        self.assertEqual(self.cloud.writes, [])
        self.assertTrue(self.creds.exists())

    def test_unconfirmed_cloud_result(self):
        self.cloud.row["device_id"] = "another"
        with self.assertRaises(RuntimeError):
            self.run_reset()
        self.assertTrue(self.creds.exists())
        self.assertFalse(any(a[1] == "stop" for a in self.calls))

    def test_interrupted_cloud_commit(self):
        original = self.cloud.call
        def timeout(action, body=None):
            result = original(action, body)
            if action == "devices/deactivate":
                raise TimeoutError
            return result
        self.cloud.call = timeout
        with self.assertRaises(TimeoutError):
            self.run_reset()
        self.assertTrue(self.creds.exists())
        self.run_reset()
        self.assertEqual(len(self.cloud.writes), 1)

    def test_missing_or_expired_enrollment(self):
        self.cloud.device = None
        for key, value in [("mac", "024466881123"), ("expires_at", "2010-01-01T00:00:00Z"),
                           ("claimed_at", "2020"), ("claim_mode", "activation")]:
            with patch.dict(self.cloud.row, {key: value}), self.assertRaises(RuntimeError):
                self.run_reset()
        self.assertTrue(self.creds.exists())

    def test_static_address_and_pending_operations(self):
        self.method = "manual"
        with self.assertRaises(RuntimeError):
            self.run_reset()
        self.method = "auto"
        for p in (self.f["UPDATE"] / "pending.json", self.f["ETC"] / "frpc.toml",
                  self.f["NETWORK"] / "transaction.json"):
            p.write_text('{"phase":"applying"}')
            with self.assertRaises(RuntimeError):
                self.run_reset()
            p.unlink()
        self.assertEqual(self.cloud.writes, [])

    def test_concurrency_and_unsafe_state(self):
        with self.f["exclusive"](), self.assertRaises(BlockingIOError):
            self.run_reset()
        (self.f["UPDATE"] / "backups").rename(self.root / "save")
        (self.f["UPDATE"] / "backups").symlink_to(self.root / "save")
        with self.assertRaises(RuntimeError):
            self.run_reset()
        self.assertTrue(self.creds.exists())
        self.assertEqual(self.cloud.writes, [])

    def test_check_mode_offline(self):
        with patch("sys.argv", ["ty-factory-reset", "--check"]), patch("os.geteuid", return_value=0), \
                patch("os.umask"), patch("http.client.HTTPSConnection", side_effect=AssertionError), \
                contextlib.redirect_stdout(io.StringIO()):
            self.f["main"]()
        self.assertTrue(self.creds.exists())
        self.assertFalse(any(a[1] == "stop" for a in self.calls))

    def test_admin_session(self):
        origin = self.f["admin_origin"]
        self.assertEqual(origin(URL + "/", URL + ":8443"), URL)
        for bad in ("http://example.invalid", "https://other.invalid", URL + "/evil",
                    "https://me@example.invalid", URL + "?q", URL + "#frag", URL + "\nX: y"):
            with self.assertRaises((ValueError, RuntimeError)):
                origin(bad, URL + ":8443")
        admin = self.f["Admin"](URL)
        with patch("http.client.HTTPSConnection") as factory:
            conn = factory.return_value
            response = conn.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"authenticated":true}'
            response.getheader.return_value = "__Host-ty-admin=test; Secure; HttpOnly; Path=/"
            admin.call("login", {"password": "fixture"})
            response.status = 302
            with self.assertRaises(RuntimeError):
                admin.call("devices/lookup", {})
            self.assertEqual(conn.request.call_args.args[3]["Cookie"], "__Host-ty-admin=test")
            self.assertEqual(conn.request.call_args.args[3]["Origin"], URL)
            response.status = 204
            admin.logout()
            self.assertIsNone(admin.cookie)
            self.assertEqual(factory.call_count, 3)

    def test_matches_bootstrap(self):
        template = (ROOT / "scripts/bootstrap-oec.template.sh").read_text()
        for key, marker in (("INITIAL", "DAE_CONFIG"), ("DIRECT", "DAE_MANAGED")):
            expected = template.split("<<'" + marker + "'\n")[1].split("\n" + marker)[0] + "\n"
            self.assertEqual(expected, self.f[key])
