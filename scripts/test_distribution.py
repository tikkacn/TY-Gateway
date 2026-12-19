"""Exercise hard failure on content changes and transport-only failover."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SNAP = runpy.run_path(str(HERE / "distribution/snapshot.py"))


class Distribution(unittest.TestCase):
    def setUp(self):
        self.m = runpy.run_path(str(HERE / "ty-oec"))["main"].__globals__
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)
        self.rows = SNAP["LOCK"]["releases"]

    def test_catalog_from_r2(self):
        with patch("subprocess.check_output", return_value=json.dumps(self.rows).encode()) as read:
            rows = self.m["catalog"]()
        self.assertEqual(len(rows),16)
        self.assertEqual(rows[0][:2], ("1.0.1","pilot"))
        self.assertEqual(rows[1][:2], ("1.0.0","stable"))
        self.assertEqual(read.call_args.args[0][-1], "https://oec.uutec.net/dist/v1/catalog.json")

    def test_no_r2_and_no_legacy_repo(self):
        with patch("subprocess.check_output", side_effect=[subprocess.CalledProcessError(28, "curl"),
                                                           json.dumps(self.rows).encode()]) as read:
            versions = self.m["catalog"]()
        self.assertIn("TY-Gateway-Releases/releases?", read.call_args.args[0][-1])
        self.assertEqual(len(versions),16)

    def test_bad_catalog_or_certificate_no_fallback(self):
        for response in (b"{}", b"bad", subprocess.CalledProcessError(60,"curl")):
            with patch("subprocess.check_output", side_effect=[response]) as read:
                with self.assertRaises((ValueError,RuntimeError,subprocess.CalledProcessError)):
                    self.m["catalog"]()
                read.assert_called_once()

    def test_asset_network_fallback(self):
        calls = []
        def get(*cmd):
            calls.append(cmd[-1])
            cmd[-2].write_bytes(b"partial" if len(calls)==1 else b"ok")
            if len(calls)==1:
                raise subprocess.CalledProcessError(22, "curl")
        self.m["run"]=get
        dest=self.m["mirrored_file"](self.d,"1.0.0",self.m["OVERLAY"],hashlib.sha256(b"ok").hexdigest())
        self.assertEqual(dest.read_bytes(),b"ok")
        self.assertIn("oec.uutec.net/releases/1.0.0/",calls[0])
        self.assertIn("TY-Gateway-Releases/releases/download/v1.0.0/",calls[1])

    def test_corrupt_asset_preserves_destination(self):
        calls=[]
        def get(*cmd):
            calls.append(cmd[-1])
            cmd[-2].write_bytes(b"changed")
        self.m["run"]=get
        file=self.d/"release.json"
        file.write_bytes(b"existing")
        with self.assertRaises(RuntimeError):
            self.m["mirrored_file"](self.d,"1.0.0","release.json","0"*64)
        self.assertEqual(file.read_bytes(),b"existing")
        self.assertEqual(len(calls),1)

    def test_all_historical_bootstraps_use_offline_kit(self):
        self.m["get_asset"]=lambda d,r,n: (d/n).write_bytes(b"verified")
        self.m["fetch"]=lambda d,n,v: (d/n).write_bytes(b"official")
        for row in self.m["read_catalog"](lambda n:self.rows):
            with tempfile.TemporaryDirectory() as tmp:
                d=Path(tmp)
                self.assertEqual(self.m["local_kit"](d,row,"--package-dir)"),["--package-dir",d])
                for name in [self.m["VERIFIER"], self.m["OVERLAY"], "release.json","dae-linux-arm64-v2.1.1.deb"]:
                    self.assertTrue((d/name).is_file())
                if row[0]=="1.0.1":
                    self.assertTrue((d/"dae-linux-arm64-v2.1.3.deb").is_file())

    def test_locked_channel_signatures(self):
        for channel, version in (("pilot","0.8.14"),("stable","1.0.0")):
            raw=SNAP["LOCK"]["channels"][channel]
            row=next(r for r in self.rows if r["tag_name"]=="v"+version)
            archive=next(a for a in row["assets"] if a["name"]==SNAP["OVERLAY"])
            args=(channel,version,archive["digest"][7:],archive["size"])
            SNAP["envelope"](raw,*args)
            bad=json.loads(raw)
            bad["signature"]="A"*86+"=="
            with self.assertRaises(subprocess.CalledProcessError):
                SNAP["envelope"](json.dumps(bad),*args)
