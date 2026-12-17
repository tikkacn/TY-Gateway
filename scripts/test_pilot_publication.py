import base64
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

spec = importlib.util.spec_from_file_location("pilot", Path(__file__).with_name("publish-oec-pilot.py"))
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)
COMMIT = "1" * 40


class StubGitHub(pilot.GitHub):
    def __init__(self):
        super().__init__("unused")
        self.release = None
        self.writes = []
        self.tags = []
        self.bad_hash = False

    def api(self, path, body=None, method=None):
        if body:
            self.writes.append(path)
            if body.get("prerelease") is not True or body.get("make_latest") != "false":
                raise AssertionError("Release must always be Pilot")
        if path == "releases/latest":
            return {"tag_name": "v1.0.0"}
        if path == "git/matching-refs/tags/v1.0.1":
            return self.tags
        if path == "releases?per_page=100":
            return [self.release] if self.release else []
        if path == "releases":
            self.release = dict(body, id=9, assets=[], html_url="https://example.invalid/")
        elif path == "releases/9":
            if body is not None:
                assert method == "PATCH"
                self.release.update(body)
        elif path == "git/ref/tags/v1.0.1":
            return {"object": {"sha": COMMIT}}
        else:
            raise AssertionError(path)
        return self.release

    def request(self, path, data=None, method=None, upload=False):
        assert upload and path.startswith("releases/9/assets?name=")
        assert self.release["draft"]
        item = {"name": path.split("=")[-1], "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
        if self.bad_hash:
            item["digest"] = "wrong"
        self.release["assets"].append(item)
        return io.BytesIO(json.dumps(item).encode())


class PilotTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in pilot.ASSETS:
            (self.root / name).write_bytes(name.encode())
        self.gh = StubGitHub()

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
    def test_signature_and_key_mismatch(self):
        private = self.root / "temporary-test-key"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", private], check=True)
        private.chmod(0o600)
        public = subprocess.check_output(["openssl", "pkey", "-in", private, "-pubout"])
        msg = self.root / "manifest.json"
        msg.write_bytes(b'{"test":true}\n')
        with patch.object(pilot, "PUBLIC", public):
            pilot.sign(self.root, private)
        envelope = json.loads((self.root / "release.json").read_text())
        self.assertEqual(base64.b64decode(envelope["manifest"]), msg.read_bytes())
        self.assertEqual(len(base64.b64decode(envelope["signature"])), 64)
        (self.root / "release.json").unlink()
        with self.assertRaises(subprocess.CalledProcessError):
            pilot.sign(self.root, private)
        self.assertFalse((self.root / "release.json").exists())

    def test_pinned_zip_and_manifest(self):
        data = {name: (self.root / name).read_bytes() for name in pilot.ASSETS}
        del data["release.json"]
        data["commit.txt"] = COMMIT.encode()
        data["bootstrap-oec.sh"] = (
            f"fetch_sha256='{hashlib.sha256(data[pilot.FETCH]).hexdigest()}'\n"
            f"channel='pilot'\nrelease_version='1.0.1'\n"
            f"public_key_base64='{base64.b64encode(pilot.PUBLIC).decode()}'\n").encode()
        data["manifest.json"] = json.dumps({
            "format_version": 1, "product": "ty-gateway", "channel": "pilot", "version": "1.0.1",
            "platform": "linux-arm64", "artifact": "releases/1.0.1/" + pilot.OVERLAY,
            "size": len(data[pilot.OVERLAY]), "sha256": hashlib.sha256(data[pilot.OVERLAY]).hexdigest(),
            "published_at": "2026-12-17T00:00:00Z"}).encode()
        archive = self.root / "test.zip"
        with zipfile.ZipFile(archive, "w") as pack:
            for name, value in data.items():
                pack.writestr(name, value)
        out = self.root / "out"
        out.mkdir()
        with self.assertRaises(ValueError):
            pilot.unpack(archive, out, "0" * 64, COMMIT)
        with patch.object(pilot, "DEBS", {n: hashlib.sha256(data[n]).hexdigest() for n in pilot.DEBS}):
            pilot.unpack(archive, out, pilot.digest(archive), COMMIT)
        self.assertEqual(set(p.name for p in out.iterdir()), pilot.CANDIDATE)

    def test_only_verified_pilot_assets_are_published(self):
        with patch("sys.stdout", new_callable=io.StringIO):
            self.gh.publish(self.root, COMMIT)
        self.assertEqual(self.gh.writes, ["releases", "releases/9"])
        self.assertEqual({i["name"] for i in self.gh.release["assets"]}, pilot.ASSETS)
        self.assertFalse(self.gh.release["draft"])
        self.assertEqual(self.gh.release["name"], "v1.0.1 Preview")
        self.assertTrue(self.gh.release["prerelease"])
        self.assertEqual(self.gh.release["make_latest"], "false")
        with self.assertRaises(ValueError):
            self.gh.publish(self.root, COMMIT)

    def test_bad_digest_stops_at_draft(self):
        self.gh.bad_hash = True
        with self.assertRaises(ValueError):
            self.gh.publish(self.root, COMMIT)
        self.assertTrue(self.gh.release["draft"])

    def test_stable_draft_cannot_be_reused(self):
        self.gh.release = dict(draft=True, prerelease=False, name="v1.0.1", tag_name=pilot.TAG,
                               target_commitish=COMMIT)
        with self.assertRaises(ValueError):
            self.gh.publish(self.root, COMMIT)
        self.assertEqual(self.gh.writes, [])

    def test_tag_collision_stops_before_creation(self):
        self.gh.tags.append({"ref": "refs/tags/v1.0.1"})
        with self.assertRaises(ValueError):
            self.gh.publish(self.root, COMMIT)
        self.assertEqual(self.gh.writes, [])
