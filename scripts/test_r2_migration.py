import io
import runpy
import unittest
from pathlib import Path
from unittest.mock import Mock

HERE = Path(__file__).resolve().parent / "distribution"


class TestMigration(unittest.TestCase):
    def setUp(self):
        self.m = runpy.run_path(str(HERE/"publish_r2.py"))["ensure"].__globals__
        self.m["readback"] = Mock()
        self.s3 = Mock()
        self.s3.head_object.return_value = {"ETag": '"old"', "ContentLength": 3}

    def test_transition_specific_pilot(self):
        self.s3.get_object.return_value = {"Body": io.BytesIO(b"old")}
        self.m["OLD_PILOT"] = self.m["digest"](b"old")
        self.m["ensure"](self.s3, "channels/pilot/linux-arm64/latest.json",
                         self.m["lock"]["channels"]["pilot"].encode())
        self.assertEqual(self.s3.put_object.call_args.kwargs["IfMatch"], '"old"')
        self.m["readback"].assert_called_once()

    def test_pilot_conflict(self):
        self.s3.get_object.return_value = {"Body": io.BytesIO(b"later")}
        with self.assertRaises(ValueError):
            self.m["ensure"](self.s3, "channels/pilot/linux-arm64/latest.json", b"new")
        self.s3.put_object.assert_not_called()

    def test_never_clobber_existing_stable(self):
        self.m["ensure"](self.s3,"channels/stable/linux-arm64/latest.json",b"old")
        self.s3.put_object.assert_not_called()
        self.m["readback"].assert_called_once()

    def test_missing_object_is_conditional(self):
        exc = Exception()
        exc.response={"Error":{"Code":"404"}}
        self.s3.head_object.side_effect=exc
        self.m["ensure"](self.s3,"install",b"new")
        self.assertEqual(self.s3.put_object.call_args.kwargs["IfNoneMatch"],"*")
        self.assertEqual(self.s3.put_object.call_args.kwargs["Bucket"],"ty-gateway-releases")

    def test_only_published_paths_and_entry_last(self):
        plan=self.m["make_plan"](Path("/tmp/unused"))
        self.assertEqual(list(plan)[-1],"install")
        self.assertEqual(len(plan),72)
        self.assertIn("releases/1.0.1/ty-gateway-oec-overlay.tar.gz",plan)
        self.assertFalse(any("private" in p or p.startswith("scripts/") for p in plan))

    def test_mirror_does_not_change_the_backup_or_other_assets(self):
        import json
        import tempfile
        from unittest.mock import patch
        snap = self.m["snap"]
        original = json.dumps(snap["LOCK"])
        menu = b"replacement operator menu"
        seen = {}

        def inspect(folder, row, fetch, repo):
            self.assertTrue(fetch)
            self.assertEqual(repo, snap["PUBLIC"])
            seen[row["tag_name"]] = row
            for raw in snap["LOCK"]["channels"].values():
                import base64
                ver = json.loads(base64.b64decode(json.loads(raw)["manifest"]))["version"]
                if row["tag_name"] == "v" + ver:
                    dst = folder / row["tag_name"]
                    dst.mkdir()
                    (dst / "release.json").write_text(raw)
        with tempfile.TemporaryDirectory() as tmp, patch.dict(snap["snapshot"].__globals__, one=inspect):
            snap["snapshot"](Path(tmp), True, mirror_menu=menu)
        self.assertEqual(json.dumps(snap["LOCK"]), original)
        self.assertEqual(len(seen), 16)
        changed = [(row["tag_name"], a["name"], b["digest"]) for row in snap["LOCK"]["releases"]
                   for a, b in zip(row["assets"], seen[row["tag_name"]]["assets"]) if a != b]
        self.assertEqual(changed, [("v1.0.1", snap["MENU"], "sha256:" + self.m["digest"](menu))])

    def test_mirror_rejects_changed_entry_before_downloading_assets(self):
        from unittest.mock import patch
        def damaged(url, path, size):
            self.assertEqual(url, "https://raw.githubusercontent.com/tikkacn/TY-Gateway-Releases/main/install")
            path.write_bytes(b"not the reviewed script")
        with patch.dict(self.m["snap"], download=damaged):
            with self.assertRaisesRegex(ValueError, "Unexpected public file"):
                self.m["verify_public_mirror"](b"menu")
