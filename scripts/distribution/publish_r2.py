"""One-time copy of reviewed public OEC releases to the existing TY R2 bucket."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import tempfile
import time

snap = runpy.run_path(str(Path(__file__).with_name("snapshot.py")))
check, lock = snap["check"], snap["LOCK"]
root, bucket = snap["ROOT"], snap["BUCKET"]
OLD_PILOT = "e0a21959876ebd19bf1b08d4324147c9abaca7d345f5e45e61b0ca7a3e29d360"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_public_mirror(menu):
    # These requests use only the public mirror. Neither credentials nor the old
    # source repository are available to a customer device.
    raw = "https://raw.githubusercontent.com/" + snap["PUBLIC"] + "/"
    expected = {"main/install": (root / "scripts/install-oec-menu.sh").read_bytes(),
                "main/menu/" + digest(menu) + ".sh": menu}
    for channel, data in lock["channels"].items():
        expected[f"release-index/channels/{channel}/linux-arm64/latest.json"] = data.encode()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "public"
        for name, data in expected.items():
            snap["download"](raw + name, path, len(data))
            check(path.read_bytes() == data, "Unexpected public file: " + name)
            print("Public readback", name, digest(data), flush=True)
    operator = runpy.run_path(str(root / "scripts/ty-oec"))
    check(operator["RELEASE_REPO"] == snap["PUBLIC"], "Unexpected menu repository")
    actual = operator["read_catalog"](operator["page"])
    wanted = operator["read_catalog"](lambda n: lock["releases"][(n-1)*100:n*100])
    check(actual == wanted, "Public version list does not match migration plan")
    print("Unauthenticated public menu catalog matches", len(wanted), "versions")


def make_plan(folder):
    build = runpy.run_path(str(root / "scripts/build-oec-menu.py"))["build"]
    menu = build()
    installer = (root / "scripts/install-oec-menu.sh").read_bytes()
    check(("local sha=" + digest(menu)).encode() in installer, "Unpinned launcher")
    paths = {}
    for row in lock["releases"]:
        version = row["tag_name"][1:]
        for asset in row["assets"]:
            name = asset["name"]
            if name == snap["MENU"]:
                continue
            path = folder / row["tag_name"] / name
            key = f"releases/{version}/{name}" if name == snap["OVERLAY"] else f"dist/v1/{version}/{name}"
            paths[key] = path
    paths["dist/v1/menu/" + digest(menu) + ".sh"] = menu
    catalog = [{**r, "assets": [a for a in r["assets"] if a["name"] != snap["MENU"]]}
               for r in lock["releases"]]
    paths["dist/v1/catalog.json"] = (json.dumps(catalog, separators=(",", ":")) + "\n").encode()
    for channel, data in lock["channels"].items():
        paths[f"channels/{channel}/linux-arm64/latest.json"] = data.encode()
    paths["install"] = installer
    return paths


def readback(key, data):
    with tempfile.TemporaryDirectory() as temporary:
        local = Path(temporary) / "check"
        for i in range(5):
            try:
                snap["download"](snap["ORIGIN"] + "/" + key, local, len(data))
                snap["verify"](local, digest(data), len(data))
                return
            except (ValueError, OSError, snap["subprocess"].CalledProcessError):
                if i == 4:
                    raise
                time.sleep(2 ** i)


def ensure(s3, key, data):
    # Only the exact old pilot pointer may move, to the verified 0.8.14
    # already served by GitHub. Never clobber an operator's newer object.
    try:
        info = s3.head_object(Bucket=bucket, Key=key)
    except Exception as e:
        if str(getattr(e, "response", {}).get("Error", {}).get("Code")) not in {"404", "NoSuchKey", "NotFound"}:
            raise
        condition = {"IfNoneMatch": "*"}
    else:
        if key == "channels/pilot/linux-arm64/latest.json":
            obj = s3.get_object(Bucket=bucket, Key=key, IfMatch=info["ETag"])
            previous = obj["Body"].read(65536)
            if digest(previous) == OLD_PILOT and data == lock["channels"]["pilot"].encode():
                condition = {"IfMatch": info["ETag"]}
            else:
                check(previous == data, "Pilot pointer changed, manual review required")
                condition = None
        else:
            check(info["ContentLength"] == len(data), "Existing object differs: " + key)
            condition = None
    if condition:
        mutable = key in ("install", "dist/v1/catalog.json") or key.startswith("channels/")
        typ = ("application/json" if key.endswith(".json") else
               "text/plain; charset=utf-8" if key == "install" or key.endswith(".sh") else
               "application/octet-stream")
        s3.put_object(Bucket=bucket, Key=key, Body=data, ContentType=typ,
                      CacheControl="no-cache" if mutable else "public, max-age=31536000, immutable", **condition)
    readback(key, data)


def client():
    import boto3
    from botocore.config import Config
    endpoint = os.environ["TY_R2_ENDPOINT"].rstrip("/")
    check(re.fullmatch(r"https://[0-9a-f]{32}(?:\.(?:eu|fedramp))?\.r2\.cloudflarestorage\.com", endpoint),
          "Expected a Cloudflare R2 account endpoint")
    return boto3.client("s3", endpoint_url=endpoint, region_name="auto",
                        aws_access_key_id=os.environ["TY_R2_ACCESS_KEY_ID"],
                        aws_secret_access_key=os.environ["TY_R2_SECRET_ACCESS_KEY"],
                        config=Config(request_checksum_calculation="when_required",
                                      response_checksum_validation="when_required"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--mirror", action="store_true",
                        help="Stage the public distribution repository instead of the historical backup")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--publish", action="store_true")
    mode.add_argument("--verify-public", action="store_true")
    args = parser.parse_args()
    menu = None
    if args.mirror:
        menu = runpy.run_path(str(root / "scripts/build-oec-menu.py"))["build"]()
        if args.download:
            verify_public_mirror(menu)
    snap["snapshot"](args.folder, args.download, mirror_menu=menu)
    objects = make_plan(args.folder)
    s3 = client() if args.publish else None
    for key, src in objects.items():
        data = src.read_bytes() if isinstance(src, Path) else src
        if s3:
            ensure(s3, key, data)
        elif args.verify_public:
            readback(key, data)
        print(key, len(data), digest(data), flush=True)
    print("Verified public R2 objects" if s3 or args.verify_public else "Offline plan only", len(objects))


if __name__ == "__main__":
    main()
