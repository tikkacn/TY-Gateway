"""Freeze the published OEC assets. Offline verification never executes package code."""
import argparse
import base64
import concurrent.futures
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
KEY = ROOT / "keys/ty-release-public.pem"
KEY_SHA = "78756e159ec392b52b146b049db79b0d94848ee10359841f58877aad192f1a3f"
LOCK = json.loads((HERE / "v1-lock.json").read_bytes())
SOURCE = "tikkacn/TY-Gateway"
PUBLIC = "tikkacn/TY-Gateway-Releases"
ORIGIN = "https://oec.uutec.net"
BUCKET = "ty-gateway-releases"
MENU = "ty-oec-menu.sh"
OVERLAY = "ty-gateway-oec-overlay.tar.gz"
INSTALL = "bootstrap-oec.sh"
VERIFY = "ty-release-fetch-linux-arm64"
REQUIRED = {OVERLAY, INSTALL, VERIFY, "release.json"}
ALLOWED = REQUIRED | {MENU, "dae-linux-arm64-v2.1.1.deb", "dae-linux-arm64-v2.1.3.deb"}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def verify(path, digest, size):
    check(path.is_file() and not path.is_symlink() and path.stat().st_size == size and sha(path) == digest,
          f"Unexpected bytes for {path.name}")


def download(url, path, size):
    subprocess.run(["curl", "--disable", "--proto", "=https", "--proto-redir", "=https", "-fsSL",
                    "--max-filesize", str(size), "--connect-timeout", "10", "--max-time", "200",
                    "--retry", "2", "-o", str(path), url], check=True)


def envelope(raw, channel, version, digest, size):
    check(sha(KEY) == KEY_SHA, "Unexpected release public key")
    env = json.loads(raw)
    data = base64.b64decode(env["manifest"], validate=True)
    sig = base64.b64decode(env["signature"], validate=True)
    check(env["format_version"] == 1 and len(sig) == 64 and len(data) < 65536, "Bad envelope")
    with tempfile.TemporaryDirectory() as tmp:
        msg, signature = Path(tmp) / "manifest", Path(tmp) / "sig"
        msg.write_bytes(data)
        signature.write_bytes(sig)
        subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", KEY,
                        "-in", msg, "-sigfile", signature], stdout=subprocess.DEVNULL, check=True)
    m = json.loads(data)
    check(m["version"] == version and m["product"] == "ty-gateway" and m["channel"] == channel
          and m["format_version"] == 1 and m["platform"] == "linux-arm64"
          and m["artifact"] == f"releases/{version}/{OVERLAY}" and m["size"] == size
          and m["sha256"] == digest, "Release does not match signed manifest")
    return m


def one(root, row, fetch, repo=SOURCE):
    check(repo in (SOURCE, PUBLIC), "Unknown repository")
    tag = row["tag_name"]
    check(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag) and not row["draft"], "Bad tag")
    directory = root / tag
    directory.mkdir(exist_ok=True)
    check(not directory.is_symlink(), "Unsafe release path")
    assets = {entry["name"]: entry for entry in row["assets"]}
    check(len(assets) == len(row["assets"]) and REQUIRED <= assets.keys() <= ALLOWED, "Unexpected assets")
    for name, a in assets.items():
        dst = directory / name
        size = a["size"]
        check(a["state"] == "uploaded" and re.fullmatch(r"sha256:[a-f0-9]{64}", a["digest"])
              and 0 < size < 512 << 20, "Invalid lock")
        if fetch and not dst.exists():
            with tempfile.TemporaryDirectory(dir=directory) as scratch:
                file = Path(scratch) / name
                download(f"https://github.com/{repo}/releases/download/{tag}/{name}", file, size)
                verify(file, a["digest"][7:], size)
                file.rename(dst)
        verify(dst, a["digest"][7:], size)
    channel = "pilot" if row["prerelease"] else "stable"
    envelope((directory / "release.json").read_bytes(), channel, tag[1:],
             assets[OVERLAY]["digest"][7:], assets[OVERLAY]["size"])
    script = (directory / INSTALL).read_text()
    check(f"fetch_sha256='{assets[VERIFY]['digest'][7:]}'" in script.splitlines(), "Wrong verifier")
    check(f"release_version='{tag[1:]}'" in script.splitlines(), "Wrong version")
    print("Verified", tag, channel, len(assets), "assets, local-kit:", "--package-dir)" in script, flush=True)


def snapshot(root, fetch=False, *, mirror_menu=None):
    root.mkdir(exist_ok=True, parents=True)
    check(not root.is_symlink(), "Unsafe directory")
    rows = LOCK["releases"]
    repo = SOURCE
    if mirror_menu is not None:
        # Only the standalone menu changes. Keep the original backup lock intact.
        repo = PUBLIC
        menu_hash = "sha256:" + hashlib.sha256(mirror_menu).hexdigest()
        rows = [{**r, "assets": [{**a, "size": len(mirror_menu), "digest": menu_hash}
                                 if a["name"] == MENU else a for a in r["assets"]]} for r in rows]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda r: one(root, r, fetch, repo), rows))
    for channel, raw in LOCK["channels"].items():
        m = json.loads(base64.b64decode(json.loads(raw)["manifest"]))
        check(m["channel"] == channel and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", m["version"]),
              "Unexpected channel")
        check((root / ("v" + m["version"]) / "release.json").read_bytes() == raw.encode(),
              "Index differs from frozen signed release")
        print("Preserving", channel, m["version"])


def probe():
    for channel, raw in LOCK["channels"].items():
        key = f"channels/{channel}/linux-arm64/latest.json"
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "index"
            try:
                download(ORIGIN + "/" + key, dest, 65536)
                print("R2", channel, "matches GitHub" if dest.read_bytes() == raw.encode()
                      else "differs, retain current object and review before writing")
            except subprocess.CalledProcessError as e:
                print("R2", channel, "read unavailable", e.returncode)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args()
    snapshot(args.directory, args.download)
    if args.probe:
        probe()
