#!/usr/bin/env python3
"""Publish only the pinned v1.0.1 Preview from its original signing host.

The private key stays on the host. No executable from the archive is run.
Requires Python 3.9+, OpenSSL 3, and GitHub Actions read + Contents write.
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile

REPO = "tikkacn/TY-Gateway"
TAG = "v1.0.1"
TITLE = TAG + " Preview"
OVERLAY = "ty-gateway-oec-overlay.tar.gz"
FETCH = "ty-release-fetch-linux-arm64"
PUBLIC = b"""-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAFKXVtbn5xBRUdVM9k/xrP4LQ7bdSsPM0TLmdCiKBgU0=
-----END PUBLIC KEY-----
"""
DEBS = {
    "dae-linux-arm64-v2.1.1.deb": "e7ecc9600df20163e90b9cab018f522e090996993c971ad0c271fb5b33c3a387",
    "dae-linux-arm64-v2.1.3.deb": "199e4fb7510e5af1f3bc4db6cc5204d6bd87772322a1eb70fbe6d0d992a7ab02",
}
CANDIDATE = {OVERLAY, FETCH, "bootstrap-oec.sh", "commit.txt", "manifest.json", *DEBS}
ASSETS = (CANDIDATE - {"commit.txt", "manifest.json"}) | {"release.json"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def unpack(archive, directory, sha256, commit):
    require(digest(archive) == sha256, "Unexpected candidate SHA-256")
    with zipfile.ZipFile(archive) as files:
        require(len(files.namelist()) == len(CANDIDATE) and set(files.namelist()) == CANDIDATE,
                "Unexpected candidate files")
        for info in files.infolist():
            require(0 < info.file_size < (128 << 20), "Unexpected file size")
            with files.open(info) as src, (directory / info.filename).open("xb") as dst:
                shutil.copyfileobj(src, dst)
    require((directory / "commit.txt").read_text().strip() == commit, "Wrong source revision")
    for name, pin in DEBS.items():
        require(digest(directory / name) == pin, "Incorrect DAE package")
    bootstrap = (directory / "bootstrap-oec.sh").read_text()
    for key, value in (("fetch_sha256", digest(directory / FETCH)), ("channel", "pilot"),
                       ("release_version", "1.0.1"), ("public_key_base64", base64.b64encode(PUBLIC).decode())):
        require(f"{key}='{value}'" in bootstrap.splitlines(), "Bootstrap pin mismatch")
    overlay = directory / OVERLAY
    manifest = json.loads((directory / "manifest.json").read_bytes())
    stamp = manifest.pop("published_at", "")
    require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", stamp) and manifest == {
        "format_version": 1, "product": "ty-gateway", "channel": "pilot", "version": "1.0.1",
        "platform": "linux-arm64", "artifact": "releases/1.0.1/" + OVERLAY,
        "size": overlay.stat().st_size, "sha256": digest(overlay)}, "Invalid Pilot manifest")


def sign(directory, private):
    require(private.is_file() and not private.is_symlink() and private.stat().st_mode & 0o077 == 0,
            "Expected an owner-only regular Ed25519 key file")
    manifest, signature = directory / "manifest.json", directory / "signature"
    public = directory / "public.pem"
    public.write_bytes(PUBLIC)
    # Neither credentials nor the key bytes are placed in arguments or build files.
    env = {"PATH": os.environ["PATH"]}
    subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", private,
                    "-in", manifest, "-out", signature], check=True, env=env)
    subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", public,
                    "-in", manifest, "-sigfile", signature], check=True, env=env,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    require(signature.stat().st_size == 64, "Invalid Ed25519 signature")
    bundle = {"format_version": 1, "manifest": base64.b64encode(manifest.read_bytes()).decode(),
              "signature": base64.b64encode(signature.read_bytes()).decode()}
    (directory / "release.json").write_text(json.dumps(bundle, separators=(",", ":")) + "\n")


class GitHub:
    def __init__(self, token):
        self.token = token

    def request(self, path, data=None, method=None, upload=False):
        host = "uploads.github.com" if upload else "api.github.com"
        req = urllib.request.Request(f"https://{host}/repos/{REPO}/{path}", data=data, method=method)
        # Never forward GitHub credentials to the signed artifact redirect.
        req.add_unredirected_header("Authorization", "Bearer " + self.token)
        req.add_header("Accept", "application/vnd.github+json")
        if data is not None:
            req.add_header("Content-Type", "application/octet-stream" if upload else "application/json")
        return urllib.request.urlopen(req, timeout=180)

    def api(self, path, body=None, method=None):
        data = json.dumps(body).encode() if body is not None else None
        with self.request(path, data, method) as response:
            return json.load(response)

    def download(self, args, archive):
        path = f"actions/artifacts/{args.artifact}"
        meta = self.api(path)
        require(meta["name"] == "oec-1.0.1-unsigned" and not meta["expired"]
                and meta["workflow_run"]["head_sha"] == args.commit
                and meta["digest"] == "sha256:" + args.sha256, "Unexpected GitHub artifact")
        run = self.api("actions/runs/" + str(meta["workflow_run"]["id"]))
        require(run["head_branch"] == "main" and run["conclusion"] == "success"
                and run["head_sha"] == args.commit and run["path"] == ".github/workflows/oec-pilot.yml",
                "An approved, successful Pilot build is required")
        with self.request(path + "/zip") as src, archive.open("xb") as dst:
            shutil.copyfileobj(src, dst)

    def publish(self, directory, commit):
        latest = self.api("releases/latest")["tag_name"]
        tags = self.api("git/matching-refs/tags/" + TAG)
        require(not any(tag["ref"] == "refs/tags/" + TAG for tag in tags), "Tag already exists")
        releases = self.api("releases?per_page=100")
        matches = [r for r in releases if r["tag_name"] == TAG]
        if matches:
            draft = matches[0]
        else:
            draft = self.api("releases", {
                "tag_name": TAG, "name": TITLE, "target_commitish": commit,
                "body": "仅供已登记设备试用。支持选择 DAE 版本和离线回退，尚待 OEC 实机转发验证。",
                "draft": True, "prerelease": True, "make_latest": "false"})
        require(draft["draft"] and draft["prerelease"] and draft["target_commitish"] == commit
                and draft["tag_name"] == TAG and draft["name"] == TITLE, "Release exists or is a different draft")
        path = f"releases/{draft['id']}"
        expected = {name: "sha256:" + digest(directory / name) for name in ASSETS}
        existing = {a["name"]: a["digest"] for a in draft["assets"]}
        require(existing.items() <= expected.items(), "Foreign or mismatched draft assets")
        for name in sorted(ASSETS - existing.keys()):
            with self.request(path + "/assets?name=" + name, (directory / name).read_bytes(),
                              upload=True) as response:
                require(json.load(response)["digest"] == expected[name], "Asset upload digest mismatch")
        check = self.api(path)
        require(check["draft"] and check["target_commitish"] == commit and check["tag_name"] == TAG
                and check["prerelease"] and check["name"] == TITLE
                and {a["name"]: a["digest"] for a in check["assets"]} == expected,
                "Draft failed verification")
        require(not any(t["ref"] == "refs/tags/" + TAG for t in self.api("git/matching-refs/tags/" + TAG)),
                "Tag appeared during upload. Inspect the draft")
        result = self.api(path, {"draft": False, "name": TITLE, "prerelease": True, "make_latest": "false"}, "PATCH")
        require(not result["draft"] and result["prerelease"] and result["tag_name"] == TAG
                and result["name"] == TITLE and self.api("git/ref/tags/" + TAG)["object"]["sha"] == commit
                and self.api("releases/latest")["tag_name"] == latest,
                "Check published tag and release state")
        print(result["html_url"])
        print("bootstrap-oec.sh SHA-256", expected["bootstrap-oec.sh"][7:])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=int)
    parser.add_argument("sha256")
    parser.add_argument("commit")
    args = parser.parse_args()
    require(re.fullmatch("[0-9a-f]{64}", args.sha256) and re.fullmatch("[0-9a-f]{40}", args.commit),
            "Invalid digest or revision")
    os.umask(0o077)
    require(shutil.which("openssl") and subprocess.check_output(["openssl", "version"]).startswith(b"OpenSSL 3."),
            "OpenSSL 3 is required for Ed25519 signing")
    key = Path(os.environ.get("TY_SIGNING_KEY") or input("本机签名私钥文件的绝对路径（不要输入私钥内容） ").strip())
    require(key.is_absolute() and key.is_file(), "Expected an absolute file path")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token and shutil.which("gh"):
        token = subprocess.run(["gh", "auth", "token", "--hostname", "github.com"], capture_output=True,
                               text=True).stdout.strip()
    if not token:
        require(sys.stdin.isatty(), "Provide GitHub authentication from the signing terminal")
        token = getpass.getpass("仅在本机输入 GitHub 令牌（Actions 读、Contents 写，不回显） ")
    gh = GitHub(token)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        archive = directory / "candidate.zip"
        gh.download(args, archive)
        unpack(archive, directory, args.sha256, args.commit)
        sign(directory, key)
        gh.publish(directory, args.commit)


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as error:
        sys.exit(f"GitHub HTTP {error.code}. Check permissions and the release draft before retrying.")
    except subprocess.CalledProcessError:
        sys.exit("Local signing or verification failed. Check OpenSSL and the original TY Gateway key.")
    except (ValueError, OSError, zipfile.BadZipFile) as error:
        sys.exit(f"Pilot publication stopped: {error}")
