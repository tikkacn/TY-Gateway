"""Populate the empty distribution repository without copying a source tree or history."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen

snap = runpy.run_path(str(Path(__file__).with_name("snapshot.py")))
repo, check, lock = snap["PUBLIC"], snap["check"], snap["LOCK"]


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True)


def api(endpoint):
    return json.loads(gh("api", "repos/" + repo + endpoint))


def edit(endpoint, method, **data):
    result = subprocess.check_output(["gh", "api", "--method", method, "repos/" + repo + endpoint,
                                      "--input", "-"], input=json.dumps(data).encode())
    return json.loads(result)


def upload(route, file):
    check(re.fullmatch(r"/releases/[0-9]+", route) and file.name in snap["ALLOWED"], "Invalid upload")
    url = "https://uploads.github.com/repos/" + repo + route + "/assets?name=" + file.name
    req = Request(url, data=file.read_bytes(), method="POST",
                  headers={"Content-Type":"application/octet-stream"})
    req.add_unredirected_header("Authorization", "Bearer " + os.environ["GH_TOKEN"])
    with urlopen(req, timeout=150) as response:
        result = json.load(response)
    check(result["state"] == "uploaded" and not verify_files([file], [result]), "Upload mismatch")


def observe(route, tag, files, draft):
    for delay in (0, 1, 2, 4, 8):
        time.sleep(delay)
        state = api(route)
        check(state["tag_name"] == tag, "Release tag changed")
        if state["draft"] == draft and not verify_files(files, state["assets"]):
            return state
    raise RuntimeError("Incomplete release: " + tag)


def verify_files(files, uploaded):
    expected = {f.name: ("sha256:" + snap["sha"](f), f.stat().st_size) for f in files}
    actual = {a["name"]: (a["digest"], a["size"]) for a in uploaded}
    check(len(actual) == len(uploaded) and all(expected.get(n) == v for n,v in actual.items()),
          "Unexpected or changed release attachment, aborting")
    return [p for p in files if p.name not in actual]


def copy(folder, tag_sha):
    check(re.fullmatch("[a-f0-9]{40}", tag_sha), "Expected distribution commit")
    meta = api("")
    check(meta["full_name"] == repo and not meta["private"] and meta["default_branch"] == "main",
          "Expected the public release-only repository")
    tree = api("/git/trees/" + tag_sha + "?recursive=1")
    check(not tree["truncated"] and all(item["type"] == "tree" or item["path"] in ("README.md","install")
          or re.fullmatch(r"menu/[0-9a-f]{64}\.sh", item["path"])
          or item["path"] == ".github/workflows/import.yml" for item in tree["tree"]),
          "Release tags must never point at a source code tree")
    menu = Path("menu/a7053affc127a4d081a242f51e22b51fa6ee494ca4178a432c4f08be69ac6e6a.sh")
    check(menu.is_file() and snap["sha"](menu) == menu.stem, "Incorrect distribution launcher")
    current = folder / snap["MENU"]
    current.write_bytes(menu.read_bytes())
    existing = {r["tag_name"]: r for r in api("/releases?per_page=100")}
    check(set(existing) <= {r["tag_name"] for r in lock["releases"]}, "Unrelated releases found")
    for row in reversed(lock["releases"]):
        tag = row["tag_name"]
        pilot = row["prerelease"]
        files = [current if a["name"] == snap["MENU"] else folder / tag / a["name"] for a in row["assets"]]
        if tag in existing:
            found = existing[tag]
        else:
            # Consume the POST result directly. The list endpoint can lag.
            found = edit("/releases", "POST", tag_name=tag, target_commitish=tag_sha,
                         draft=True, prerelease=pilot, name=tag + (" Preview" if pilot else " Stable"),
                         body="使用仓库首页的安装向导。历史安装器请配合本地安装包使用。")
        route = "/releases/" + str(found["id"])
        check(found["tag_name"] == tag and found["prerelease"] == pilot, "Channel mismatch")
        missing = verify_files(files, found["assets"])
        if found["draft"]:
            if found["target_commitish"] != tag_sha:
                # Resume only the known, empty initial draft after the workflow fix.
                check(found["id"] == 488836407 and tag == "v0.8.0" and not found["assets"]
                      and found["target_commitish"] == "cc94a36a3490fc371d7fe6a08de4b0b4a592dc63",
                      "Unexpected draft target")
                found = edit(route, "PATCH", target_commitish=tag_sha)
                check(found["draft"] and found["target_commitish"] == tag_sha, "Draft target changed")
            for file in missing:
                upload(route, file)
            ready = observe(route, tag, files, True)
            check(ready["prerelease"] == pilot and ready["target_commitish"] == tag_sha, "Draft changed")
            edit(route, "PATCH", draft=False, prerelease=pilot, make_latest=str(not pilot).lower())
        else:
            check(not missing, "Incomplete public release")
        result = observe(route, tag, files, False)
        check(result["prerelease"] == pilot, "Public release mismatch")
        print("Verified",tag,len(files),"public assets",flush=True)
    check(api("/releases/latest")["tag_name"] == "v1.0.0", "Latest must remain v1.0.0")


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    args=parser.parse_args()
    check(os.environ.get("GITHUB_REPOSITORY") == repo, "Run only inside the distribution repository")
    with tempfile.TemporaryDirectory() as tmp:
        snap["snapshot"](Path(tmp), True)
        copy(Path(tmp), args.target)
