"""Populate the empty distribution repository without copying a source tree or history."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

snap = runpy.run_path(str(Path(__file__).with_name("snapshot.py")))
repo, check, lock = snap["PUBLIC"], snap["check"], snap["LOCK"]


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True)


def api(endpoint):
    return json.loads(gh("api", "repos/" + repo + endpoint))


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
        if tag not in existing:
            title = tag + (" Preview" if pilot else " Stable")
            gh("release","create",tag,"--repo",repo,"--target",tag_sha,"--draft","--title",title,
               "--notes","使用仓库首页的安装向导。历史安装器请配合本地安装包使用。",
               *(["--prerelease"] if pilot else []))
            existing = {r["tag_name"]: r for r in api("/releases?per_page=100")}
        found = existing[tag]
        route = "/releases/" + str(found["id"])
        check(found["prerelease"] == pilot, "Channel mismatch")
        missing = verify_files(files, found["assets"])
        if found["draft"]:
            check(found["target_commitish"] == tag_sha, "Unexpected draft target")
            if missing:
                gh("release","upload",tag,*[str(p) for p in missing],"--repo",repo)
            check(not verify_files(files, api(route)["assets"]), "Incomplete draft")
            gh("api","--method","PATCH","repos/" + repo + route,"-F","draft=false",
               "-F","prerelease=" + str(pilot).lower(),"-f","make_latest=" + str(not pilot).lower())
        else:
            check(not missing, "Incomplete public release")
        result = api(route)
        check(not result["draft"] and result["prerelease"] == pilot and
              not verify_files(files,result["assets"]), "Public release mismatch")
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
