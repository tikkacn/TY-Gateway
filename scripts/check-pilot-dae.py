"""Validate the actual upstream ARM64 binaries in a disposable workspace."""
import os
from pathlib import Path
import platform
import runpy
import subprocess
import sys
import tempfile

if platform.machine() not in ("aarch64", "arm64"):
    raise SystemExit("Native ARM64 required")

helper = runpy.run_path("firmware/oec/rootfs/usr/local/bin/ty-dae-switch")
env = helper["switch"].__globals__
with tempfile.TemporaryDirectory() as scratch:
    root = Path(scratch)
    env.update(CACHE=root / "cache", DAE=root / "dae", CONFIG=root / "config.dae",
               COMPAT=root / "compat", property_of_unit=lambda _: "inactive")
    env["service"] = lambda _: sys.exit("An inactive switch must not touch systemd")
    env["private_dir"](env["CACHE"])
    env["cache_packages"](Path(sys.argv[1]))
    units = []
    for v in env["PINS"]:
        package = env["CACHE"] / env["name"](v)
        d = root / v
        subprocess.run(["dpkg-deb", "-x", package, d], check=True)
        units.append((d / "usr/lib/systemd/system/dae.service").read_bytes())
        for name in ["geoip.dat", "geosite.dat"]:
            if not (d / "usr/share/dae" / name).is_file():
                raise SystemExit(f"Missing {name} in {v}")
    if units[0] != units[1]:
        raise SystemExit("Review differing systemd units before switching binaries")
    template = Path("scripts/bootstrap-oec.template.sh").read_text()
    initial = template.split("<<'DAE_CONFIG'\n")[1].split("\nDAE_CONFIG")[0]
    policy = template.split("<<'DAE_MANAGED'\n")[1].split("\nDAE_MANAGED")[0]
    (root / "ty-gateway").mkdir()
    (root / "ty-gateway/managed.dae").write_text(policy + "\n")
    env["CONFIG"].write_text(initial.replace("/etc/dae/", str(root) + "/") + "\n")
    # Match the bootstrap's private file modes. DAE rejects world-readable policies.
    env["CONFIG"].chmod(0o600)
    (root / "ty-gateway/managed.dae").chmod(0o600)
    env["COMPAT"].touch()
    env["DAE"].touch()
    # The switch preserves the geo data of either first-install selection.
    for first, other in (("2.1.3", "2.1.1"), ("2.1.1", "2.1.3")):
        os.environ["DAE_LOCATION_ASSET"] = str(root / first / "usr/share/dae")
        for version in (first, other, first):
            try:
                env["switch"](version)
            except subprocess.CalledProcessError as error:
                # This fixture has only a static direct config, no customer inputs.
                print(error.stdout.decode(errors="replace"), file=sys.stderr)
                raise
            if env["DAE"].read_bytes() != (root / version / "usr/bin/dae").read_bytes():
                raise SystemExit("Wrong DAE installed")
            print(env["run"](env["DAE"], "--version").splitlines()[0])
