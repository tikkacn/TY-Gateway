"""ARM64 exercise of the published, signed temporary helper path. No live devices."""
from pathlib import Path
import platform
import runpy
import tempfile

assert platform.machine() in ("aarch64", "arm64")
m = runpy.run_path("scripts/ty-oec")["main"].__globals__
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    tool = root / "ty-release-fetch-linux-arm64"
    m.update(BIN=root, FETCH=tool, KEY=Path("keys/ty-release-public.pem").resolve())
    for version in ("1.0.0", "1.0.1"):
        pin, = [k for k, v in m["BUILDS"].items() if v in (version, version + " Preview")]
        m["PINS"][tool.name] = pin
        m["fetch"](root, tool.name, version)
        tool.chmod(0o700)
        with m["helper"]("ty-factory-reset") as path:
            assert path.is_file() and m["digest"](path) == m["TOOLS"]["ty-factory-reset"]
            assert m["digest"](path.with_name("ty-dae-switch")) == m["TOOLS"]["ty-dae-switch"]
            m["run"]("/usr/bin/python3", "-I", path, "--help")
        assert not path.exists()
        print("Verified signed temporary handoff tool with verifier", version)
