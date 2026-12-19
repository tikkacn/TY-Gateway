"""Read-only R2 check for both existing update channels. Does not publish."""
import base64
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

m = runpy.run_path(str(Path(__file__).with_name("snapshot.py")))
origin = m["ORIGIN"]
for channel, expected in m["LOCK"]["channels"].items():
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "release.json"
        try:
            m["download"](f"{origin}/channels/{channel}/linux-arm64/latest.json", dest, 65536)
            raw = dest.read_bytes()
            metadata = json.loads(base64.b64decode(json.loads(raw)["manifest"], validate=True))
            manifest = m["envelope"](raw, channel, metadata["version"], metadata["sha256"], metadata["size"])
            m["check"](m["re"].fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", manifest["version"]) and
                       0 < manifest["size"] <= 512 << 20, "Unsafe manifest")
            print("R2 signed", channel, manifest["version"], "matches source", raw == expected.encode(),
                  hashlib.sha256(raw).hexdigest(), flush=True)
            m["download"](origin + "/" + manifest["artifact"], dest, manifest["size"])
            m["verify"](dest, manifest["sha256"], manifest["size"])
            print("R2 archive verified", channel, manifest["version"])
        except subprocess.CalledProcessError as exc:
            print("R2 channel not verified", channel, "exit code", exc.returncode)
            raise
