#!/usr/bin/env bash
# Build a candidate without production signing credentials, network services or a channel update.
set -Eeuo pipefail
umask 077
cd "$(dirname "$0")/.."
[[ -z "$(git status --porcelain --untracked-files=normal)" ]] || { echo 'Clean checkout required' >&2; exit 2; }
out="$(realpath -m "${1:?Pass a new, private output directory outside the checkout}")"
mkdir -m 700 "$out"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
version=1.0.1
git rev-parse HEAD > "$out/commit.txt"

get_file() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --retry 3 --max-time 300 "$1" -o "$2"
}
for v in 2.1.1 2.1.3; do
  get_file "https://github.com/daeuniverse/dae/releases/download/v$v/dae-linux-arm64.deb" "$out/dae-linux-arm64-v$v.deb"
done
get_file 'https://github.com/fatedier/frp/releases/download/v0.71.0/frp_0.71.0_linux_arm64.tar.gz' "$work/frp.tar.gz"
echo "f33c293c275d8fc68c654b6fba8f10b2551d6463d09a9fc9cffb7227eae82266  $work/frp.tar.gz" | sha256sum -c -
tar -xOzf "$work/frp.tar.gz" frp_0.71.0_linux_arm64/frpc > "$work/frpc"
TY_AGENT_VERSION="$version" TY_RELEASE_GITHUB_REPO=tikkacn/TY-Gateway-Releases bash scripts/build-oec-agent.sh "$work/dist"
cp "$work/dist/ty-release-fetch-linux-arm64" "$out/"
bash scripts/build-oec-overlay.sh "$work/ty-gateway-oec-overlay" \
  "$work/dist/gateway-agent-linux-arm64" "$work/frpc" "$work/dist/dae-config-helper-linux-arm64" \
  "$work/dist/gateway-local-linux-arm64" "$out/ty-release-fetch-linux-arm64"
artifact="$out/ty-gateway-oec-overlay.tar.gz"
mv "$work/ty-gateway-oec-overlay.tar.gz" "$artifact"
go build -trimpath -o "$work/manifest" ./cmd/ty-release-manifest
"$work/manifest" create -artifact "$artifact" -channel pilot -version "$version" -output "$out/manifest.json"
python3 - "$out" <<'PY'
import hashlib, json, pathlib, runpy, sys
out = pathlib.Path(sys.argv[1])
release = runpy.run_path("scripts/ty-release-publish.py")
prep = runpy.run_path("scripts/prepare-oec-bootstrap.py")
dae = runpy.run_path("firmware/oec/rootfs/usr/local/bin/ty-dae-switch")
for version in dae["PINS"]:
    dae["verify"](out / dae["name"](version), version)
pub = pathlib.Path("keys/ty-release-public.pem").read_bytes()
if hashlib.sha256(pub).hexdigest() != prep["PINNED_KEY_SHA256"]:
    raise SystemExit("Wrong public key")
artifact = out / prep["ARTIFACT_NAME"]
release["audit_overlay"](artifact, pub)
fetch_hash = prep["check_fetch_matches_signed_archive"](out / prep["FETCH_NAME"], artifact)
script = prep["render_bootstrap_template"](prep["TEMPLATE"].read_text(),
    json.loads((out / "manifest.json").read_bytes()), fetch_hash, pub)
(out / "bootstrap-oec.sh").write_text(script)
PY
bash -n "$out/bootstrap-oec.sh"

# An isolated ephemeral test key exercises the signed envelope, archive and
# staged installer. Never upload this key or the test envelope.
openssl genpkey -algorithm ED25519 -out "$work/test.pem"
openssl pkey -in "$work/test.pem" -pubout -out "$work/test.pub"
"$work/manifest" sign -manifest "$out/manifest.json" -private-key "$work/test.pem" -output "$work/test.json"
"$work/manifest" verify -bundle "$work/test.json" -public-key "$work/test.pub" -artifact "$artifact"
# The lightweight OpenSSL signer must produce the exact same envelope as Go.
python3 - "$work" "$out" <<'SIGN_TEST'
import pathlib, runpy, shutil, sys
work, out = map(pathlib.Path, sys.argv[1:])
shutil.copyfile(out / "manifest.json", work / "manifest.json")
sign = runpy.run_path("scripts/publish-oec-pilot.py")["sign"]
sign.__globals__["PUBLIC"] = (work / "test.pub").read_bytes()
sign(work, work / "test.pem")
SIGN_TEST
cmp "$work/release.json" "$work/test.json"
echo 'OpenSSL and Go signed envelopes match.'
mkdir -m 700 "$work/cache"
go run ./cmd/ty-release-fetch stage-local -json -channel pilot -public-key "$work/test.pub" \
  -output-dir "$work/cache" -bundle "$work/test.json" -artifact "$artifact" > "$work/stage.json"
staged="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["staged"])' "$work/stage.json")"
(cd "$staged" && sha256sum --quiet -c SHA256SUMS)
cmp "$staged/payload/usr/local/bin/ty-dae-switch" firmware/oec/rootfs/usr/local/bin/ty-dae-switch
cmp "$staged/payload/usr/local/bin/ty-factory-reset" firmware/oec/rootfs/usr/local/bin/ty-factory-reset
(cd "$out" && sha256sum ./*)
echo 'Candidate verified. No production signature or tag created.'
