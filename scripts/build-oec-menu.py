#!/usr/bin/env python3
"""Bundle the local Python menu into one downloadable, install-and-run shell script."""
import hashlib
from pathlib import Path
import sys

def build():
    menu = Path(__file__).with_name("ty-oec").read_bytes()
    assert menu.endswith(b"\n") and b"\nTY_OEC_MENU_EOF\n" not in menu
    return (b"""#!/bin/bash
set -euo pipefail
install_ty_oec_menu() {
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
    [[ "$(id -u)" == 0 ]] || { echo 'Please run with sudo bash.' >&2; return 2; }
    [[ "$(uname -m)" == aarch64 || "$(uname -m)" == arm64 ]] || { echo 'ARM64 OEC required.' >&2; return 2; }
    [[ -x /usr/bin/python3 ]] || { echo 'Install python3 first.' >&2; return 2; }
    [[ -t 1 ]] && : </dev/tty || { echo 'Interactive terminal required.' >&2; return 2; }
    umask 077
    mkdir -p /usr/local/bin
    file="$(mktemp /usr/local/bin/.ty-oec.XXXXXXXX)"
    trap 'rm -f -- "$file"' EXIT
    cat > "$file" <<'TY_OEC_MENU_EOF'
""" + menu + b"""TY_OEC_MENU_EOF
    echo '""" + hashlib.sha256(menu).hexdigest().encode() + b"""  '"$file" | sha256sum --check --status
    /usr/bin/python3 -I "$file" --help >/dev/null
    chmod 0700 "$file"
    mv -fT -- "$file" /usr/local/bin/ty-oec
    trap - EXIT
    echo 'Installed. Next time run sudo ty-oec'
    exec /usr/local/bin/ty-oec </dev/tty
}
install_ty_oec_menu
""")


if __name__ == "__main__":
    Path(sys.argv[1]).write_bytes(build())
