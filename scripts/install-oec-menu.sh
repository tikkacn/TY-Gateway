#!/bin/bash
# Stable entry point for the independent TY operator menu.
set -euo pipefail
install_menu() {
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
    umask 077
    local sha=d050e9c1c3f78b2bf03cd9c47e8791c183c6dbf4cdc8628353cae8362bdef2b4
    local url=https://github.com/tikkacn/TY-Gateway/releases/download/v1.0.1/ty-oec-menu.sh
    directory="$(mktemp -d)"
    trap 'rm -rf -- "$directory"' EXIT
    curl --disable --proto '=https' --proto-redir '=https' -fsSL --retry 2 --max-time 90 \
        "$url?v=${sha:0:12}" -o "$directory/menu.sh"
    echo "$sha  $directory/menu.sh" | sha256sum --check --status || {
        echo '菜单校验失败，未安装。请稍后重试。' >&2
        return 1
    }
    bash "$directory/menu.sh" </dev/tty
}
install_menu
