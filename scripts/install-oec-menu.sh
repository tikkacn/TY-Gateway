#!/bin/bash
# Public installer. Never send a token from the OEC.
set -euo pipefail
install_menu() {
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
    umask 077
    local sha=a7053affc127a4d081a242f51e22b51fa6ee494ca4178a432c4f08be69ac6e6a
    local url status
    directory="$(mktemp -d)"
    trap 'rm -rf -- "$directory"' EXIT
    for url in "https://oec.uutec.net/dist/v1/menu/$sha.sh" \
               "https://raw.githubusercontent.com/tikkacn/TY-Gateway-Releases/main/menu/$sha.sh"; do
        if curl --disable --proto '=https' --proto-redir '=https' -fsSL --connect-timeout 8 \
                --max-filesize 1048576 --max-time 45 "$url" -o "$directory/menu.sh"; then
            echo "$sha  $directory/menu.sh" | sha256sum --check --status || {
                echo '菜单校验失败，已停止。' >&2
                return 1
            }
            bash "$directory/menu.sh" </dev/tty
            return
        else
            status=$?
            case "$status" in
                5|6|7|16|18|22|28|35|52|55|56|92) ;;
                *) return "$status" ;;
            esac
        fi
    done
    # Temporary compatibility for the existing public entry during staging.
    local previous=8f3a95cd551482f75fc24d3d7c9960e9fd63c0453ff9d82bc9e6fc9162e49fb1
    curl --disable --proto '=https' --proto-redir '=https' -fsSL --max-time 60 --max-filesize 1048576 \
        "https://github.com/tikkacn/TY-Gateway/releases/download/v1.0.1/ty-oec-menu.sh?v=${previous:0:12}" -o "$directory/menu.sh"
    echo "$previous  $directory/menu.sh" | sha256sum --check --status
    bash "$directory/menu.sh" </dev/tty
}
install_menu
