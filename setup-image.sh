#!/usr/bin/env bash
set -euo pipefail

archive="${1:-$(dirname -- "${BASH_SOURCE[0]}")/dist/ghana-internet-atlas.tar.zst}"
if [[ ! -f "$archive" ]]; then
    printf 'Archive not found: %s\n' "$archive" >&2
    exit 1
fi

root=()
if (( EUID != 0 )); then
    root=(sudo)
fi

packages=()
command -v docker >/dev/null || packages+=(docker.io)
command -v zstd >/dev/null || packages+=(zstd)
if (( ${#packages[@]} )); then
    if ! command -v apt-get >/dev/null; then
        echo 'Install Docker and Zstandard before importing the image.' >&2
        exit 1
    fi
    "${root[@]}" apt-get update
    "${root[@]}" apt-get install -y --no-install-recommends "${packages[@]}"
fi

zstd -t -- "$archive"

docker_cmd=(docker)
if ! docker info >/dev/null 2>&1; then
    if command -v systemctl >/dev/null && ! systemctl is-active --quiet docker; then
        "${root[@]}" systemctl start docker
    fi
    if ! docker info >/dev/null 2>&1; then
        docker_cmd=("${root[@]}" docker)
    fi
fi
"${docker_cmd[@]}" info >/dev/null
zstd -dc -- "$archive" | "${docker_cmd[@]}" image load
