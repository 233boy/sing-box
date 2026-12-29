#!/usr/bin/env bash
# Linux, bubblewrap, Python 3, jq, curl, openssl, iproute2, sing-box with uTLS.
set -euo pipefail
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
core=${SING_BOX_BIN:-/usr/bin/sing-box}
test -x "$core"
# Only loopback, throwaway /etc and credentials. Port 443 belongs to the local TLS peer.
exec timeout 60 bwrap --unshare-user --uid 0 --gid 0 --cap-add CAP_NET_BIND_SERVICE \
    --unshare-net --unshare-pid --unshare-ipc --die-with-parent \
    --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib /lib64 --symlink usr/bin /bin \
    --dev /dev --proc /proc --tmpfs /etc --tmpfs /work --chdir /work \
    --ro-bind "$repo" /etc/sing-box/sh --ro-bind "$core" /etc/sing-box/bin/sing-box \
    --clearenv --setenv PATH /usr/bin --setenv HOME /work --setenv TMPDIR /work \
    --setenv ip 127.0.0.1 /usr/bin/python3 -Bu /etc/sing-box/sh/tests/anyreality.py
