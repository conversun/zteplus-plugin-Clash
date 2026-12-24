#!/bin/sh
set -eu
umask 077
src="${RPKG_PKG_DIR:?}/bin/lanroute.xz"
dst="${RPKG_RUNTIME_DIR:?}/lanroute"
tmp="$dst.new"
trap 'rm -f "$tmp"' EXIT
rm -f "$dst" "$tmp"
extract() { "$@" "$src" >"$tmp" 2>/dev/null && test -s "$tmp"; }
if ! (extract xzcat || extract xz -dc || extract busybox xzcat || extract /lxc/lxclower/bin/busybox xzcat || extract /bin/busybox xzcat); then
  echo 'LanRoute: xz decompression failed. Check tmpfs space.' >&2
  exit 1
fi
chmod 700 "$tmp"
mv "$tmp" "$dst"
export GOMAXPROCS=1 GOMEMLIMIT=19MiB GOGC=60
exec "$dst"
