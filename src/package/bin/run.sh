#!/bin/sh
set -eu
umask 077
src="${RPKG_PKG_DIR:?}/bin/lanroute.xz"
runtime="${RPKG_RUNTIME_DIR:?}"
expected='@ELF_SHA256@'
# Bootstrap conservatively until configureResources reads MemTotal.
export GOMAXPROCS=1 GOMEMLIMIT=19MiB GOGC=60

# tmpfs survives a service restart, but can be reclaimed by the host.
# If no digest utility exists, always unpack the signed payload afresh.
hash() {
  sha256sum "$1" 2>/dev/null || busybox sha256sum "$1" 2>/dev/null ||
    /lxc/lxclower/bin/busybox sha256sum "$1" 2>/dev/null || /bin/busybox sha256sum "$1" 2>/dev/null
}
dst="$runtime/lanroute"
cache="$runtime/cache"
if hash /dev/null >/dev/null && [ ! -L "$cache" ] && mkdir -p "$cache"; then
  dst="$cache/lanroute"
  if [ -f "$dst" ] && [ ! -L "$dst" ] && [ -x "$dst" ] && sum=$(hash "$dst") && [ "${sum%% *}" = "$expected" ]; then
    exec "$dst"
  fi
fi
tmp="$runtime/lanroute.new"
trap 'rm -f "$tmp"' EXIT
rm -f "$dst" "$tmp"
extract() { "$@" "$src" >"$tmp" 2>/dev/null && test -s "$tmp"; }
if ! (extract xzcat || extract xz -dc || extract busybox xzcat || extract /lxc/lxclower/bin/busybox xzcat || extract /bin/busybox xzcat); then
  echo 'LanRoute: xz decompression failed. Check tmpfs space.' >&2
  exit 1
fi
if [ "$dst" = "$cache/lanroute" ]; then
  sum=$(hash "$tmp")
  if [ "${sum%% *}" != "$expected" ]; then
    echo 'LanRoute: binary checksum mismatch.' >&2
    exit 1
  fi
fi
chmod 700 "$tmp"
mv "$tmp" "$dst"
exec "$dst"
