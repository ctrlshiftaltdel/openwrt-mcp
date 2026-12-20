#!/bin/sh
# Build an opkg .ipk for openwrt-mcp without requiring the full OpenWrt C toolchain.
# Usage: ./mkipk.sh <binary> <version> [ipk-arch] [out-dir]
set -eu

BIN=${1:?usage: mkipk.sh <binary> <version> [arch] [out-dir]}
VERSION=${2:?usage: mkipk.sh <binary> <version> [arch] [out-dir]}
ARCH=${3:-x86_64}
OUTDIR=${4:-.}
PKG=openwrt-mcp
OUT="${OUTDIR}/${PKG}_${VERSION}_${ARCH}.ipk"

SRC=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$OUTDIR"
OUTDIR_ABS=$(cd "$OUTDIR" && pwd)
OUT="${OUTDIR_ABS}/${PKG}_${VERSION}_${ARCH}.ipk"

BUILD=$(mktemp -d "${TMPDIR:-/tmp}/mkipk.XXXXXX")
trap 'rm -rf "$BUILD"' EXIT

# ---- data.tar.gz: the files as they land on the router
DATA="$BUILD/data"
mkdir -p "$DATA/usr/bin" "$DATA/etc/init.d" "$DATA/etc/config" "$DATA/lib/upgrade/keep.d" \
         "$DATA/usr/lib/oui-httpd/rpc" "$DATA/usr/share/oui/menu.d"
install -m 0755 "$BIN"                               "$DATA/usr/bin/$PKG"
install -m 0755 "$SRC/files/etc/init.d/$PKG"         "$DATA/etc/init.d/$PKG"
install -m 0644 "$SRC/files/etc/config/$PKG"         "$DATA/etc/config/$PKG"
install -m 0644 "$SRC/files/lib/upgrade/keep.d/$PKG" "$DATA/lib/upgrade/keep.d/$PKG"

# GL.iNet web UI compatibility (inert on stock OpenWrt without oui-httpd).
install -m 0644 "$SRC/files/usr/lib/oui-httpd/rpc/$PKG" "$DATA/usr/lib/oui-httpd/rpc/$PKG"

VIEW_SRC="$SRC/ui/view.js"
if [ -f "$VIEW_SRC" ]; then
	mkdir -p "$DATA/www/views" "$DATA/www/i18n"
	gzip -9 -n -c "$VIEW_SRC" > "$DATA/www/views/gl-sdk4-ui-$PKG.common.js.gz"
	chmod 0644 "$DATA/www/views/gl-sdk4-ui-$PKG.common.js.gz"
	install -m 0644 "$SRC/files/usr/share/oui/menu.d/$PKG.json" "$DATA/usr/share/oui/menu.d/$PKG.json"
	for lang in "$SRC/files/www/i18n/gl-sdk4-ui-$PKG."*.json; do
		[ -f "$lang" ] && install -m 0644 "$lang" "$DATA/www/i18n/$(basename "$lang")"
	done
fi

# ---- control.tar.gz: metadata and maintainer scripts
CTRL="$BUILD/control"
mkdir -p "$CTRL"
cat > "$CTRL/control" <<EOF
Package: $PKG
Version: $VERSION
Depends: libc, ubus, ubox
Source: https://github.com/ctrlshiftaltdel/openwrt-mcp
License: MIT
Section: net
Architecture: $ARCH
Maintainer: Ian Williams (upstream), ctrlshiftaltdel (fork)
Description: Lightweight loopback-only MCP server hosted on OpenWrt.
 Exposes ubus, UCI, structured diagnostics, and logs to AI agents behind
 bearer auth, 3-level RBAC, TOTP MFA, local approvals, and auto-rollback.
EOF

# Never overwrite a live policy/token config on upgrade.
echo "/etc/config/$PKG" > "$CTRL/conffiles"

cat > "$CTRL/postinst" <<EOF
#!/bin/sh
[ -n "\${IPKG_INSTROOT:-}" ] && exit 0
/etc/init.d/$PKG enable
/etc/init.d/$PKG restart
exit 0
EOF

cat > "$CTRL/prerm" <<EOF
#!/bin/sh
[ -n "\${IPKG_INSTROOT:-}" ] && exit 0
/etc/init.d/$PKG stop >/dev/null 2>&1 || true
/etc/init.d/$PKG disable >/dev/null 2>&1 || true
exit 0
EOF
chmod 0755 "$CTRL/postinst" "$CTRL/prerm"

# Detect GNU tar vs BSD tar (macOS).
tar_czf() {
	out_tar="$1"
	shift
	if tar --version 2>/dev/null | grep -qi 'GNU tar'; then
		MTIME=${SOURCE_DATE_EPOCH:-0}
		tar --numeric-owner --owner=0 --group=0 --sort=name --mtime="@$MTIME" --format=gnu -czf "$out_tar" "$@"
	else
		COPYFILE_DISABLE=1 tar --uid 0 --gid 0 -czf "$out_tar" "$@"
	fi
}

(cd "$CTRL" && tar_czf "$BUILD/control.tar.gz" ./control ./conffiles ./postinst ./prerm)
(cd "$DATA" && tar_czf "$BUILD/data.tar.gz" ./*)
echo "2.0" > "$BUILD/debian-binary"

rm -f "$OUT"
(cd "$BUILD" && tar_czf "$OUT" ./debian-binary ./control.tar.gz ./data.tar.gz)

echo "$OUT"
