#!/bin/sh
# Build the standalone luci-app-openwrt-mcp .ipk (architecture: all).
# Usage: ./scripts/mkipk-luci.sh <version> [out-dir]
set -eu

VERSION=${1:?usage: mkipk-luci.sh <version> [out-dir]}
OUTDIR=${2:-.}
PKG=luci-app-openwrt-mcp
ARCH=all

SRC=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$OUTDIR"
OUTDIR_ABS=$(cd "$OUTDIR" && pwd)
OUT="${OUTDIR_ABS}/${PKG}_${VERSION}_${ARCH}.ipk"

BUILD=$(mktemp -d "${TMPDIR:-/tmp}/mkipk-luci.XXXXXX")
trap 'rm -rf "$BUILD"' EXIT

DATA="$BUILD/data"
mkdir -p \
	"$DATA/usr/libexec/rpcd" \
	"$DATA/usr/share/luci/menu.d" \
	"$DATA/usr/share/rpcd/acl.d" \
	"$DATA/www/luci-static/resources/view/services" \
	"$DATA/usr/lib/lua/luci/i18n"

install -m 0755 "$SRC/luci/usr/libexec/rpcd/openwrt-mcp" "$DATA/usr/libexec/rpcd/openwrt-mcp"
install -m 0644 "$SRC/luci/usr/share/luci/menu.d/luci-app-openwrt-mcp.json" "$DATA/usr/share/luci/menu.d/luci-app-openwrt-mcp.json"
install -m 0644 "$SRC/luci/usr/share/rpcd/acl.d/luci-app-openwrt-mcp.json" "$DATA/usr/share/rpcd/acl.d/luci-app-openwrt-mcp.json"
install -m 0644 "$SRC/luci/www/luci-static/resources/view/services/openwrt-mcp.js" "$DATA/www/luci-static/resources/view/services/openwrt-mcp.js"

# Compile Simplified Chinese LuCI translation (.po -> .lmo).
python3 "$SRC/scripts/po2lmo.py" \
	"$SRC/luci/po/zh_Hans/openwrt-mcp.po" \
	"$DATA/usr/lib/lua/luci/i18n/openwrt-mcp.zh-cn.lmo"
chmod 0644 "$DATA/usr/lib/lua/luci/i18n/openwrt-mcp.zh-cn.lmo"

CTRL="$BUILD/control"
mkdir -p "$CTRL"
cat > "$CTRL/control" <<EOF
Package: $PKG
Version: $VERSION
Depends: openwrt-mcp, luci-base
Source: https://github.com/ctrlshiftaltdel/openwrt-mcp
License: MIT
Section: luci
Architecture: $ARCH
Maintainer: Ian Williams (upstream), ctrlshiftaltdel (fork)
Description: Native LuCI management interface for OpenWrt MCP Server.
 Displays service status, clients, policies, MFA status, pending approval
 counts, auto-rollback countdown, resource usage, and audit records.
EOF

cat > "$CTRL/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
rm -f /tmp/luci-indexcache*
rm -rf /tmp/luci-modulecache/
/etc/init.d/rpcd reload >/dev/null 2>&1 || /etc/init.d/rpcd restart >/dev/null 2>&1 || true
exit 0
EOF

cat > "$CTRL/postrm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
rm -f /tmp/luci-indexcache*
rm -rf /tmp/luci-modulecache/
/etc/init.d/rpcd reload >/dev/null 2>&1 || /etc/init.d/rpcd restart >/dev/null 2>&1 || true
exit 0
EOF
chmod 0755 "$CTRL/postinst" "$CTRL/postrm"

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

(cd "$CTRL" && tar_czf "$BUILD/control.tar.gz" ./control ./postinst ./postrm)
(cd "$DATA" && tar_czf "$BUILD/data.tar.gz" ./*)
echo "2.0" > "$BUILD/debian-binary"

rm -f "$OUT"
(cd "$BUILD" && tar_czf "$OUT" ./debian-binary ./control.tar.gz ./data.tar.gz)

echo "$OUT"
