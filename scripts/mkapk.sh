#!/bin/sh
# Build authentic OpenWrt 25.12 .apk (apk-tools v3 ADB format) packages using
# the official OpenWrt SDK host `apk mkpkg` binary. Never renames .ipk to .apk.
#
# Usage:
#   ./scripts/mkapk.sh core <binary> <version> <arch> [out-dir]
#   ./scripts/mkapk.sh luci <version> [out-dir]
set -eu

MODE=${1:?usage: mkapk.sh core <binary> <version> <arch> [out-dir] | mkapk.sh luci <version> [out-dir]}
shift

APK_BIN=${APK_BIN:-apk}
if ! command -v "$APK_BIN" >/dev/null 2>&1; then
	echo "error: '$APK_BIN' not found. OpenWrt 25.12 APK packages must be built with apk-tools v3 (apk mkpkg) from the official OpenWrt 25.12 SDK." >&2
	echo "hint: set APK_BIN=/path/to/openwrt-sdk/staging_dir/host/bin/apk or run in GitHub Actions." >&2
	exit 1
fi
if ! ("$APK_BIN" mkpkg --help 2>&1 || true) | grep -q 'mkpkg'; then
	echo "error: '$APK_BIN' does not support 'mkpkg' (apk-tools v3 required)." >&2
	exit 1
fi

SRC=$(cd "$(dirname "$0")/.." && pwd)
BUILD=$(mktemp -d "${TMPDIR:-/tmp}/mkapk.XXXXXX")
trap 'rm -rf "$BUILD"' EXIT

DATA="$BUILD/data"
SCRIPTS="$BUILD/scripts"
mkdir -p "$DATA" "$SCRIPTS"

case "$MODE" in
	core)
		BIN=${1:?missing binary}
		VERSION=${2:?missing version}
		ARCH=${3:?missing arch}
		OUTDIR=${4:-.}
		PKG=openwrt-mcp
		APK_VER="${VERSION}-r1"
		mkdir -p "$OUTDIR"
		OUTDIR_ABS=$(cd "$OUTDIR" && pwd)
		OUT="${OUTDIR_ABS}/${PKG}-${APK_VER}.${ARCH}.apk"

		mkdir -p "$DATA/usr/bin" "$DATA/etc/init.d" "$DATA/etc/config" "$DATA/lib/upgrade/keep.d" \
			"$DATA/usr/lib/oui-httpd/rpc" "$DATA/usr/share/oui/menu.d"
		install -m 0755 "$BIN"                               "$DATA/usr/bin/$PKG"
		install -m 0755 "$SRC/files/etc/init.d/$PKG"         "$DATA/etc/init.d/$PKG"
		install -m 0644 "$SRC/files/etc/config/$PKG"         "$DATA/etc/config/$PKG"
		install -m 0644 "$SRC/files/lib/upgrade/keep.d/$PKG" "$DATA/lib/upgrade/keep.d/$PKG"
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

		cat > "$SCRIPTS/post-install" <<EOF
#!/bin/sh
[ -z "\${IPKG_INSTROOT:-}" ] || exit 0
/etc/init.d/$PKG enable
/etc/init.d/$PKG restart
exit 0
EOF
		cat > "$SCRIPTS/post-upgrade" <<EOF
#!/bin/sh
[ -z "\${IPKG_INSTROOT:-}" ] || exit 0
/etc/init.d/$PKG restart >/dev/null 2>&1 || true
exit 0
EOF
		cat > "$SCRIPTS/pre-deinstall" <<EOF
#!/bin/sh
[ -z "\${IPKG_INSTROOT:-}" ] || exit 0
/etc/init.d/$PKG stop >/dev/null 2>&1 || true
/etc/init.d/$PKG disable >/dev/null 2>&1 || true
exit 0
EOF
		chmod 0755 "$SCRIPTS/post-install" "$SCRIPTS/post-upgrade" "$SCRIPTS/pre-deinstall"

		rm -f "$OUT"
		"$APK_BIN" mkpkg \
			--info "name:$PKG" \
			--info "version:$APK_VER" \
			--info "description:Lightweight loopback-only MCP server hosted on OpenWrt" \
			--info "arch:$ARCH" \
			--info "license:MIT" \
			--info "origin:$PKG" \
			--info "url:https://github.com/ctrlshiftaltdel/openwrt-mcp" \
			--info "maintainer:Ian Williams (upstream), ctrlshiftaltdel (fork)" \
			--info "depends:libc ubus ubox" \
			--script "post-install:$SCRIPTS/post-install" \
			--script "post-upgrade:$SCRIPTS/post-upgrade" \
			--script "pre-deinstall:$SCRIPTS/pre-deinstall" \
			--files "$DATA" \
			--output "$OUT"
		echo "$OUT"
		;;

	luci)
		VERSION=${1:?missing version}
		OUTDIR=${2:-.}
		PKG=luci-app-openwrt-mcp
		ARCH=noarch
		APK_VER="${VERSION}-r1"
		mkdir -p "$OUTDIR"
		OUTDIR_ABS=$(cd "$OUTDIR" && pwd)
		OUT="${OUTDIR_ABS}/${PKG}-${APK_VER}.${ARCH}.apk"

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
		python3 "$SRC/scripts/po2lmo.py" \
			"$SRC/luci/po/zh_Hans/openwrt-mcp.po" \
			"$DATA/usr/lib/lua/luci/i18n/openwrt-mcp.zh-cn.lmo"
		chmod 0644 "$DATA/usr/lib/lua/luci/i18n/openwrt-mcp.zh-cn.lmo"

		cat > "$SCRIPTS/post-install" <<'EOF'
#!/bin/sh
rm -f /tmp/luci-indexcache*
rm -rf /tmp/luci-modulecache/
/etc/init.d/rpcd reload >/dev/null 2>&1 || /etc/init.d/rpcd restart >/dev/null 2>&1 || true
exit 0
EOF
		cp "$SCRIPTS/post-install" "$SCRIPTS/post-upgrade"
		cp "$SCRIPTS/post-install" "$SCRIPTS/post-deinstall"
		chmod 0755 "$SCRIPTS/post-install" "$SCRIPTS/post-upgrade" "$SCRIPTS/post-deinstall"

		rm -f "$OUT"
		"$APK_BIN" mkpkg \
			--info "name:$PKG" \
			--info "version:$APK_VER" \
			--info "description:Native LuCI management interface for OpenWrt MCP Server" \
			--info "arch:$ARCH" \
			--info "license:MIT" \
			--info "origin:$PKG" \
			--info "url:https://github.com/ctrlshiftaltdel/openwrt-mcp" \
			--info "maintainer:Ian Williams (upstream), ctrlshiftaltdel (fork)" \
			--info "depends:openwrt-mcp luci-base" \
			--script "post-install:$SCRIPTS/post-install" \
			--script "post-upgrade:$SCRIPTS/post-upgrade" \
			--script "post-deinstall:$SCRIPTS/post-deinstall" \
			--files "$DATA" \
			--output "$OUT"
		echo "$OUT"
		;;

	*)
		echo "unknown mode: $MODE (want core or luci)" >&2
		exit 1
		;;
esac
