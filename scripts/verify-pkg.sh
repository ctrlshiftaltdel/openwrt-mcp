#!/bin/sh
# Verify built binaries, IPK packages, and APK packages (arch, static linking,
# file inventory, permissions, and conffiles).
#
# Usage:
#   ./scripts/verify-pkg.sh bin <binary> <amd64|arm64>
#   ./scripts/verify-pkg.sh ipk-core <file.ipk> <expected-arch>
#   ./scripts/verify-pkg.sh ipk-luci <file.ipk>
#   ./scripts/verify-pkg.sh apk-core <file.apk> <expected-arch>
#   ./scripts/verify-pkg.sh apk-luci <file.apk>
set -eu

MODE=${1:?missing mode}
shift

check_elf() {
	bin="$1"
	arch="$2"
	python3 - "$bin" "$arch" <<'PY'
import struct, sys
path, arch = sys.argv[1], sys.argv[2]
with open(path, "rb") as f:
    data = f.read(64)
    if data[:4] != b"\x7fELF":
        sys.exit(f"{path}: not an ELF binary")
    if data[4] != 2 or data[5] != 1:
        sys.exit(f"{path}: expected 64-bit little-endian ELF")
    e_machine = struct.unpack("<H", data[18:20])[0]
    want = {"amd64": 62, "x86_64": 62, "arm64": 183, "aarch64_cortex-a53": 183}[arch]
    if e_machine != want:
        sys.exit(f"{path}: ELF e_machine={e_machine}, want {want} for {arch}")
    e_phoff = struct.unpack("<Q", data[32:40])[0]
    e_phentsize, e_phnum = struct.unpack("<HH", data[54:58])
    f.seek(e_phoff)
    for _ in range(e_phnum):
        ph = f.read(e_phentsize)
        p_type = struct.unpack("<I", ph[:4])[0]
        if p_type == 3:  # PT_INTERP -> dynamically linked
            sys.exit(f"{path}: dynamically linked (PT_INTERP present); expected static CGO_ENABLED=0 binary")
print(f"OK binary: {path} (static 64-bit ELF for {arch})")
PY
}

case "$MODE" in
	bin)
		check_elf "$1" "$2"
		;;

	ipk-core)
		IPK="$1"
		ARCH="$2"
		TMP=$(mktemp -d "${TMPDIR:-/tmp}/verify-ipk.XXXXXX")
		trap 'rm -rf "$TMP"' EXIT
		tar -xzf "$IPK" -C "$TMP"
		[ "$(cat "$TMP/debian-binary")" = "2.0" ] || { echo "bad debian-binary"; exit 1; }
		mkdir -p "$TMP/ctrl" "$TMP/data"
		tar -xzf "$TMP/control.tar.gz" -C "$TMP/ctrl"
		grep -qx "Package: openwrt-mcp" "$TMP/ctrl/control"
		grep -qx "Architecture: $ARCH" "$TMP/ctrl/control"
		grep -qx "/etc/config/openwrt-mcp" "$TMP/ctrl/conffiles"
		[ -x "$TMP/ctrl/postinst" ] && [ -x "$TMP/ctrl/prerm" ]
		tar -xzf "$TMP/data.tar.gz" -C "$TMP/data"
		for f in usr/bin/openwrt-mcp etc/init.d/openwrt-mcp etc/config/openwrt-mcp lib/upgrade/keep.d/openwrt-mcp; do
			[ -f "$TMP/data/$f" ] || { echo "missing $f in $IPK"; exit 1; }
		done
		[ -x "$TMP/data/usr/bin/openwrt-mcp" ] || { echo "binary not executable"; exit 1; }
		[ -x "$TMP/data/etc/init.d/openwrt-mcp" ] || { echo "init.d not executable"; exit 1; }
		check_elf "$TMP/data/usr/bin/openwrt-mcp" "$ARCH"
		echo "OK ipk-core: $IPK ($ARCH)"
		;;

	ipk-luci)
		IPK="$1"
		TMP=$(mktemp -d "${TMPDIR:-/tmp}/verify-ipk-luci.XXXXXX")
		trap 'rm -rf "$TMP"' EXIT
		tar -xzf "$IPK" -C "$TMP"
		mkdir -p "$TMP/ctrl" "$TMP/data"
		tar -xzf "$TMP/control.tar.gz" -C "$TMP/ctrl"
		grep -qx "Package: luci-app-openwrt-mcp" "$TMP/ctrl/control"
		grep -qx "Architecture: all" "$TMP/ctrl/control"
		tar -xzf "$TMP/data.tar.gz" -C "$TMP/data"
		for f in \
			usr/libexec/rpcd/openwrt-mcp \
			usr/share/luci/menu.d/luci-app-openwrt-mcp.json \
			usr/share/rpcd/acl.d/luci-app-openwrt-mcp.json \
			www/luci-static/resources/view/services/openwrt-mcp.js \
			usr/lib/lua/luci/i18n/openwrt-mcp.zh-cn.lmo; do
			[ -f "$TMP/data/$f" ] || { echo "missing $f in $IPK"; exit 1; }
		done
		[ -x "$TMP/data/usr/libexec/rpcd/openwrt-mcp" ] || { echo "rpcd script not executable"; exit 1; }
		echo "OK ipk-luci: $IPK"
		;;

	apk-core|apk-luci)
		APK="$1"
		ARCH=${2:-noarch}
		APK_BIN=${APK_BIN:-apk}
		# Reject disguised .ipk / gzip-tar files containing debian-binary!
		if tar -tzf "$APK" 2>/dev/null | grep -q 'debian-binary'; then
			echo "error: $APK is a disguised .ipk, NOT an authentic OpenWrt 25.12 APK!" >&2
			exit 1
		fi
		# Verify ADB v3 magic header ("ADB.") or verify with apk adbdump.
		python3 - "$APK" <<'PY'
import sys
with open(sys.argv[1], "rb") as f:
    head = f.read(16)
# apk-tools v3 ADB packages start with "ADB" (e.g. "ADBd", "ADBc", "ADB.") or gzip/zstd wrapping ADB.
if not (head[:3] == b"ADB" or head[:2] == b"\x1f\x8b" or head[:4] == b"\x28\xb5\x2f\xfd"):
    sys.exit(f"{sys.argv[1]}: unexpected APK magic {head[:4]!r}")
PY
		if ! command -v "$APK_BIN" >/dev/null 2>&1; then
			echo "error: '$APK_BIN' not found for APK content verification" >&2
			exit 1
		fi
		DUMP=$("$APK_BIN" adbdump "$APK")
		if [ -z "$DUMP" ]; then
			echo "error: '$APK_BIN adbdump $APK' produced empty output" >&2
			exit 1
		fi
		echo "$DUMP" | grep -q "arch: $ARCH" || { echo "APK arch mismatch (want $ARCH)" >&2; exit 1; }
		if [ "$MODE" = "apk-core" ]; then
			echo "$DUMP" | grep -q "name: openwrt-mcp" || { echo "APK missing package/binary name: openwrt-mcp" >&2; exit 1; }
			echo "$DUMP" | grep -q "name: usr/bin" || { echo "APK missing dir usr/bin" >&2; exit 1; }
			echo "$DUMP" | grep -q "name: etc/init.d" || { echo "APK missing dir etc/init.d" >&2; exit 1; }
			echo "$DUMP" | grep -q "name: etc/config" || { echo "APK missing dir etc/config" >&2; exit 1; }
		else
			echo "$DUMP" | grep -q "name: luci-app-openwrt-mcp" || { echo "APK missing package name: luci-app-openwrt-mcp" >&2; exit 1; }
			echo "$DUMP" | grep -q "openwrt-mcp.zh-cn.lmo" || { echo "APK missing zh-cn.lmo translation" >&2; exit 1; }
			echo "$DUMP" | grep -q "openwrt-mcp.js" || { echo "APK missing LuCI view JS" >&2; exit 1; }
		fi
		echo "OK $MODE: $APK ($ARCH)"
		;;

	*)
		echo "unknown verify mode: $MODE" >&2
		exit 1
		;;
esac
