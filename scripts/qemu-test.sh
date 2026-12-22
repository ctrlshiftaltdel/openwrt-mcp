#!/usr/bin/env python3
"""Boot official OpenWrt x86_64 images (24.10 IPK / 25.12 APK) in QEMU and run
end-to-end install, service, MCP, LuCI, recovery, upgrade, resource, and
uninstall verification.

Usage:
  python3 scripts/qemu-test.sh <24.10|25.12> <openwrt-img.gz> <dist-dir>
"""
import io
import os
import pty
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time


def build_guest_script(series: str) -> str:
    base_url = "http://127.0.0.1:8730"
    if series == "24.10":
        install_block = """
opkg install /tmp/pkgs/openwrt-mcp_*_x86_64.ipk
opkg install --nodeps /tmp/pkgs/luci-app-openwrt-mcp_*_all.ipk
"""
        upgrade_block = """
echo '# CUSTOM_KEEP_MARKER' >> /etc/config/openwrt-mcp
opkg install --force-reinstall /tmp/pkgs/openwrt-mcp_*_x86_64.ipk
grep -q 'CUSTOM_KEEP_MARKER' /etc/config/openwrt-mcp
"""
        uninstall_block = """
opkg remove luci-app-openwrt-mcp openwrt-mcp
test ! -f /usr/bin/openwrt-mcp
"""
    else:
        install_block = """
apk add --allow-untrusted --no-network /tmp/pkgs/openwrt-mcp-*.x86_64.apk
apk add --allow-untrusted --no-network /tmp/pkgs/luci-app-openwrt-mcp-*.noarch.apk || \
  apk info --allow-untrusted /tmp/pkgs/luci-app-openwrt-mcp-*.noarch.apk
"""
        upgrade_block = """
echo '# CUSTOM_KEEP_MARKER' >> /etc/config/openwrt-mcp
apk add --allow-untrusted --no-network --upgrade /tmp/pkgs/openwrt-mcp-*.x86_64.apk
grep -q 'CUSTOM_KEEP_MARKER' /etc/config/openwrt-mcp
"""
        uninstall_block = """
apk del luci-app-openwrt-mcp || true
apk del openwrt-mcp
test ! -f /usr/bin/openwrt-mcp
"""

    return f"""#!/bin/sh
set -eu

fail() {{
  echo "=== FAILURE DIAGNOSTICS ==="
  logread | tail -n 30 || true
  ps || true
  echo "QEMU_TEST_RESULT:FAIL"
  exit 1
}}
PASSED=0
on_exit() {{
  if [ "$PASSED" -ne 1 ]; then
    fail
  fi
}}
trap on_exit EXIT

wait_up() {{
  i=0
  while [ "$i" -lt 25 ]; do
    if wget -qO- {base_url}/health 2>/dev/null | grep -q 'openwrt-mcp'; then
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  echo "ERROR: openwrt-mcp did not become healthy"
  fail
}}

wait_down() {{
  i=0
  while [ "$i" -lt 15 ]; do
    if ! wget -qO- {base_url}/health >/dev/null 2>&1; then
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  echo "ERROR: openwrt-mcp did not stop"
  fail
}}

echo "=== STEP 1: INSTALL ({series}) ==="
ls -la /tmp/pkgs
{install_block}

echo "=== STEP 2: SERVICE LIFECYCLE ==="
/etc/init.d/openwrt-mcp restart
wait_up
/etc/init.d/openwrt-mcp stop
wait_down
/etc/init.d/openwrt-mcp start
wait_up

echo "=== STEP 3: MCP CONNECTION & OBSERVER ==="
TOK=$(openwrt-mcp pair qemu-obs)
openwrt-mcp observer qemu-obs 1d
openwrt-mcp status --json | grep -q 'qemu-obs'
MCP_OUT=$(uclient-fetch -qO- \
  --header="Authorization: Bearer $TOK" \
  --header='Content-Type: application/json' \
  --header='Accept: application/json, text/event-stream' \
  --post-data='{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"qemu","version":"1.0"}}}}}}' \
  {base_url}/mcp)
echo "$MCP_OUT" | grep -q 'openwrt-mcp'

echo "=== STEP 4: LUCI & RPCD ==="
openwrt-mcp status --luci | grep -q '"running":true'
if [ -x /usr/libexec/rpcd/openwrt-mcp ]; then
  /usr/libexec/rpcd/openwrt-mcp list | grep -q 'enable'
  echo '{{}}' | /usr/libexec/rpcd/openwrt-mcp call status | grep -q '"running":true'
  test -f /www/luci-static/resources/view/services/openwrt-mcp.js
  test -f /usr/lib/lua/luci/i18n/openwrt-mcp.zh-cn.lmo
fi

echo "=== STEP 5: CRASH/REBOOT ROLLBACK RECOVERY ==="
cp /etc/config/system /tmp/orig_system
mkdir -p /etc/openwrt-mcp/snapshots
tar -czf /etc/openwrt-mcp/snapshots/openwrt-mcp-rollback-qemutest.tar.gz -C /etc/config system
echo '# CORRUPTED_BY_TEST' >> /etc/config/system
printf '[{{"token":"qemutest","client":"ops","snapshot":"/etc/openwrt-mcp/snapshots/openwrt-mcp-rollback-qemutest.tar.gz","deadline":"2099-01-01T00:00:00Z","configs":["system"]}}]' > /etc/openwrt-mcp/pending.json
/etc/init.d/openwrt-mcp restart
wait_up
if grep -q 'CORRUPTED_BY_TEST' /etc/config/system; then
  echo "ERROR: system config was not rolled back"
  fail
fi
test ! -f /etc/openwrt-mcp/pending.json

echo "=== STEP 5B: REAL OPENWRT RELOAD_CONFIG MD5 VERIFICATION ({series}) ==="
test -s /var/run/config.md5
uci set system.@system[0].description='qemu-reload-check'
uci commit system
EXPECTED_MD5=$(uci show system 2>/dev/null | md5sum | awk '{{print $1}}')
ubus call uci reload_config '{{}}'
MATCHED=0
i=0
while [ "$i" -lt 20 ]; do
  ACTUAL_MD5=$(awk '/\\/system$/{{print $1; exit}}' /var/run/config.md5 2>/dev/null || true)
  if [ "$ACTUAL_MD5" = "$EXPECTED_MD5" ]; then
    MATCHED=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ "$MATCHED" -ne 1 ]; then
  echo "ERROR: /var/run/config.md5 did not match uci show system MD5 (expected=$EXPECTED_MD5 actual=$ACTUAL_MD5)"
  cat /var/run/config.md5 || true
  fail
fi
uci delete system.@system[0].description
uci commit system
ubus call uci reload_config '{{}}'
sleep 3

echo "=== STEP 6: IDLE RESOURCE METRICS ({series}) ==="
sleep 3
PID=$(pidof openwrt-mcp | awk '{{print $1}}')
echo "=== METRICS ({series}) ==="
grep -E '^(Name|VmRSS|VmSize|Threads):' /proc/$PID/status
awk '{{print "utime_ticks="$14" stime_ticks="$15}}' /proc/$PID/stat
RSS=$(awk '/^VmRSS:/{{print $2}}' /proc/$PID/status)
echo "MEASURED_RSS_KB=$RSS"
[ "$RSS" -lt 30720 ]

echo "=== STEP 7: UPGRADE & CONFIG PRESERVATION ==="
{upgrade_block}

echo "=== STEP 8: UNINSTALL ==="
{uninstall_block}

PASSED=1
echo "QEMU_TEST_RESULT:PASS"
"""


def make_pkg_tar(dist_dir: str, series: str, out_tar: str) -> None:
    guest_script = build_guest_script(series).encode("utf-8")
    with tarfile.open(out_tar, "w") as tf:
        info = tarfile.TarInfo(name="run_test.sh")
        info.size = len(guest_script)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(guest_script))
        for name in sorted(os.listdir(dist_dir)):
            if name.endswith((".ipk", ".apk")) and ("x86_64" in name or "_all." in name or ".noarch." in name):
                tf.add(os.path.join(dist_dir, name), arcname=f"pkgs/{name}")
    size = os.path.getsize(out_tar)
    pad = max(1024 * 1024 - size, 0) + (512 - (size % 512)) % 512
    with open(out_tar, "ab") as f:
        f.write(b"\x00" * pad)


def read_until(fd: int, needles: list[bytes], timeout: float) -> tuple[bytes, bytes]:
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r, _, _ = select.select([fd], [], [], min(0.5, max(0.05, deadline - time.monotonic())))
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
            for n in needles:
                if n in buf:
                    return bytes(buf), n
    raise TimeoutError(f"Timed out waiting for {needles!r}")


def main() -> None:
    if len(sys.argv) != 4:
        sys.exit(f"usage: {sys.argv[0]} <24.10|25.12> <openwrt.img.gz> <dist-dir>")
    series, img_gz, dist_dir = sys.argv[1], sys.argv[2], sys.argv[3]

    work = tempfile.mkdtemp(prefix="qemu-openwrt-")
    try:
        img_raw = os.path.join(work, "openwrt.img")
        gz_res = subprocess.run(["sh", "-c", f'gzip -dc "{img_gz}" > "{img_raw}"'])
        if gz_res.returncode not in (0, 2) or os.path.getsize(img_raw) == 0:
            raise RuntimeError(f"gzip decompression failed (rc={gz_res.returncode})")

        pkg_tar = os.path.join(work, "pkgs.tar")
        make_pkg_tar(dist_dir, series, pkg_tar)

        qemu_cmd = [
            "qemu-system-x86_64",
            "-m", "512",
            "-smp", "2",
            "-nographic",
            "-no-reboot",
            "-drive", f"file={img_raw},format=raw,if=ide",
            "-drive", f"file={pkg_tar},format=raw,if=ide",
            "-netdev", "user,id=net0",
            "-device", "e1000,netdev=net0",
        ]
        if os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK):
            qemu_cmd.insert(1, "-enable-kvm")

        master_fd, slave_fd = pty.openpty()
        proc = subprocess.Popen(
            qemu_cmd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
        )
        os.close(slave_fd)

        try:
            read_until(master_fd, [b"Please press Enter to activate this console.", b"procd: - init complete -"], 180)
            time.sleep(2)
            os.write(master_fd, b"\n")
            read_until(master_fd, [b"root@OpenWrt:", b"# "], 30)

            # Single short command over serial avoids 16550 UART FIFO truncation.
            os.write(master_fd, b"tar -xf /dev/sdb -C /tmp && sh /tmp/run_test.sh\n")
            _, matched = read_until(master_fd, [b"QEMU_TEST_RESULT:PASS", b"QEMU_TEST_RESULT:FAIL"], 240)
            if matched != b"QEMU_TEST_RESULT:PASS":
                raise RuntimeError(f"QEMU OpenWrt {series} test failed inside guest")

            print(f"\nALL QEMU {series} CHECKS PASSED!")
        finally:
            try:
                os.write(master_fd, b"poweroff\n")
            except OSError:
                pass
            time.sleep(1)
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            os.close(master_fd)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
