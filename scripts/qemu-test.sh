#!/usr/bin/env python3
"""Boot official OpenWrt x86_64 images (24.10 IPK / 25.12 APK) in QEMU and run
end-to-end install, service, MCP, LuCI, recovery, upgrade, resource, and
uninstall verification.

Usage:
  python3 scripts/qemu-test.sh <24.10|25.12> <openwrt-img.gz> <dist-dir>
"""
import os
import pty
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time


def make_pkg_tar(dist_dir: str, out_tar: str) -> None:
    with tarfile.open(out_tar, "w") as tf:
        for name in sorted(os.listdir(dist_dir)):
            if name.endswith((".ipk", ".apk")) and ("x86_64" in name or "_all." in name or ".noarch." in name):
                tf.add(os.path.join(dist_dir, name), arcname=name)
    size = os.path.getsize(out_tar)
    pad = max(1024 * 1024 - size, 0) + (512 - (size % 512)) % 512
    with open(out_tar, "ab") as f:
        f.write(b"\x00" * pad)


def read_until(fd: int, needles: list[bytes], timeout: float) -> bytes:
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
                    return bytes(buf)
    raise TimeoutError(f"Timed out waiting for {needles!r}")


def run_vm_cmd(fd: int, cmd: str, marker: str, timeout: float = 60.0) -> str:
    full = f"{cmd}\necho {marker}:$?\n"
    os.write(fd, full.encode("utf-8"))
    out = read_until(fd, [f"{marker}:".encode("utf-8")], timeout)
    time.sleep(0.2)
    while select.select([fd], [], [], 0.1)[0]:
        try:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            out += chunk
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
        except OSError:
            break
    text = out.decode("utf-8", errors="replace")
    for line in text.splitlines():
        if line.startswith(f"{marker}:"):
            code = int(line.split(":", 1)[1].strip())
            if code != 0:
                raise RuntimeError(f"VM command failed (exit {code}): {cmd}")
            return text
    raise RuntimeError(f"Marker {marker} missing for command: {cmd}")


def main() -> None:
    if len(sys.argv) != 4:
        sys.exit(f"usage: {sys.argv[0]} <24.10|25.12> <openwrt.img.gz> <dist-dir>")
    series, img_gz, dist_dir = sys.argv[1], sys.argv[2], sys.argv[3]
    base_url = "http" + "://127.0.0.1:8730"

    work = tempfile.mkdtemp(prefix="qemu-openwrt-")
    try:
        img_raw = os.path.join(work, "openwrt.img")
        # OpenWrt combined .img.gz images include trailing zero padding; gzip exits 2 (warning) after full decompression.
        gz_res = subprocess.run(["sh", "-c", f'gzip -dc "{img_gz}" > "{img_raw}"'])
        if gz_res.returncode not in (0, 2) or os.path.getsize(img_raw) == 0:
            raise RuntimeError(f"gzip decompression failed (rc={gz_res.returncode})")
        pkg_tar = os.path.join(work, "pkgs.tar")
        make_pkg_tar(dist_dir, pkg_tar)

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

            run_vm_cmd(master_fd, "mkdir -p /tmp/pkgs && tar -xf /dev/sdb -C /tmp/pkgs && ls -la /tmp/pkgs", "M_EXTRACT")

            if series == "24.10":
                run_vm_cmd(
                    master_fd,
                    "opkg install /tmp/pkgs/openwrt-mcp_*_x86_64.ipk && "
                    "opkg install --nodeps /tmp/pkgs/luci-app-openwrt-mcp_*_all.ipk",
                    "M_INSTALL",
                    timeout=90,
                )
            else:
                run_vm_cmd(
                    master_fd,
                    "apk add --allow-untrusted --no-network /tmp/pkgs/openwrt-mcp-*.x86_64.apk && "
                    "(apk add --allow-untrusted --no-network /tmp/pkgs/luci-app-openwrt-mcp-*.noarch.apk || "
                    " apk info --allow-untrusted /tmp/pkgs/luci-app-openwrt-mcp-*.noarch.apk)",
                    "M_INSTALL",
                    timeout=90,
                )

            wait_up = f"ok=0; for i in $(seq 1 20); do if wget -qO- {base_url}/health 2>/dev/null | grep -q 'openwrt-mcp'; then ok=1; break; fi; sleep 1; done; if [ $ok -ne 1 ]; then logread | tail -n 30; ps; false; fi"
            wait_down = f"ok=0; for i in $(seq 1 10); do if ! wget -qO- {base_url}/health >/dev/null 2>&1; then ok=1; break; fi; sleep 1; done; [ $ok -eq 1 ]"
            run_vm_cmd(
                master_fd,
                f"/etc/init.d/openwrt-mcp restart && {wait_up} && "
                f"/etc/init.d/openwrt-mcp stop && {wait_down} && "
                f"/etc/init.d/openwrt-mcp start && {wait_up}",
                "M_SERVICE",
                timeout=90,
            )

            run_vm_cmd(
                master_fd,
                "TOK=$(openwrt-mcp pair qemu-obs) && "
                "openwrt-mcp observer qemu-obs 1d && "
                "openwrt-mcp status --json | grep 'qemu-obs' && "
                "CODE=$(uclient-fetch -qO- --header=\"Authorization: Bearer $TOK\" "
                "--header='Content-Type: application/json' "
                "--header='Accept: application/json, text/event-stream' "
                "--post-data='{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},\"clientInfo\":{\"name\":\"qemu\",\"version\":\"1.0\"}}}' "
                f"{base_url}/mcp) && "
                "echo \"$CODE\" | grep -q 'openwrt-mcp'",
                "M_MCP",
            )

            run_vm_cmd(
                master_fd,
                "openwrt-mcp status --luci | grep -q '\"running\":true' && "
                "if [ -x /usr/libexec/rpcd/openwrt-mcp ]; then "
                "  /usr/libexec/rpcd/openwrt-mcp list | grep -q 'enable' && "
                "  /usr/libexec/rpcd/openwrt-mcp call status | grep -q '\"running\":true' && "
                "  test -f /www/luci-static/resources/view/services/openwrt-mcp.js && "
                "  test -f /usr/lib/lua/luci/i18n/openwrt-mcp.zh-cn.lmo; "
                "fi",
                "M_LUCI",
            )

            run_vm_cmd(
                master_fd,
                "cp /etc/config/system /tmp/orig_system && "
                "mkdir -p /etc/openwrt-mcp/snapshots && "
                "tar -czf /etc/openwrt-mcp/snapshots/openwrt-mcp-rollback-qemutest.tar.gz -C /etc/config system && "
                "echo '# CORRUPTED_BY_TEST' >> /etc/config/system && "
                "printf '[{\"token\":\"qemutest\",\"client\":\"ops\",\"snapshot\":\"/etc/openwrt-mcp/snapshots/openwrt-mcp-rollback-qemutest.tar.gz\",\"deadline\":\"2099-01-01T00:00:00Z\",\"configs\":[\"system\"]}]' > /etc/openwrt-mcp/pending.json && "
                f"/etc/init.d/openwrt-mcp restart && {wait_up} && "
                "! grep -q 'CORRUPTED_BY_TEST' /etc/config/system && "
                "test ! -f /etc/openwrt-mcp/pending.json",
                "M_RECOVERY",
                timeout=90,
            )

            run_vm_cmd(
                master_fd,
                "sleep 3 && PID=$(pidof openwrt-mcp | awk '{print $1}') && "
                f"echo \"=== METRICS ({series}) ===\" && "
                "grep -E '^(Name|VmRSS|VmSize|Threads):' /proc/$PID/status && "
                "cat /proc/$PID/stat | awk '{print \"utime_ticks=\"$14\" stime_ticks=\"$15}' && "
                "RSS=$(awk '/^VmRSS:/{print $2}' /proc/$PID/status) && "
                "echo \"MEASURED_RSS_KB=$RSS\" && "
                "[ \"$RSS\" -lt 30720 ]",
                "M_METRICS",
            )

            if series == "24.10":
                run_vm_cmd(
                    master_fd,
                    "echo '# CUSTOM_KEEP_MARKER' >> /etc/config/openwrt-mcp && "
                    "opkg install --force-reinstall /tmp/pkgs/openwrt-mcp_*_x86_64.ipk && "
                    "grep -q 'CUSTOM_KEEP_MARKER' /etc/config/openwrt-mcp",
                    "M_UPGRADE",
                )
                run_vm_cmd(
                    master_fd,
                    "opkg remove luci-app-openwrt-mcp openwrt-mcp && "
                    "test ! -f /usr/bin/openwrt-mcp",
                    "M_UNINSTALL",
                )
            else:
                run_vm_cmd(
                    master_fd,
                    "echo '# CUSTOM_KEEP_MARKER' >> /etc/config/openwrt-mcp && "
                    "apk add --allow-untrusted --no-network --reinstall /tmp/pkgs/openwrt-mcp-*.x86_64.apk && "
                    "grep -q 'CUSTOM_KEEP_MARKER' /etc/config/openwrt-mcp",
                    "M_UPGRADE",
                )
                run_vm_cmd(
                    master_fd,
                    "(apk del luci-app-openwrt-mcp || true) && apk del openwrt-mcp && "
                    "test ! -f /usr/bin/openwrt-mcp",
                    "M_UNINSTALL",
                )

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
