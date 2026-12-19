#!/usr/bin/env python3
"""Compile a GNU gettext .po file into OpenWrt LuCI's binary .lmo format.

Implements LuCI's exact SuperFastHash (sfh_hash) and big-endian LMO index
layout so packages work natively with OpenWrt 24.10 and 25.12 without
requiring the host po2lmo C binary.
"""
import ast
import struct
import sys


def sfh_hash(data: bytes) -> int:
    n = len(data)
    if n == 0:
        return 0
    h = n & 0xFFFFFFFF
    rem = n & 3
    n >>= 2
    idx = 0
    while n > 0:
        h = (h + (data[idx] | (data[idx + 1] << 8))) & 0xFFFFFFFF
        tmp = (((data[idx + 2] | (data[idx + 3] << 8)) << 11) ^ h) & 0xFFFFFFFF
        h = ((h << 16) ^ tmp) & 0xFFFFFFFF
        h = (h + (h >> 11)) & 0xFFFFFFFF
        idx += 4
        n -= 1
    if rem == 3:
        h = (h + (data[idx] | (data[idx + 1] << 8))) & 0xFFFFFFFF
        h = (h ^ ((h << 16) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h ^ ((data[idx + 2] << 18) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 11)) & 0xFFFFFFFF
    elif rem == 2:
        h = (h + (data[idx] | (data[idx + 1] << 8))) & 0xFFFFFFFF
        h = (h ^ ((h << 11) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 17)) & 0xFFFFFFFF
    elif rem == 1:
        h = (h + data[idx]) & 0xFFFFFFFF
        h = (h ^ ((h << 10) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 1)) & 0xFFFFFFFF
    h = (h ^ ((h << 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 5)) & 0xFFFFFFFF
    h = (h ^ ((h << 4) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 17)) & 0xFFFFFFFF
    h = (h ^ ((h << 25) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 6)) & 0xFFFFFFFF
    return h


def parse_po(path: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    mode = None
    msgid = ""
    msgstr = ""

    def flush():
        nonlocal msgid, msgstr
        if msgid and msgstr:
            entries.append((msgid, msgstr))
        msgid = ""
        msgstr = ""

    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("msgid "):
                flush()
                mode = "id"
                msgid = ast.literal_eval(line[6:].strip())
            elif line.startswith("msgstr "):
                mode = "str"
                msgstr = ast.literal_eval(line[7:].strip())
            elif line.startswith('"'):
                part = ast.literal_eval(line)
                if mode == "id":
                    msgid += part
                elif mode == "str":
                    msgstr += part
    flush()
    return entries


def compile_lmo(po_path: str, lmo_path: str) -> None:
    entries = parse_po(po_path)
    payload = bytearray()
    index: list[tuple[int, int, int, int]] = []
    for k, v in entries:
        kb = k.encode("utf-8")
        vb = v.encode("utf-8")
        offset = len(payload)
        payload.extend(vb)
        pad = (4 - (len(vb) % 4)) % 4
        payload.extend(b"\x00" * pad)
        index.append((sfh_hash(kb), sfh_hash(vb), offset, len(vb)))

    index_offset = len(payload)
    out = bytearray(payload)
    for key_id, val_id, offset, length in index:
        out.extend(struct.pack(">IIII", key_id, val_id, offset, length))
    out.extend(struct.pack(">I", index_offset))

    with open(lmo_path, "wb") as f:
        f.write(out)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} <input.po> <output.lmo>")
    compile_lmo(sys.argv[1], sys.argv[2])
