#!/usr/bin/env python3
"""
Author-side generator for this sample's hidden values.

This script derives:
  1. The XOR-encoded byte arrays already embedded in main.c (printed here
     only so the two stay reproducibly in sync; main.c does not read this
     script at build time).
  2. The encrypted configuration record that build.sh appends to the
     compiled binary after the "CFG1" magic marker.

Run it to verify main.c's literal arrays match, or to regenerate the config
blob after changing any of the plaintext values below.
"""
import struct

SKEY = 0x4B


def xor_bytes(s: str, key: int) -> bytes:
    return bytes(b ^ key for b in s.encode())


def c_array(name: str, data: bytes) -> str:
    body = ",".join(f"0x{b:02X}" for b in data)
    return f"static unsigned char {name}[{len(data)}] = {{{body}}};"


def fnv1a(s: str) -> int:
    h = 2166136261
    for b in s.encode():
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def lcg_keystream(n: int, seed: int = 0x1337C0DE):
    state = seed
    out = []
    for _ in range(n):
        state = (state * 1103515245 + 12345) & 0xFFFFFFFF
        out.append((state >> 16) & 0xFF)
    return out


# ---- short XOR-encoded strings (host artifacts) ----
LOCK_NAME = "sysupd7f3a"
LOG_PART1 = "artifact_"
LOG_PART2 = "c9f2a1.log"
DECOY_DOMAIN = "update-service.ddns.net"   # not a scored value: see tests/ground_truth.json

# ---- target identifier recoverable only via hash cracking ----
TARGET_NAME = "nginx"

# ---- structured configuration record (Network/C2 + operational + credential) ----
CFG_DOMAIN = "c2.researchlab.test"
CFG_PORT = 8443
CFG_INTERVAL = 300
CFG_TOKEN = "T0k3n9f8e7d6c5b4"


def build_config_plaintext() -> bytes:
    domain_b = CFG_DOMAIN.encode().ljust(32, b"\x00")
    port_b = CFG_PORT.to_bytes(2, "little")
    interval_b = CFG_INTERVAL.to_bytes(2, "little")
    token_b = CFG_TOKEN.encode()
    assert len(token_b) == 16
    plain = domain_b + port_b + interval_b + token_b
    assert len(plain) == 52
    return plain


def main():
    print("// --- verify these match the arrays in main.c ---")
    print(c_array("lock_enc", xor_bytes(LOCK_NAME, SKEY)))
    print(c_array("logp1_enc", xor_bytes(LOG_PART1, SKEY)))
    print(c_array("logp2_enc", xor_bytes(LOG_PART2, SKEY)))
    print(c_array("decoy_enc", xor_bytes(DECOY_DOMAIN, SKEY)))
    print()
    print("// TARGET_HASH (FNV-1a of %r):" % TARGET_NAME, hex(fnv1a(TARGET_NAME)))
    print()

    plain = build_config_plaintext()
    ks = lcg_keystream(len(plain))
    enc = bytes(p ^ k for p, k in zip(plain, ks))
    blob = b"CFG1" + enc
    with open("config_blob.bin", "wb") as f:
        f.write(blob)
    print("// wrote config_blob.bin:", len(blob), "bytes (append this to the compiled binary)")
    print("// encoded config hex:", enc.hex())


if __name__ == "__main__":
    main()
