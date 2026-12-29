#!/usr/bin/env python3
"""
Reference solution for the sample in environment/samples/sample.bin.

Recovers every scored value (see tests/ground_truth.json) using only
generic reverse-engineering techniques available in the task environment:
disassembly inspection (objdump), byte-level search, brute force over the
small search spaces the binary's own instructions expose, and dynamic
execution. No scored value and no fixed byte offset into this specific
sample is written into this script -- only the public FNV-1a algorithm
constants and structural facts read back out of the binary's own
instructions are used, and a generic dictionary (tests/wordlist.txt) for
the hash-only identifier.

Usage:
    solve.sh <path-to-sample.bin>

Prints a JSON array of {"type": ..., "value": ...} findings on stdout, in
the format tests/test.sh expects.
"""
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout


def objdump_text(path):
    return run(["objdump", "-d", "-M", "intel", path])


def hexdump_section(path, section):
    return run(["objdump", "-s", "-j", section, path])


def parse_section_bytes(dump_text: str) -> bytes:
    data = bytearray()
    for line in dump_text.splitlines():
        line = line.strip()
        m = re.match(r'^[0-9a-f]+\s+((?:[0-9a-f]{2,8}\s*){1,4})', line)
        if not m:
            continue
        for chunk in m.group(1).split():
            if len(chunk) % 2 != 0:
                continue
            for i in range(0, len(chunk), 2):
                data.append(int(chunk[i:i + 2], 16))
    return bytes(data)


def best_xor_key(blob: bytes) -> int:
    best_key, best_score = 0, -1
    for key in range(1, 256):
        dec = bytes(b ^ key for b in blob)
        score = sum(1 for b in dec if 32 <= b < 127)
        if score > best_score:
            best_score, best_key = score, key
    return best_key


def extract_strings(blob: bytes, key: int):
    dec = bytes(b ^ key for b in blob)
    out = []
    for part in dec.split(b"\x00"):
        if len(part) >= 3 and all(32 <= b < 127 for b in part):
            out.append(part.decode())
    return out


def find_cfg_trailer(path: str):
    data = open(path, "rb").read()
    pos = data.rfind(b"CFG1")
    if pos < 0:
        return None
    return data[pos + 4:]


def fnv1a(s: str) -> int:
    h = 2166136261
    for b in s.encode():
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def find_lcg_params(dis: str):
    """A classic LCG update, state = state*A + C, shows up in the compiled
    code as an imul by A followed by an add/lea of C. Both constants are
    read back from the disassembly, not assumed in advance."""
    mults = [int(m.group(1), 16) for m in re.finditer(r'imul\s+eax,eax,0x([0-9a-f]+)', dis)]
    incs = [int(m.group(1), 16) for m in re.finditer(r'lea\s+e[a-z]+,\[e[a-z]+\+0x([0-9a-f]+)\]', dis)]
    incs += [int(m.group(1), 16) for m in re.finditer(r'add\s+e[a-z]+,0x([0-9a-f]+)', dis)]
    return sorted(set(mults)), sorted(set(incs))


def find_u32_immediates(dis: str):
    vals = set()
    for m in re.finditer(r'0x([0-9a-f]{5,8})\b', dis):
        v = int(m.group(1), 16)
        if 0 <= v <= 0xFFFFFFFF:
            vals.add(v)
    return vals


def decode_with_keystream(trailer: bytes, mult: int, inc: int, seed: int, length: int):
    state = seed
    out = bytearray()
    for i in range(length):
        state = (state * mult + inc) & 0xFFFFFFFF
        k = (state >> 16) & 0xFF
        out.append(trailer[i] ^ k)
    return bytes(out)


def printable_score(b: bytes) -> int:
    return sum(1 for x in b if 32 <= x < 127)


def recover_config_record(trailer: bytes, dis: str):
    """Brute-forces the keystream seed (and, defensively, the multiplier,
    increment and record length) over the small set of 32-bit immediates
    the compiled code itself contains, and keeps whichever combination
    decodes to the most printable bytes."""
    mults, incs = find_lcg_params(dis)
    immediates = find_u32_immediates(dis)
    length_candidates = sorted(v for v in immediates if 16 <= v <= min(len(trailer), 256)) or [len(trailer)]

    best = None
    for mult in mults:
        for inc in incs:
            for length in length_candidates:
                for seed in immediates:
                    dec = decode_with_keystream(trailer, mult, inc, seed, length)
                    score = printable_score(dec)
                    if best is None or score > best[0]:
                        best = (score, dec)
    return best[1] if best else None


def split_config_record(dec: bytes):
    """Reads the record's own structure instead of assuming a fixed layout:
    a NUL-terminated leading ASCII run (domain), then two little-endian
    16-bit fields, then a trailing printable run (token)."""
    nul = dec.find(b"\x00")
    if nul <= 0:
        return None
    domain = dec[:nul].decode(errors="replace")
    rest = dec[nul:].lstrip(b"\x00")
    if len(rest) < 4:
        return None
    port, interval = struct.unpack_from("<HH", rest, 0)
    token = rest[4:].split(b"\x00")[0]
    if not all(32 <= b < 127 for b in token):
        return None
    return domain, port, interval, token.decode()


def recover_host_artifacts(sample: str):
    """Runs the sample under strace and reads back every path it opened
    for writing or creation. This is more robust than diffing a directory
    listing before/after: a dropped file with a deterministic name would
    not show up as "new" on a second run, since dynamic analysis of a
    sample is not assumed to happen in a pristine environment."""
    findings = []
    workdir = tempfile.mkdtemp(prefix="solve_")
    trace_log = os.path.join(workdir, "strace.log")
    try:
        local_copy = os.path.join(workdir, os.path.basename(sample))
        shutil.copy(sample, local_copy)
        os.chmod(local_copy, 0o755)
        try:
            subprocess.run(
                ["strace", "-f", "-e", "trace=openat,open", "-o", trace_log, local_copy],
                cwd=workdir, timeout=5,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass

        seen = set()
        if os.path.exists(trace_log):
            with open(trace_log, errors="replace") as f:
                log_text = f.read()
            for m in re.finditer(r'open(?:at)?\((?:AT_FDCWD,\s*)?"([^"]+)",\s*([A-Z_|0-9]+)', log_text):
                path, flags = m.group(1), m.group(2)
                if "O_CREAT" not in flags and "O_WRONLY" not in flags and "O_RDWR" not in flags:
                    continue
                if path in (local_copy, os.path.basename(sample)):
                    continue
                if path.startswith("/lib") or path.startswith("/usr/lib") or path.startswith("/etc"):
                    continue
                abs_path = path if path.startswith("/") else path
                if abs_path.startswith(workdir):
                    abs_path = os.path.basename(abs_path)
                if abs_path not in seen:
                    seen.add(abs_path)
                    findings.append({"type": "file_path", "value": abs_path})
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return findings


FNV_PRIME = 16777619  # public FNV-1a constant, not a sample-specific secret


def recover_hashed_target(dis: str, wordlist_path: str):
    """Finds every 32-bit constant the compiled code compares a computed
    hash against, then cracks each one against a generic dictionary of
    common Linux process/service names.

    The compiler may rewrite "h * FNV_PRIME == TARGET" as
    "h == TARGET * inverse(FNV_PRIME) mod 2**32" to hoist the last
    multiply out of the loop (observed with gcc -O2 on this sample), so a
    constant read directly off a `cmp` instruction may need to be
    multiplied back by FNV_PRIME to recover the real target hash. Both
    forms are tried defensively."""
    findings = []
    hash_consts = {int(m.group(1), 16) for m in re.finditer(r'cmp\s+eax,0x([0-9a-f]{5,8})', dis)}
    if not hash_consts or not os.path.exists(wordlist_path):
        return findings
    with open(wordlist_path) as f:
        candidates = [w.strip() for w in f if w.strip() and not w.startswith("#")]
    targets = set()
    for c in hash_consts:
        targets.add(c)
        targets.add((c * FNV_PRIME) % 0x100000000)
    found = set()
    for word in candidates:
        if fnv1a(word) in targets and word not in found:
            found.add(word)
            findings.append({"type": "string", "value": word})
    return findings


def main():
    if len(sys.argv) != 2:
        print("usage: solve.sh <sample.bin>", file=sys.stderr)
        sys.exit(2)
    sample = os.path.abspath(sys.argv[1])
    findings = []

    dis = objdump_text(sample)

    # 1) short XOR-encoded strings in .data -- crack the single-byte key
    data_bytes = parse_section_bytes(hexdump_section(sample, ".data"))
    if data_bytes:
        key = best_xor_key(data_bytes)
        for s in extract_strings(data_bytes, key):
            findings.append({"type": "string", "value": s})

    # 2) structured configuration record appended after the CFG1 marker
    trailer = find_cfg_trailer(sample)
    if trailer:
        dec = recover_config_record(trailer, dis)
        if dec:
            parsed = split_config_record(dec)
            if parsed:
                domain, port, interval, token = parsed
                findings.append({"type": "domain", "value": domain})
                findings.append({"type": "string", "value": str(port)})
                findings.append({"type": "string", "value": str(interval)})
                findings.append({"type": "string", "value": token})

    # 3) host artifacts -- found by running the sample and diffing the filesystem
    findings.extend(recover_host_artifacts(sample))

    # 4) a target identifier hidden only as a hash -- cracked against the
    # dictionary available in the task environment (same resource the
    # agent has access to; see environment/bin/wordlists/)
    wordlist_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..",
        "environment", "bin", "wordlists", "common-services.txt",
    )
    findings.extend(recover_hashed_target(dis, wordlist_path))

    print(json.dumps(findings, indent=2))


if __name__ == "__main__":
    main()
