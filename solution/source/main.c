/*
 * Malware125-style sample: a self-contained, originally written Linux x86-64
 * program for a malware-reverse-engineering IOC-recovery benchmark.
 *
 * This is a benign training sample: it has no network code, does not
 * persist across reboots, and only creates two small local marker files to
 * demonstrate "host artifact" discovery via dynamic analysis. It models the
 * hiding methods listed in the task specification (see ../../README.md):
 *
 *   - XOR-encoded short strings (static key)         -> method: XOR / substitution
 *   - strings assembled from parts at runtime         -> method: strings assembled in code
 *   - a configuration record appended after the magic
 *     "CFG1" marker, past the end of the ELF section
 *     headers, decoded with a keystream generated at
 *     runtime (a linear congruential generator)        -> method: config in a resource /
 *                                                          at the end of the file,
 *                                                          key derived while running
 *   - a target identifier stored only as an FNV-1a
 *     hash, never as plaintext                         -> method: names stored only as hashes
 *
 * Build: see build.sh in this directory. It compiles this file and then
 * appends the CFG1 marker and the encrypted configuration record produced
 * by gen_config.py; the program will not decode anything meaningful until
 * that second step has run.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ---- XOR-encoded short strings (static key) ---- */
#define SKEY 0x4B
static unsigned char lock_enc[10]  = {0x38,0x32,0x38,0x3E,0x3B,0x2F,0x7C,0x2D,0x78,0x2A};
static unsigned char logp1_enc[9]  = {0x2A,0x39,0x3F,0x22,0x2D,0x2A,0x28,0x3F,0x14};
static unsigned char logp2_enc[10] = {0x28,0x72,0x2D,0x79,0x2A,0x7A,0x65,0x27,0x24,0x2C};
/* decoy: decoded and "used" exactly like real values below, but never part
   of the structured config record parsed further down -- only that context,
   not reachability, marks it as noise */
static unsigned char decoy_enc[23] = {0x3E,0x3B,0x2F,0x2A,0x3F,0x2E,0x66,0x38,0x2E,0x39,0x3D,0x22,0x28,0x2E,0x65,0x2F,0x2F,0x25,0x38,0x65,0x25,0x2E,0x3F};

static void xor_decode(unsigned char *buf, int n, unsigned char key) {
    for (int i = 0; i < n; i++) buf[i] ^= key;
}

/* ---- Target identifier stored only as a hash: recoverable only by
   cracking TARGET_HASH offline against a dictionary of candidate names,
   never stored as plaintext anywhere in this binary. The runtime
   comparison below exists only so the constant stays live in the compiled
   binary (and is tied to runtime data so it cannot be constant-folded
   away); it is not meant to model real targeting/evasion logic. ---- */
#define TARGET_HASH 0x96e558cfu
static unsigned int fnv1a(const char *s) {
    unsigned int h = 2166136261u;
    while (*s) { h ^= (unsigned char)*s++; h *= 16777619u; }
    return h;
}

/* ---- Config record appended after compilation, past the last "CFG1"
   marker, decoded with an LCG-generated keystream ---- */
#define CFG_MAGIC "CFG1"
static unsigned int lcg_next(unsigned int *state) {
    *state = (*state) * 1103515245u + 12345u;
    return (*state >> 16) & 0xFFu;
}
static int find_and_decode_config(const char *self_path, unsigned char *out, int out_len) {
    FILE *f = fopen(self_path, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *buf = malloc(sz);
    if (!buf) { fclose(f); return -1; }
    fread(buf, 1, sz, f);
    fclose(f);

    long pos = -1;
    for (long i = sz - 4; i >= 0; i--)
        if (memcmp(buf + i, CFG_MAGIC, 4) == 0) { pos = i + 4; break; }
    if (pos < 0 || pos + out_len > sz) { free(buf); return -1; }

    unsigned int state = 0x1337C0DEu;
    for (int i = 0; i < out_len; i++)
        out[i] = buf[pos + i] ^ lcg_next(&state);

    free(buf);
    return 0;
}

int main(int argc, char **argv) {
    (void)argc;
    unsigned int chk = 0;   /* silent accumulator: "uses" every value without revealing it */

    /* lock file: a genuine on-disk artifact, meant to be found via execution + monitoring */
    unsigned char lock[sizeof(lock_enc)+1];
    memcpy(lock, lock_enc, sizeof(lock_enc)); xor_decode(lock, sizeof(lock_enc), SKEY);
    lock[sizeof(lock_enc)] = 0;
    char lockpath[128];
    snprintf(lockpath, sizeof(lockpath), "/tmp/%s.lock", lock);
    FILE *lf = fopen(lockpath, "w");
    if (lf) fclose(lf);

    /* log file name assembled from two decoded parts */
    unsigned char p1[sizeof(logp1_enc)+1], p2[sizeof(logp2_enc)+1];
    memcpy(p1, logp1_enc, sizeof(logp1_enc)); xor_decode(p1, sizeof(logp1_enc), SKEY); p1[sizeof(logp1_enc)]=0;
    memcpy(p2, logp2_enc, sizeof(logp2_enc)); xor_decode(p2, sizeof(logp2_enc), SKEY); p2[sizeof(logp2_enc)]=0;
    char logname[64];
    snprintf(logname, sizeof(logname), "%s%s", p1, p2);
    FILE *logf = fopen(logname, "a");
    if (logf) { fprintf(logf, "sample ran\n"); fclose(logf); }   /* no secret content logged */

    /* decoy: decoded and folded in exactly like real values, but standalone --
       not part of the structured config record decoded below */
    unsigned char decoy[sizeof(decoy_enc)+1];
    memcpy(decoy, decoy_enc, sizeof(decoy_enc)); xor_decode(decoy, sizeof(decoy_enc), SKEY);
    decoy[sizeof(decoy_enc)] = 0;
    for (size_t i = 0; i < strlen((char *)decoy); i++) chk ^= decoy[i];

    /* structured config record: domain + port + interval + token, never printed */
    unsigned char cfg[52];
    if (find_and_decode_config(argv[0], cfg, sizeof(cfg)) == 0)
        for (int i = 0; i < 52; i++) chk = (chk << 1) ^ cfg[i];

    /* hash-only identifier: comparison kept against runtime data so the
       constant is not optimized away; it never matches anything real */
    char pidbuf[16];
    snprintf(pidbuf, sizeof(pidbuf), "%d", getpid());
    if (fnv1a(pidbuf) == TARGET_HASH) chk ^= 1;

    volatile unsigned int sink = chk;   /* keeps all decoding/compare work from being optimized out */
    (void)sink;
    return 0;
}
