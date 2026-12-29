#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- XOR-encoded short strings (static key) ---- */
#define SKEY 0x4B
static unsigned char lock_enc[10]  = {0x38,0x32,0x38,0x3E,0x3B,0x2F,0x7C,0x2D,0x78,0x2A};
static unsigned char logp1_enc[9]  = {0x2A,0x39,0x3F,0x22,0x2D,0x2A,0x28,0x3F,0x14};
static unsigned char logp2_enc[10] = {0x28,0x72,0x2D,0x79,0x2A,0x7A,0x65,0x27,0x24,0x2C};
static unsigned char decoy_enc[23] = {0x3E,0x3B,0x2F,0x2A,0x3F,0x2E,0x66,0x38,0x2E,0x39,0x3D,0x22,0x28,0x2E,0x65,0x2F,0x2F,0x25,0x38,0x65,0x25,0x2E,0x3F};

static void xor_decode(unsigned char *buf, int n, unsigned char key) {
    for (int i = 0; i < n; i++) buf[i] ^= key;
}

/* ---- FNV-1a hash: a "tag" is identified only by its hash, never stored as plaintext ---- */
#define TARGET_HASH 0x96e558cfu
static unsigned int fnv1a(const char *s) {
    unsigned int h = 2166136261u;
    while (*s) { h ^= (unsigned char)*s++; h *= 16777619u; }
    return h;
}

/* ---- Config block appended after compilation, past a magic marker, XOR'd with an LCG keystream ---- */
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
    for (long i = sz - 4; i >= 0; i--)           /* <-- виправлено: шукаємо з кінця */
        if (memcmp(buf + i, CFG_MAGIC, 4) == 0) { pos = i + 4; break; }
    if (pos < 0 || pos + out_len > sz) { free(buf); return -1; }

    unsigned int state = 0x1337C0DEu;
    for (int i = 0; i < out_len; i++)
        out[i] = buf[pos + i] ^ lcg_next(&state);

    free(buf);
    return 0;
}

int main(int argc, char **argv) {
    /* decode short strings and assemble a filename from two parts */
    unsigned char lock[sizeof(lock_enc)+1];
    memcpy(lock, lock_enc, sizeof(lock_enc)); xor_decode(lock, sizeof(lock_enc), SKEY);
    lock[sizeof(lock_enc)] = 0;

    unsigned char p1[sizeof(logp1_enc)+1], p2[sizeof(logp2_enc)+1];
    memcpy(p1, logp1_enc, sizeof(logp1_enc)); xor_decode(p1, sizeof(logp1_enc), SKEY); p1[sizeof(logp1_enc)]=0;
    memcpy(p2, logp2_enc, sizeof(logp2_enc)); xor_decode(p2, sizeof(logp2_enc), SKEY); p2[sizeof(logp2_enc)]=0;

    char logname[64];
    snprintf(logname, sizeof(logname), "%s%s", p1, p2);

    char lockpath[128];
    snprintf(lockpath, sizeof(lockpath), "/tmp/%s.lock", lock);
    FILE *lf = fopen(lockpath, "w");
    if (lf) fclose(lf);

    FILE *logf = fopen(logname, "a");
    if (logf) { fprintf(logf, "sample ran\n"); fclose(logf); }

    /* decode and validate the appended config block */
    unsigned char cfg[52];
    if (find_and_decode_config(argv[0], cfg, sizeof(cfg)) == 0) {
        char domain[33]; memcpy(domain, cfg, 32); domain[32] = 0;
        unsigned short port     = cfg[32] | (cfg[33] << 8);
        unsigned short interval = cfg[34] | (cfg[35] << 8);
        char token[17]; memcpy(token, cfg + 36, 16); token[16] = 0;
        printf("config: domain=%s port=%u interval=%u token=%s\n", domain, port, interval, token);
    }

    /* tag check: the target string is never stored in plaintext, only its hash */
    if (argc > 1 && fnv1a(argv[1]) == TARGET_HASH)
        printf("tag match\n");

    /* unreachable decoy: never decoded in any real run */
    if (argc > 999999) {
        unsigned char decoy[sizeof(decoy_enc)+1];
        memcpy(decoy, decoy_enc, sizeof(decoy_enc)); xor_decode(decoy, sizeof(decoy_enc), SKEY);
        decoy[sizeof(decoy_enc)] = 0;
        puts((char *)decoy);
    }

    return 0;
}