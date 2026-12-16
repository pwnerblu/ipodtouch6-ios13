#define _POSIX_C_SOURCE 200809L
/* restoredpatcher-iOS14.c -- iOS 14.0 (final, beta, GM) restored_external patcher.
 * cc -std=c11 -O2 -Wall -Wextra -Werror restoredpatcher-iOS14.c -o restoredpatcher-iOS14
 * Usage: restoredpatcher-iOS14 [input restored] [output restored]
 *
 * Skip SSV root-hash installation and system-volume sealing. Target functions are
 * identified by the CFString error messages they reference ("failed to install
 * root hash", "failed to seal system volume.") -- no fixed offsets, no UUID check,
 * no hardcoded function bodies. Both target functions must be located before any
 * bytes are modified. Each is patched by overwriting its first two instructions
 * with `mov w0, #0; ret`, matching the beta-2 bypass semantics (callers check W0
 * for errno-style errors, not booleans). File size/layout is preserved.
 * Re-sign output with the input's entitlements before use in a restore ramdisk.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>

static unsigned char *data;
static size_t length;

static void fail(const char *why) {
    fprintf(stderr, "restoredpatcher-iOS14: %s\n", why);
    exit(1);
}
static uint32_t rd32(size_t p) {
    if (p > length || length - p < 4) fail("truncated 32-bit field");
    return (uint32_t)data[p] | (uint32_t)data[p+1] << 8
         | (uint32_t)data[p+2] << 16 | (uint32_t)data[p+3] << 24;
}
static uint64_t rd64(size_t p) { return rd32(p) | (uint64_t)rd32(p+4) << 32; }

/* mov w0, #0 ; ret  -- both callers treat a nonzero W0 as the error. */
static const unsigned char success[8] = { 0x00,0x00,0x80,0x52, 0xc0,0x03,0x5f,0xd6 };
static const uint32_t SUCCESS_I0 = 0x52800000u;  /* mov w0, #0 */
static const uint32_t SUCCESS_I1 = 0xD65F03C0u;  /* ret         */

/* Mach-O section info, filled in by parse_macho(). */
static size_t   text_off,  text_size;
static uint64_t text_vm;
static size_t   cstr_off,  cstr_size;
static uint64_t cstr_vm;
static size_t   cfstr_off, cfstr_size;
static uint64_t cfstr_vm;

static int seg_eq(const unsigned char *p, const char *s) {
    size_t n = strlen(s);
    if (n > 16) return 0;
    if (memcmp(p, s, n)) return 0;
    for (size_t i = n; i < 16; i++) if (p[i]) return 0;
    return 1;
}

static void parse_macho(void) {
    if (length < 32 || rd32(0) != 0xfeedfacfu || rd32(4) != 0x0100000cu || rd32(12) != 2)
        fail("expected thin little-endian ARM64 Mach-O executable");
    uint32_t ncmds = rd32(16);
    size_t end = 32 + (size_t)rd32(20), p = 32;
    if (end > length) fail("load commands exceed input");
    for (uint32_t i = 0; i < ncmds; i++) {
        if (p > end || end - p < 8) fail("truncated load command");
        uint32_t c = rd32(p), n = rd32(p+4);
        if (n < 8 || n > end - p) fail("invalid load command size");
        if (c == 0x19) { /* LC_SEGMENT_64 */
            if (n < 72) fail("truncated segment");
            uint64_t fileoff  = rd64(p+40);
            uint64_t filesize = rd64(p+48);
            uint32_t nsects   = rd32(p+64);
            if (fileoff > length || filesize > length - fileoff) fail("invalid segment bounds");
            if (nsects > (n - 72) / 80) fail("invalid section count");
            for (uint32_t j = 0; j < nsects; j++) {
                size_t q = p + 72 + (size_t)j * 80;
                uint64_t s_vm  = rd64(q+32);
                uint64_t s_sz  = rd64(q+40);
                uint32_t s_off = rd32(q+48);
                int has_bytes = (s_off != 0) || (s_sz == 0);
                if (has_bytes && (s_off > length || s_sz > length - s_off))
                    fail("invalid section bounds");
                if (seg_eq(data+q+16, "__TEXT") && seg_eq(data+q, "__text")) {
                    if (text_size) fail("multiple __TEXT,__text sections");
                    text_off = s_off; text_size = s_sz; text_vm = s_vm;
                } else if (seg_eq(data+q+16, "__TEXT") && seg_eq(data+q, "__cstring")) {
                    if (cstr_size) fail("multiple __TEXT,__cstring sections");
                    cstr_off = s_off; cstr_size = s_sz; cstr_vm = s_vm;
                } else if (seg_eq(data+q+16, "__DATA_CONST") && seg_eq(data+q, "__cfstring")) {
                    if (cfstr_size) fail("multiple __DATA_CONST,__cfstring sections");
                    cfstr_off = s_off; cfstr_size = s_sz; cfstr_vm = s_vm;
                }
            }
        } else if (c == 0x2c) { /* LC_ENCRYPTION_INFO_64 */
            if (n < 24 || rd32(p+16)) fail("encrypted executable unsupported");
        }
        p += n;
    }
    if (p != end) fail("stray bytes after load commands");
    if (!text_size)  fail("missing __TEXT,__text");
    if (!cstr_size)  fail("missing __TEXT,__cstring");
    if (!cfstr_size) fail("missing __DATA_CONST,__cfstring");
    if (text_size % 4) fail("__text size not instruction-aligned");
}

/* Locate a C string in __cstring. Returns its VM address, or 0 if absent/ambiguous. */
static uint64_t find_cstring_vm(const char *s) {
    size_t sl = strlen(s);
    if (sl == 0 || cstr_size < sl + 1) return 0;
    uint64_t found = 0;
    for (size_t i = 0; i + sl + 1 <= cstr_size; i++) {
        if (i > 0 && data[cstr_off + i - 1] != 0) continue;
        if (memcmp(data + cstr_off + i, s, sl)) continue;
        if (data[cstr_off + i + sl] != 0) continue;
        if (found) return 0;
        found = cstr_vm + i;
    }
    return found;
}

/* Locate the __DATA_CONST,__cfstring entry whose c-string pointer equals the given
 * VM address. CFString entries are 32 bytes: isa(8), flags(8), cstr(8), length(8). */
static uint64_t find_cfstring_for(uint64_t cstr_vm_addr) {
    if (cfstr_size < 32) return 0;
    uint64_t found = 0;
    for (size_t i = 0; i + 32 <= cfstr_size; i += 32) {
        if (rd64(cfstr_off + i + 16) != cstr_vm_addr) continue;
        if (found) return 0;
        found = cfstr_vm + i;
    }
    return found;
}

/* Scan __text for an ADR whose PC-relative target equals target_vm.
 * Must appear exactly once; returns the file offset of the ADR, or 0 otherwise. */
static size_t find_unique_adr(uint64_t target_vm) {
    size_t found_off = 0;
    int hits = 0;
    for (size_t p = text_off; p + 4 <= text_off + text_size; p += 4) {
        uint32_t i = rd32(p);
        if ((i & 0x9F000000u) != 0x10000000u) continue; /* ADR only, not ADRP */
        uint32_t immlo = (i >> 29) & 0x3u;
        uint32_t immhi = (i >> 5)  & 0x7FFFFu;
        int64_t imm21 = (int64_t)((immhi << 2) | immlo);
        if (imm21 & (1LL << 20)) imm21 -= (1LL << 21);
        uint64_t pc_vm = text_vm + (p - text_off);
        if ((uint64_t)((int64_t)pc_vm + imm21) != target_vm) continue;
        if (hits++) return 0;
        found_off = p;
    }
    return (hits == 1) ? found_off : 0;
}

/* Instruction-shape helpers for ARM64 (A64). */
static int is_terminator(uint32_t i) {
    if ((i & 0xFFFFFC1Fu) == 0xD65F0000u) return 1;  /* RET */
    if ((i & 0xFC000000u) == 0x14000000u) return 1;  /* B (unconditional) */
    if ((i & 0xFFFFFC1Fu) == 0xD61F0000u) return 1;  /* BR */
    return 0;
}
static int is_prologue(uint32_t i) {
    /* STP Xt, Xt2, [SP, #-imm]!  (pre-indexed, Rn=SP) */
    if ((i & 0xFFC003E0u) == 0xA98003E0u) return 1;
    /* SUB SP, SP, #imm  (any shift)                   */
    if ((i & 0xFF8003FFu) == 0xD10003FFu) return 1;
    /* STR Xt, [SP, #-imm]!  (pre-indexed, Rn=SP)      */
    if ((i & 0xFFE00C00u) == 0xF8000C00u && ((i >> 5) & 0x1Fu) == 31) return 1;
    /* PACIBSP (first instruction of a PAC-protected prologue) */
    if (i == 0xD503237Fu) return 1;
    return 0;
}

/* Walk __text backward from inside_off until we find the enclosing function start.
 * Returns the file offset of the first instruction of the function, or 0 on failure.
 * Sets *was_patched to 1 if those two instructions are already `mov w0,#0 ; ret`. */
static size_t find_function_start(size_t inside_off, int *was_patched) {
    *was_patched = 0;
    if (inside_off <= text_off) return 0;
    size_t limit = text_off;
    size_t floor = (inside_off > 0x20000) ? (inside_off - 0x20000) : limit;
    if (floor < limit) floor = limit;
    for (size_t p = inside_off; p > floor; ) {
        p -= 4;
        uint32_t i = rd32(p);
        if (!is_terminator(i)) continue;
        /* Candidate 1: a fresh function starts right after this terminator. */
        size_t start = p + 4;
        if (start + 8 <= text_off + text_size) {
            uint32_t s0 = rd32(start);
            if (is_prologue(s0)) return start;
        }
        /* Candidate 2: this terminator is the `ret` of an already-patched
         * mov-w0-zero / ret pair; the enclosing function starts at p-4. */
        if (p >= text_off + 4 && i == SUCCESS_I1) {
            uint32_t prev = rd32(p - 4);
            if (prev == SUCCESS_I0) { *was_patched = 1; return p - 4; }
        }
        /* Otherwise this terminator belongs to internal control flow of the
         * current function (tail-call B, an early-exit RET, etc.); keep walking. */
    }
    return 0;
}

static void save(const char *path, mode_t mode) {
    size_t n = strlen(path);
    if (n > SIZE_MAX - 16) fail("output path too long");
    char *tmp = malloc(n + 16);
    if (!tmp) fail("out of memory");
    snprintf(tmp, n + 16, "%s.tmp.XXXXXX", path);
    int fd = mkstemp(tmp);
    if (fd < 0) { perror(path); free(tmp); exit(1); }
    if (fchmod(fd, mode & 0777)) {
        close(fd); unlink(tmp); free(tmp); fail("cannot set output mode");
    }
    FILE *f = fdopen(fd, "wb");
    if (!f) { close(fd); unlink(tmp); free(tmp); fail("cannot open output stream"); }
    int bad = fwrite(data, 1, length, f) != length;
    if (fclose(f)) bad = 1;
    if (bad) { unlink(tmp); free(tmp); fail("cannot write complete output"); }
    if (rename(tmp, path)) { perror(path); unlink(tmp); free(tmp); exit(1); }
    free(tmp);
}

struct target {
    const char *message;   /* identifying error string in __cstring   */
    const char *label;     /* human-readable name for log output      */
};
static struct target targets[] = {
    { "failed to install root hash",
      "install_root_hash / SSV root-hash installation" },
    { "failed to seal system volume.",
      "seal_system_volume / system-volume sealing"      },
};

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s [input restored] [output restored]\n", argv[0]);
        return 2;
    }
    struct stat st, ot;
    if (stat(argv[1], &st)) { perror(argv[1]); return 1; }
    if (!S_ISREG(st.st_mode)) fail("input must be a regular file");
    if (!stat(argv[2], &ot) && st.st_dev == ot.st_dev && st.st_ino == ot.st_ino)
        fail("output must not alias input");

    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror(argv[1]); return 1; }
    if (fseek(f, 0, SEEK_END)) fail("cannot seek input");
    long size = ftell(f);
    if (size < 32 || fseek(f, 0, SEEK_SET)) fail("invalid input size");
    length = (size_t)size;
    data = malloc(length);
    if (!data) fail("out of memory");
    if (fread(data, 1, length, f) != length) fail("cannot read complete input");
    if (fclose(f)) fail("input close failed");

    parse_macho();

    enum { N = sizeof(targets) / sizeof(targets[0]) };
    size_t patch_off[N] = {0};
    int    already[N]   = {0};

    for (size_t k = 0; k < N; k++) {
        uint64_t s_vm = find_cstring_vm(targets[k].message);
        if (!s_vm) fail("identifying error string not found or not unique in __cstring");
        uint64_t cf_vm = find_cfstring_for(s_vm);
        if (!cf_vm) fail("CFString wrapping the identifying error string not found or not unique");
        size_t adr_off = find_unique_adr(cf_vm);
        if (!adr_off) fail("ADR referencing the identifying CFString not found or not unique in __text");
        size_t fstart = find_function_start(adr_off, &already[k]);
        if (!fstart) fail("could not locate the enclosing function start");
        if (fstart + 8 > text_off + text_size) fail("function start too close to __text end");
        for (size_t j = 0; j < k; j++)
            if (patch_off[j] == fstart) fail("two targets resolved to the same function");
        patch_off[k] = fstart;
    }

    unsigned changed = 0;
    for (size_t k = 0; k < N; k++) {
        if (already[k]) {
            printf("%s: already patched (file 0x%zx)\n", targets[k].label, patch_off[k]);
        } else {
            memcpy(data + patch_off[k], success, sizeof success);
            printf("%s: patched to return success (file 0x%zx)\n",
                   targets[k].label, patch_off[k]);
            changed++;
        }
    }

    save(argv[2], st.st_mode);
    printf("Wrote %s (%zu bytes, unchanged size).\n", argv[2], length);
    if (changed) puts("Code signature is stale; re-sign with the original entitlements before installation.");
    puts("SSV root-hash install and system-volume sealing are bypassed; device restore/boot still needs testing.");
    free(data);
    return 0;
}
