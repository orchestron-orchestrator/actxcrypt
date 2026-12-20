#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <crypt.h>

// crypt takes C strings, which end at a NUL, so a NUL in an argument raises
// instead of cutting the argument short
static struct B_ValueError xcryptQ_libQ_phrase_nul_error =
    STATIC_EXCEPTION(B_ValueError, "phrase contains a NUL byte");
static struct B_ValueError xcryptQ_libQ_setting_nul_error =
    STATIC_EXCEPTION(B_ValueError, "setting contains a NUL byte");
static struct B_ValueError xcryptQ_libQ_salt_or_setting_nul_error =
    STATIC_EXCEPTION(B_ValueError, "salt or setting contains a NUL byte");
static struct B_ValueError xcryptQ_libQ_ident_nul_error =
    STATIC_EXCEPTION(B_ValueError, "bcrypt ident contains a NUL byte");
static struct B_ValueError xcryptQ_libQ_crypt_failed_error =
    STATIC_EXCEPTION(B_ValueError, "crypt failed");
static struct B_ValueError xcryptQ_libQ_negative_rounds_error =
    STATIC_EXCEPTION(B_ValueError, "rounds must be non-negative");
static struct B_ValueError xcryptQ_libQ_salt_too_long_error =
    STATIC_EXCEPTION(B_ValueError, "salt too long");
static struct B_ValueError xcryptQ_libQ_missing_bcrypt_ident_error =
    STATIC_EXCEPTION(B_ValueError, "bcrypt ident must be set");
static struct B_ValueError xcryptQ_libQ_internal_error =
    STATIC_EXCEPTION(B_ValueError, "internal error");
static struct B_ValueError xcryptQ_libQ_invalid_bcrypt_ident_error =
    STATIC_EXCEPTION(B_ValueError, "invalid bcrypt ident");
static struct B_ValueError xcryptQ_libQ_missing_salt_error =
    STATIC_EXCEPTION(B_ValueError, "salt must be provided");
static struct B_ValueError xcryptQ_libQ_bcrypt_2x_error =
    STATIC_EXCEPTION(B_ValueError, "bcrypt ident 2x cannot be used for new hashes");
static struct B_ValueError xcryptQ_libQ_bcrypt_rounds_error =
    STATIC_EXCEPTION(B_ValueError, "bcrypt rounds must be between 4 and 31");
static struct B_ValueError xcryptQ_libQ_scrypt_n_error =
    STATIC_EXCEPTION(B_ValueError, "scrypt n must be a power of 2 greater than 1");
static struct B_ValueError xcryptQ_libQ_scrypt_r_p_error =
    STATIC_EXCEPTION(B_ValueError, "scrypt r and p must be positive");
static struct B_ValueError xcryptQ_libQ_scrypt_r_p_product_error =
    STATIC_EXCEPTION(B_ValueError, "scrypt requires r * p < 2^30");
static struct B_ValueError xcryptQ_libQ_scrypt_dklen_error =
    STATIC_EXCEPTION(B_ValueError, "scrypt dklen must be positive");
static struct B_ValueError xcryptQ_libQ_scrypt_dklen_too_large_error =
    STATIC_EXCEPTION(B_ValueError, "scrypt dklen is too large");

// Wipes and frees a copy that may hold a secret
static void free_secret(unsigned char *copy, size_t len) {
    if (copy == NULL)
        return;
    volatile unsigned char *p = copy;
    while (len-- > 0)
        *p++ = 0;
    free(copy);
}

void xcryptQ_libQ___ext_init__() {
    // NOP
}

static B_str xcrypt__crypt(const char *phrase, const char *setting) {
    struct crypt_data data;
    memset(&data, 0, sizeof(data));

    char *result = crypt_r(phrase, setting, &data);
    if (result == NULL) {
        char buf[256];
        snprintf(buf, sizeof(buf), "crypt failed: %s", strerror(errno));
        RAISE(B_ValueError, actStrFromCStringCopy(buf));
    }
    if (result[0] == '*') {
        RAISE_EXC(&xcryptQ_libQ_crypt_failed_error);
    }
    return actStrFromCStringCopy(result);
}

static const char *xcrypt__build_setting(const char *prefix,
                                         const char *salt_or_setting,
                                         long rounds,
                                         char *buffer,
                                         size_t buffer_len) {
    if (rounds < 0) {
        RAISE_EXC(&xcryptQ_libQ_negative_rounds_error);
    }
    const size_t prefix_len = strlen(prefix);
    if (strncmp(salt_or_setting, prefix, prefix_len) == 0) {
        return salt_or_setting;
    }

    if (rounds > 0) {
        int n = snprintf(buffer, buffer_len, "%srounds=%ld$%s",
                         prefix, rounds, salt_or_setting);
        if (n < 0 || (size_t)n >= buffer_len) {
            RAISE_EXC(&xcryptQ_libQ_salt_too_long_error);
        }
    } else {
        int n = snprintf(buffer, buffer_len, "%s%s", prefix, salt_or_setting);
        if (n < 0 || (size_t)n >= buffer_len) {
            RAISE_EXC(&xcryptQ_libQ_salt_too_long_error);
        }
    }

    return buffer;
}

static B_str xcrypt__gensalt(const char *prefix, long rounds);

static const char *xcrypt__normalize_bcrypt_ident(const char *ident,
                                                  char *out,
                                                  size_t out_len) {
    if (ident == NULL) {
        RAISE_EXC(&xcryptQ_libQ_missing_bcrypt_ident_error);
    }
    if (out_len < 3) {
        RAISE_EXC(&xcryptQ_libQ_internal_error);
    }
    size_t len = strlen(ident);
    if (len == 4 && ident[0] == '$' && ident[1] == '2' && ident[3] == '$') {
        out[0] = '2';
        out[1] = ident[2];
        out[2] = '\0';
    } else if (len == 2 && ident[0] == '2') {
        out[0] = '2';
        out[1] = ident[1];
        out[2] = '\0';
    } else {
        RAISE_EXC(&xcryptQ_libQ_invalid_bcrypt_ident_error);
    }
    if (!(out[1] == 'a' || out[1] == 'b' || out[1] == 'x' || out[1] == 'y')) {
        RAISE_EXC(&xcryptQ_libQ_invalid_bcrypt_ident_error);
    }
    return out;
}

static const char *xcrypt__build_setting_bcrypt(const char *salt_or_setting,
                                                long rounds,
                                                const char *ident,
                                                char *buffer,
                                                size_t buffer_len) {
    if (rounds < 0) {
        RAISE_EXC(&xcryptQ_libQ_negative_rounds_error);
    }
    if (salt_or_setting == NULL) {
        RAISE_EXC(&xcryptQ_libQ_missing_salt_error);
    }
    if (strncmp(salt_or_setting, "$2", 2) == 0) {
        return salt_or_setting;
    }

    char ident_buf[3];
    const char *ident_norm = xcrypt__normalize_bcrypt_ident(ident, ident_buf, sizeof(ident_buf));
    if (ident_norm[1] == 'x') {
        RAISE_EXC(&xcryptQ_libQ_bcrypt_2x_error);
    }
    if (rounds == 0) {
        rounds = 5;
    }
    if (rounds < 4 || rounds > 31) {
        RAISE_EXC(&xcryptQ_libQ_bcrypt_rounds_error);
    }

    int n = snprintf(buffer, buffer_len, "$%s$%02ld$%s",
                     ident_norm, rounds, salt_or_setting);
    if (n < 0 || (size_t)n >= buffer_len) {
        RAISE_EXC(&xcryptQ_libQ_salt_too_long_error);
    }

    return buffer;
}

static B_str xcrypt__gensalt_bcrypt(long rounds, const char *ident) {
    char ident_buf[3];
    const char *ident_norm = xcrypt__normalize_bcrypt_ident(ident, ident_buf, sizeof(ident_buf));
    if (ident_norm[1] == 'x') {
        RAISE_EXC(&xcryptQ_libQ_bcrypt_2x_error);
    }
    char prefix[5] = { '$', '2', ident_norm[1], '$', '\0' };
    return xcrypt__gensalt(prefix, rounds);
}

B_str xcryptQ_libQ_crypt(B_str phrase, B_str setting) {
    const char *phrase_c = actStrToCString(phrase, &xcryptQ_libQ_phrase_nul_error);
    const char *setting_c = actStrToCString(setting, &xcryptQ_libQ_setting_nul_error);
    return xcrypt__crypt(phrase_c, setting_c);
}

B_str xcryptQ_libQ__crypt_sha256(B_str phrase, B_str salt_or_setting, int64_t rounds) {
    char setting_buf[CRYPT_GENSALT_OUTPUT_SIZE];
    const char *setting = xcrypt__build_setting(
        "$5$",
        actStrToCString(salt_or_setting, &xcryptQ_libQ_salt_or_setting_nul_error),
        (long)rounds,
        setting_buf,
        sizeof(setting_buf)
    );
    return xcrypt__crypt(actStrToCString(phrase, &xcryptQ_libQ_phrase_nul_error), setting);
}

B_str xcryptQ_libQ__crypt_sha512(B_str phrase, B_str salt_or_setting, int64_t rounds) {
    char setting_buf[CRYPT_GENSALT_OUTPUT_SIZE];
    const char *setting = xcrypt__build_setting(
        "$6$",
        actStrToCString(salt_or_setting, &xcryptQ_libQ_salt_or_setting_nul_error),
        (long)rounds,
        setting_buf,
        sizeof(setting_buf)
    );
    return xcrypt__crypt(actStrToCString(phrase, &xcryptQ_libQ_phrase_nul_error), setting);
}

B_str xcryptQ_libQ__crypt_md5(B_str phrase, B_str salt_or_setting) {
    char setting_buf[CRYPT_GENSALT_OUTPUT_SIZE];
    const char *setting = xcrypt__build_setting(
        "$1$",
        actStrToCString(salt_or_setting, &xcryptQ_libQ_salt_or_setting_nul_error),
        0,
        setting_buf,
        sizeof(setting_buf)
    );
    return xcrypt__crypt(actStrToCString(phrase, &xcryptQ_libQ_phrase_nul_error), setting);
}

B_str xcryptQ_libQ__crypt_bcrypt(B_str phrase, B_str salt_or_setting, int64_t rounds, B_str ident) {
    char setting_buf[CRYPT_GENSALT_OUTPUT_SIZE];
    const char *setting = xcrypt__build_setting_bcrypt(
        actStrToCString(salt_or_setting, &xcryptQ_libQ_salt_or_setting_nul_error),
        (long)rounds,
        actStrToCString(ident, &xcryptQ_libQ_ident_nul_error),
        setting_buf,
        sizeof(setting_buf)
    );
    return xcrypt__crypt(actStrToCString(phrase, &xcryptQ_libQ_phrase_nul_error), setting);
}

static B_str xcrypt__gensalt(const char *prefix, long rounds) {
    if (rounds < 0) {
        RAISE_EXC(&xcryptQ_libQ_negative_rounds_error);
    }
    uint8_t rbytes[16];
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(rbytes, sizeof(rbytes));
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        char buf[256];
        snprintf(buf, sizeof(buf), "gensalt failed: %s", strerror(errno));
        RAISE(B_ValueError, actStrFromCStringCopy(buf));
    }
    ssize_t nread = read(fd, rbytes, sizeof(rbytes));
    close(fd);
    if (nread < 0 || (size_t)nread != sizeof(rbytes)) {
        char buf[256];
        snprintf(buf, sizeof(buf), "gensalt failed: %s", strerror(errno));
        RAISE(B_ValueError, actStrFromCStringCopy(buf));
    }
#endif
    char output[CRYPT_GENSALT_OUTPUT_SIZE];
    char *result = crypt_gensalt_rn(prefix, (unsigned long)rounds,
                                    (const char *)rbytes, (int)sizeof(rbytes),
                                    output, sizeof(output));
    if (result == NULL || result[0] == '*') {
        char buf[256];
        snprintf(buf, sizeof(buf), "gensalt failed: %s", strerror(errno));
        RAISE(B_ValueError, actStrFromCStringCopy(buf));
    }
    return actStrFromCStringCopy(result);
}

B_str xcryptQ_libQ__gensalt_sha256(int64_t rounds) {
    return xcrypt__gensalt("$5$", (long)rounds);
}

B_str xcryptQ_libQ__gensalt_sha512(int64_t rounds) {
    return xcrypt__gensalt("$6$", (long)rounds);
}

B_str xcryptQ_libQ__gensalt_md5() {
    return xcrypt__gensalt("$1$", 0);
}

B_str xcryptQ_libQ__gensalt_bcrypt(int64_t rounds, B_str ident) {
    return xcrypt__gensalt_bcrypt((long)rounds, actStrToCString(ident, &xcryptQ_libQ_ident_nul_error));
}

// Raw scrypt KDF.  n must be a power of 2 > 1; r * p < 2^30; dklen <= (2^32 - 1) * 32.
B_bytes xcryptQ_libQ_scrypt(B_bytes phrase, B_bytes salt,
                           int64_t n, int64_t r, int64_t p, int64_t dklen) {
    if (n < 2 || (n & (n - 1)) != 0) {
        RAISE_EXC(&xcryptQ_libQ_scrypt_n_error);
    }
    if (r <= 0 || p <= 0) {
        RAISE_EXC(&xcryptQ_libQ_scrypt_r_p_error);
    }
    if ((uint64_t)r * (uint64_t)p >= (1ULL << 30)) {
        RAISE_EXC(&xcryptQ_libQ_scrypt_r_p_product_error);
    }
    if (dklen <= 0) {
        RAISE_EXC(&xcryptQ_libQ_scrypt_dklen_error);
    }
    if (dklen > (int64_t)UINT32_MAX * 32 || (uint64_t)dklen > SIZE_MAX) {
        RAISE_EXC(&xcryptQ_libQ_scrypt_dklen_too_large_error);
    }

    // scrypt writes all dklen bytes, so the result is written in place
    B_bytes res = actBytesUnfilled(dklen);
    int rc = 0;
    int err = 0;
    // A node is read from a malloc'd copy, which the handler wipes and frees
    // if the other copy cannot be made. The copies are assigned after the
    // setjmp of $PUSH and read in the handler, thus volatile.
    unsigned char *volatile copies[2] = {NULL, NULL};
    struct JumpBuf frame;
    if ($PUSH(&frame)) {
        const uint8_t *phrase_bytes = actBytesRead(phrase, &copies[0]);
        const uint8_t *salt_bytes = actBytesRead(salt, &copies[1]);
        rc = crypto_scrypt(phrase_bytes, (size_t)phrase->nbytes,
                           salt_bytes, (size_t)salt->nbytes,
                           (uint64_t)n, (uint32_t)r, (uint32_t)p,
                           res->bytes, (size_t)dklen);
        err = errno;
        $DROP();
    } else {
        B_BaseException ex = $POP();
        free_secret(copies[0], (size_t)phrase->nbytes);
        free(copies[1]);
        $RAISE(ex);
    }
    free_secret(copies[0], (size_t)phrase->nbytes);
    free(copies[1]);
    if (rc != 0) {
        char buf[128];
        snprintf(buf, sizeof(buf), "scrypt failed: %s", strerror(err));
        RAISE(B_ValueError, actStrFromCStringCopy(buf));
    }
    return res;
}
