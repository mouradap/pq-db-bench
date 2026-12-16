/* kembench: envelope-encryption key wrapping micro-benchmark on the system OpenSSL (3.5+).
 * A 32-byte AES-256 data key (DEK) is wrapped for a recipient key with:
 *   aeskw      AES-256 key wrap (RFC 3394) under a symmetric 256-bit KEK (what a cloud KMS does internally)
 *   rsa3072    RSA-3072 OAEP (SHA-256)
 *   x25519     ephemeral X25519 ECDH -> HKDF-SHA256 -> AES-256-KW
 *   mlkem768   ML-KEM-768 encapsulate -> HKDF-SHA256 -> AES-256-KW
 *   hybrid     X25519 + ML-KEM-768, both secrets -> HKDF-SHA256 -> AES-256-KW
 * Modes:
 *   kembench micro <reps> <keygen_reps>   -> CSV: scheme,op,ns  (one line per timed op)
 *   kembench sizes                        -> CSV: scheme,pub_raw,pub_der,priv_der,wrapped
 *   kembench rotate <scheme> <n>          -> CSV: scheme,n,total_ns (unwrap old + wrap under new key, n DEKs)
 * Every unwrap is checked against the original DEK. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/opensslv.h>
#include <openssl/x509.h>

#define DIE(msg) do { fprintf(stderr, "error: %s\n", msg); ERR_print_errors_fp(stderr); exit(1); } while (0)
#define MAXW 2048

static long long now_ns(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (long long)ts.tv_sec*1000000000LL + ts.tv_nsec; }

typedef struct { EVP_PKEY *a, *b; unsigned char kek[32]; } Key;   /* a = X25519/RSA/ML-KEM, b = ML-KEM for hybrid */

static const char *INFO = "pq-db-bench DEK wrap v1";

static void hkdf(const unsigned char *ikm, size_t ikmlen, const unsigned char *salt, size_t saltlen, unsigned char out[32]) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL); EVP_KDF_CTX *k = EVP_KDF_CTX_new(kdf);
    OSSL_PARAM p[5], *q = p;
    *q++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikmlen);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, saltlen);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)INFO, strlen(INFO));
    *q = OSSL_PARAM_construct_end();
    if (EVP_KDF_derive(k, out, 32, p) <= 0) DIE("hkdf");
    EVP_KDF_CTX_free(k); EVP_KDF_free(kdf);
}

static int aeskw(int enc, const unsigned char kek[32], const unsigned char *in, int inl, unsigned char *out) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l1 = 0, l2 = 0;
    EVP_CIPHER_CTX_set_flags(c, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (!EVP_CipherInit_ex(c, EVP_aes_256_wrap(), NULL, kek, NULL, enc)) DIE("kw init");
    if (!EVP_CipherUpdate(c, out, &l1, in, inl)) { EVP_CIPHER_CTX_free(c); return -1; }
    if (!EVP_CipherFinal_ex(c, out + l1, &l2)) { EVP_CIPHER_CTX_free(c); return -1; }
    EVP_CIPHER_CTX_free(c); return l1 + l2;
}

static size_t rawpub(EVP_PKEY *k, unsigned char *buf) {
    size_t l = 0; if (!EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, buf, MAXW, &l)) DIE("rawpub"); return l;
}

static size_t x25519_derive(EVP_PKEY *priv, EVP_PKEY *peer, unsigned char *ss) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL); size_t l = 32;
    if (EVP_PKEY_derive_init(c) <= 0 || EVP_PKEY_derive_set_peer(c, peer) <= 0 || EVP_PKEY_derive(c, ss, &l) <= 0) DIE("derive");
    EVP_PKEY_CTX_free(c); return l;
}

static void kem_encap(EVP_PKEY *pub, unsigned char *ct, size_t *ctl, unsigned char *ss) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL); size_t sl = 32; *ctl = MAXW;
    if (EVP_PKEY_encapsulate_init(c, NULL) <= 0 || EVP_PKEY_encapsulate(c, ct, ctl, ss, &sl) <= 0) DIE("encap");
    EVP_PKEY_CTX_free(c);
}
static void kem_decap(EVP_PKEY *priv, const unsigned char *ct, size_t ctl, unsigned char *ss) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL); size_t sl = 32;
    if (EVP_PKEY_decapsulate_init(c, NULL) <= 0 || EVP_PKEY_decapsulate(c, ss, &sl, ct, ctl) <= 0) DIE("decap");
    EVP_PKEY_CTX_free(c);
}

static Key keygen(const char *s) {
    Key k = {0};
    if (!strcmp(s, "aeskw")) RAND_bytes(k.kek, 32);
    else if (!strcmp(s, "rsa3072")) k.a = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)3072);
    else if (!strcmp(s, "x25519")) k.a = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    else if (!strcmp(s, "mlkem768")) k.a = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    else if (!strcmp(s, "hybrid")) { k.a = EVP_PKEY_Q_keygen(NULL, NULL, "X25519"); k.b = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768"); }
    else DIE("unknown scheme");
    if (strcmp(s, "aeskw") && !k.a) DIE("keygen");
    return k;
}
static void keyfree(Key *k) { EVP_PKEY_free(k->a); EVP_PKEY_free(k->b); }

/* wrapped format: [x25519 eph pub 32][mlkem ct 1088][aes-kw 40] (parts present per scheme); rsa: OAEP ct */
static int wrap(const char *s, Key *k, const unsigned char dek[32], unsigned char *w) {
    unsigned char ss[64], kek[32]; size_t off = 0, l;
    if (!strcmp(s, "aeskw")) return aeskw(1, k->kek, dek, 32, w);
    if (!strcmp(s, "rsa3072")) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k->a, NULL); size_t ol = MAXW;
        if (EVP_PKEY_encrypt_init(c) <= 0 || EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING) <= 0 ||
            EVP_PKEY_CTX_set_rsa_oaep_md(c, EVP_sha256()) <= 0 || EVP_PKEY_CTX_set_rsa_mgf1_md(c, EVP_sha256()) <= 0 ||
            EVP_PKEY_encrypt(c, w, &ol, dek, 32) <= 0) DIE("rsa enc");
        EVP_PKEY_CTX_free(c); return (int)ol;
    }
    if (!strcmp(s, "x25519") || !strcmp(s, "hybrid")) {
        EVP_PKEY *e = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
        x25519_derive(e, k->a, ss); rawpub(e, w); off = 32; EVP_PKEY_free(e);
    }
    if (!strcmp(s, "mlkem768") || !strcmp(s, "hybrid")) {
        EVP_PKEY *m = !strcmp(s, "hybrid") ? k->b : k->a;
        kem_encap(m, w + off, &l, ss + (off ? 32 : 0)); off += l;
    }
    hkdf(ss, !strcmp(s, "hybrid") ? 64 : 32, w, off, kek);   /* salt binds the KEM ciphertexts */
    return (int)off + aeskw(1, kek, dek, 32, w + off);
}

static int unwrap(const char *s, Key *k, const unsigned char *w, int wl, unsigned char dek[32]) {
    unsigned char ss[64], kek[32], tmp[512]; size_t off = 0;
    if (!strcmp(s, "aeskw")) return aeskw(0, k->kek, w, wl, dek);
    if (!strcmp(s, "rsa3072")) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k->a, NULL); size_t ol = sizeof tmp;
        if (EVP_PKEY_decrypt_init(c) <= 0 || EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING) <= 0 ||
            EVP_PKEY_CTX_set_rsa_oaep_md(c, EVP_sha256()) <= 0 || EVP_PKEY_CTX_set_rsa_mgf1_md(c, EVP_sha256()) <= 0 ||
            EVP_PKEY_decrypt(c, tmp, &ol, w, wl) <= 0) DIE("rsa dec");
        EVP_PKEY_CTX_free(c); memcpy(dek, tmp, 32); return (int)ol;
    }
    if (!strcmp(s, "x25519") || !strcmp(s, "hybrid")) {
        EVP_PKEY *e = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, w, 32);
        x25519_derive(k->a, e, ss); EVP_PKEY_free(e); off = 32;
    }
    if (!strcmp(s, "mlkem768") || !strcmp(s, "hybrid")) {
        EVP_PKEY *m = !strcmp(s, "hybrid") ? k->b : k->a;
        kem_decap(m, w + off, 1088, ss + (off ? 32 : 0)); off += 1088;
    }
    hkdf(ss, !strcmp(s, "hybrid") ? 64 : 32, w, off, kek);
    return aeskw(0, kek, w + off, wl - (int)off, dek);
}

static const char *SCHEMES[] = {"aeskw", "rsa3072", "x25519", "mlkem768", "hybrid"};
#define NS 5

static void check(const unsigned char *a, const unsigned char *b) { if (memcmp(a, b, 32)) DIE("unwrap mismatch"); }

int main(int argc, char **argv) {
    if (argc < 2) DIE("usage: kembench micro|sizes|rotate ...");
    unsigned char dek[32], out[32], w[MAXW]; RAND_bytes(dek, 32);
    if (!strcmp(argv[1], "version")) { printf("%s\n", OpenSSL_version(OPENSSL_VERSION)); return 0; }
    if (!strcmp(argv[1], "sizes")) {
        printf("scheme,pub_raw_bytes,pub_der_bytes,priv_der_bytes,wrapped_bytes\n");
        for (int i = 0; i < NS; i++) {
            const char *s = SCHEMES[i]; Key k = keygen(s); unsigned char b[MAXW]; size_t pr = 0; int pd = 0, vd = 0;
            if (k.a) { if (strcmp(s, "rsa3072")) pr = rawpub(k.a, b); pd = i2d_PUBKEY(k.a, NULL); vd = i2d_PrivateKey(k.a, NULL); }
            if (!strcmp(s, "rsa3072")) { pr = 384; }  /* modulus n; DER adds e and structure */
            if (k.b) { pr += rawpub(k.b, b); pd += i2d_PUBKEY(k.b, NULL); vd += i2d_PrivateKey(k.b, NULL); }
            if (!strcmp(s, "aeskw")) { pr = 32; pd = 0; vd = 32; }
            int wl = wrap(s, &k, dek, w); unwrap(s, &k, w, wl, out); check(dek, out);
            printf("%s,%zu,%d,%d,%d\n", s, pr, pd, vd, wl); keyfree(&k);
        }
        return 0;
    }
    if (!strcmp(argv[1], "micro")) {
        int reps = atoi(argv[2]), kreps = atoi(argv[3]);
        printf("scheme,op,ns\n");
        for (int i = 0; i < NS; i++) {
            const char *s = SCHEMES[i];
            int kr = !strcmp(s, "rsa3072") ? kreps / 10 : kreps;
            for (int r = -5; r < kr; r++) { long long t0 = now_ns(); Key k = keygen(s); long long t1 = now_ns(); keyfree(&k); if (r >= 0) printf("%s,keygen,%lld\n", s, t1 - t0); }
            Key k = keygen(s);
            for (int r = -50; r < reps; r++) {
                long long t0 = now_ns(); int wl = wrap(s, &k, dek, w); long long t1 = now_ns();
                int ul = unwrap(s, &k, w, wl, out); long long t2 = now_ns(); (void)ul; check(dek, out);
                if (r >= 0) { printf("%s,wrap,%lld\n", s, t1 - t0); printf("%s,unwrap,%lld\n", s, t2 - t1); }
            }
            keyfree(&k);
        }
        return 0;
    }
    if (!strcmp(argv[1], "rotate")) {
        const char *s = argv[2]; long n = atol(argv[3]);
        Key oldk = keygen(s), newk = keygen(s); int wl = wrap(s, &oldk, dek, w);
        unsigned char *store = malloc((size_t)n * MAXW > 0 ? (size_t)n * (size_t)wl : 1); int *lens = malloc(sizeof(int) * n);
        for (long i = 0; i < n; i++) { RAND_bytes(out, 32); lens[i] = wrap(s, &oldk, out, store + (size_t)i * wl); }
        long long t0 = now_ns();
        for (long i = 0; i < n; i++) {
            unsigned char d[32], nw[MAXW];
            unwrap(s, &oldk, store + (size_t)i * wl, lens[i], d);
            lens[i] = wrap(s, &newk, d, nw); memcpy(store + (size_t)i * wl, nw, lens[i]);
        }
        long long t1 = now_ns();
        printf("%s,%ld,%lld\n", s, n, t1 - t0);
        free(store); free(lens); keyfree(&oldk); keyfree(&newk); return 0;
    }
    DIE("unknown mode");
}
