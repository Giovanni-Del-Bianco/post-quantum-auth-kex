/*
 * kem_commented.c
 *
 * Teaching example: Key Encapsulation Mechanisms (KEMs) with OpenSSL 3.5.0.
 *
 * This program compares the basic performance of an EC-based KEM-style exchange
 * using X25519 and a post-quantum KEM using ML-KEM-768.  It demonstrates:
 *
 *   1. Key generation with the OpenSSL EVP_PKEY API.
 *   2. Public-key extraction as an encoded octet string.
 *   3. Reconstructing an EVP_PKEY public key from its encoded form.
 *   4. Encapsulation: produce a ciphertext/encapsulation value and a shared secret.
 *   5. Decapsulation: recover the same shared secret using the private key.
 *
 * OpenSSL 3.x exposes modern algorithms through provider-backed EVP interfaces.
 * In a classroom setting, students can change the algorithm names in main() to
 * compare classical and post-quantum KEM behavior, assuming the OpenSSL build
 * and loaded providers support the selected algorithms.
 */

#include <openssl/evp.h>          /* High-level OpenSSL EVP interface for keys and KEM operations. */
#include <openssl/core_names.h>   /* Names of provider parameters, e.g. OSSL_PKEY_PARAM_PUB_KEY. */
#include <openssl/err.h>          /* OpenSSL error-printing functions. */
#include <string.h>               /* memcmp(), used to compare derived shared secrets. */
#include <stdio.h>                /* printf(), fprintf(), stderr. */
#include <stdlib.h>               /* exit(), EXIT_FAILURE. */
#include <time.h>                 /* clock_gettime(), struct timespec, CLOCK_MONOTONIC. */

/* Global start and end timestamps used by the simple benchmark timer. */
struct timespec start_time, end_time;

/*
 * start_timer()
 *
 * Records the current monotonic-clock time.
 *
 * CLOCK_MONOTONIC is appropriate for benchmarking because it is not affected by
 * wall-clock changes such as NTP updates or daylight-saving-time adjustments.
 */
void start_timer(void) {
    /* Store the benchmark start time in the global start_time variable. */
    clock_gettime(CLOCK_MONOTONIC, &start_time);
}

/*
 * stop_timer()
 *
 * Records the current monotonic-clock time and returns elapsed time in ms.
 *
 * Return value:
 *   Elapsed time between start_timer() and stop_timer(), expressed in milliseconds.
 */
double stop_timer(void) {
    /* Store the benchmark end time in the global end_time variable. */
    clock_gettime(CLOCK_MONOTONIC, &end_time);

    /* Difference in whole seconds between the two timestamps. */
    long seconds = end_time.tv_sec - start_time.tv_sec;

    /* Difference in nanoseconds within the current second. */
    long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;

    /*
     * Convert the seconds part to milliseconds and the nanoseconds part to
     * milliseconds, then add both components.
     */
    double elapsed_ms = seconds * 1000.0 + nanoseconds / 1e6;

    /* Return the elapsed benchmark interval. */
    return elapsed_ms;
}

/*
 * CHECK_OSSL_CALL(call)
 *
 * Helper macro for OpenSSL functions that return 1 on success.
 *
 * If the wrapped call fails, the macro prints the OpenSSL error stack and
 * terminates the program.  This is acceptable for a compact teaching program;
 * production libraries would usually return errors to the caller instead.
 */
#define CHECK_OSSL_CALL(call)                                                    \
    do {                                                                         \
        /* Most OpenSSL EVP functions used here return 1 for success. */          \
        if ((call) != 1) {                                                       \
            /* Report the source location where the failing call was checked. */  \
            fprintf(stderr, "OpenSSL error at %s:%d\n", __FILE__, __LINE__);      \
            /* Print detailed OpenSSL provider/library errors, if available. */   \
            ERR_print_errors_fp(stderr);                                         \
            /* Abort execution because later cryptographic state is unreliable. */\
            exit(EXIT_FAILURE);                                                  \
        }                                                                        \
    } while (0)

/*
 * CHECK_OSSL_PTR(ptr)
 *
 * Helper macro for OpenSSL allocation/factory functions that return NULL on
 * failure.
 */
#define CHECK_OSSL_PTR(ptr)                                                      \
    do {                                                                         \
        /* NULL means allocation, object creation, or provider lookup failed. */   \
        if ((ptr) == NULL) {                                                     \
            /* Report the source location where the NULL pointer was detected. */ \
            fprintf(stderr, "OpenSSL error at %s:%d\n", __FILE__, __LINE__);      \
            /* Print any OpenSSL error-stack entries related to the failure. */   \
            ERR_print_errors_fp(stderr);                                         \
            /* Stop immediately to avoid dereferencing a NULL pointer. */         \
            exit(EXIT_FAILURE);                                                  \
        }                                                                        \
    } while (0)

/*
 * KemGenResult
 *
 * Holds the result of KEM key generation.
 *
 * Fields:
 *   privkey    OpenSSL private-key object.  It owns the private key material and
 *              must be released with EVP_PKEY_free().
 *   pubkey     Encoded public key bytes extracted from privkey.  Must be
 *              released with OPENSSL_free().
 *   pubkey_len Length of pubkey in bytes.
 */
typedef struct {
    EVP_PKEY *privkey;       /* Provider-backed private key object. */
    unsigned char *pubkey;   /* Encoded public key bytes. */
    size_t pubkey_len;       /* Public key length in bytes. */
} KemGenResult;

/*
 * KemEncapResult
 *
 * Holds the result of KEM encapsulation.
 *
 * Fields:
 *   encap      Encapsulation value / KEM ciphertext sent to the private-key owner.
 *   encap_len  Length of encap in bytes.
 *   sk         Shared secret generated by the encapsulator.
 *   sk_len     Length of sk in bytes.
 */
typedef struct {
    unsigned char *encap;    /* Encapsulation value, sometimes called ciphertext. */
    size_t encap_len;        /* Encapsulation value length in bytes. */
    unsigned char *sk;       /* Shared secret produced by encapsulation. */
    size_t sk_len;           /* Shared secret length in bytes. */
} KemEncapResult;

/*
 * KemDecapResult
 *
 * Holds the result of KEM decapsulation.
 *
 * Fields:
 *   sk         Shared secret recovered by the decapsulator.
 *   sk_len     Length of sk in bytes.
 */
typedef struct {
    unsigned char *sk;       /* Shared secret recovered from encap and the private key. */
    size_t sk_len;           /* Shared secret length in bytes. */
} KemDecapResult;

/*
 * kem_generate()
 *
 * Generates a KEM key pair for the algorithm named by alg.
 *
 * Parameter:
 *   alg  OpenSSL algorithm name, for example "X25519" or "MLKEM768".
 *
 * Return value:
 *   A KemGenResult containing an EVP_PKEY private key and the encoded public key.
 *
 * OpenSSL concepts:
 *   EVP_PKEY_CTX_new_from_name() asks the provider layer for an implementation
 *   of the named key type.  EVP_PKEY_keygen* then creates a provider-backed key.
 */
KemGenResult kem_generate(const char *alg) {
    /* Initialize all result fields to zero/NULL for safer error handling. */
    KemGenResult result = {0};

    /* Context object used to configure and perform key generation. */
    EVP_PKEY_CTX *ctx = NULL;

    /* Create a key-management context for the selected algorithm. */
    ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);

    /* Fail early if OpenSSL cannot find or allocate the algorithm context. */
    CHECK_OSSL_PTR(ctx);

    /* Initialize the context for key generation. */
    CHECK_OSSL_CALL(EVP_PKEY_keygen_init(ctx));

    /* Generate the private key; the matching public key is stored inside it. */
    CHECK_OSSL_CALL(EVP_PKEY_keygen(ctx, &result.privkey));

    /* The context is no longer needed after key generation. */
    EVP_PKEY_CTX_free(ctx);

    /*
     * First public-key extraction pass:
     * passing a NULL output buffer asks OpenSSL for the required byte length.
     */
    CHECK_OSSL_CALL(EVP_PKEY_get_octet_string_param(
        result.privkey,                 /* Key object containing the public component. */
        OSSL_PKEY_PARAM_PUB_KEY,         /* Provider parameter name for the public key. */
        NULL,                            /* No output buffer: query required length only. */
        0,                               /* Output buffer size is zero for length query. */
        &result.pubkey_len));            /* Receives required public-key byte length. */

    /* Allocate storage for the encoded public key using OpenSSL's allocator. */
    result.pubkey = OPENSSL_malloc(result.pubkey_len);

    /* Confirm that the public-key buffer allocation succeeded. */
    CHECK_OSSL_PTR(result.pubkey);

    /*
     * Second public-key extraction pass:
     * now provide a real buffer so OpenSSL can copy the public-key bytes.
     */
    CHECK_OSSL_CALL(EVP_PKEY_get_octet_string_param(
        result.privkey,                 /* Key object from which to extract public bytes. */
        OSSL_PKEY_PARAM_PUB_KEY,         /* Request the public-key parameter. */
        result.pubkey,                   /* Destination buffer for encoded public key. */
        result.pubkey_len,               /* Size of destination buffer. */
        &result.pubkey_len));            /* Receives actual number of bytes written. */

    /* Return both private key and encoded public key to the caller. */
    return result;
}

/*
 * kem_pubkey_from_encoded()
 *
 * Reconstructs an EVP_PKEY public-key object from encoded public-key bytes.
 *
 * Parameters:
 *   alg        OpenSSL algorithm name matching the encoded key.
 *   pubkey     Encoded public-key bytes.
 *   pubkey_len Length of pubkey in bytes.
 *
 * Return value:
 *   An EVP_PKEY object containing only the public key.  The caller must release
 *   it with EVP_PKEY_free().
 */
EVP_PKEY *kem_pubkey_from_encoded(const char *alg,
                                  const unsigned char *pubkey,
                                  size_t pubkey_len) {
    /* Public-key object to be constructed by EVP_PKEY_fromdata(). */
    EVP_PKEY *pub = NULL;

    /*
     * Parameter array passed to OpenSSL's provider-based key import API.
     *
     * OSSL_PARAM arrays are terminated by OSSL_PARAM_construct_end().
     */
    OSSL_PARAM params[] = {
        /*
         * Supply the encoded public key as the OSSL_PKEY_PARAM_PUB_KEY parameter.
         * The cast is required because OSSL_PARAM uses a non-const data pointer.
         */
        OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PUB_KEY,     /* Parameter name expected by the provider. */
            (void *)pubkey,              /* Public-key byte buffer. */
            pubkey_len),                 /* Number of public-key bytes. */

        /* Mark the end of the parameter array. */
        OSSL_PARAM_construct_end()
    };

    /* Create a context for constructing a key object of the selected algorithm. */
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);

    /* Ensure the provider supports this algorithm and context allocation worked. */
    CHECK_OSSL_PTR(ctx);

    /* Initialize the context for importing key data from OSSL_PARAM values. */
    CHECK_OSSL_CALL(EVP_PKEY_fromdata_init(ctx));

    /* Import a public key, not a private key or full keypair, from params. */
    CHECK_OSSL_CALL(EVP_PKEY_fromdata(
        ctx,                            /* Import context. */
        &pub,                           /* Receives the newly constructed key. */
        EVP_PKEY_PUBLIC_KEY,            /* Selection: import public-key material only. */
        params));                       /* Parameters containing the public key bytes. */

    /* The import context is no longer needed once the EVP_PKEY is created. */
    EVP_PKEY_CTX_free(ctx);

    /* Return the newly created public-key object to the caller. */
    return pub;
}

/*
 * kem_encapsulate()
 *
 * Performs KEM encapsulation to a peer's public key.
 *
 * Parameters:
 *   alg_name            OpenSSL algorithm name.
 *   peer_pubkey_encoded Encoded public key of the receiving party.
 *   pubkey_len          Length of peer_pubkey_encoded in bytes.
 *
 * Return value:
 *   A KemEncapResult containing:
 *     - encap: the encapsulation value/ciphertext to send to the private-key owner;
 *     - sk:    the encapsulator's copy of the shared secret.
 */
KemEncapResult kem_encapsulate(const char *alg_name,
                               unsigned char *peer_pubkey_encoded,
                               size_t pubkey_len) {
    /* Initialize all output pointers and lengths to zero. */
    KemEncapResult result = {0};

    /* Convert the encoded public key into an EVP_PKEY object usable by OpenSSL. */
    EVP_PKEY *peer_pubkey = kem_pubkey_from_encoded(
        alg_name,                       /* Algorithm associated with the key bytes. */
        peer_pubkey_encoded,            /* Encoded public key bytes. */
        pubkey_len);                    /* Encoded public key length. */

    /* Create an operation context bound to the peer public key. */
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(peer_pubkey, NULL);

    /* Ensure the encapsulation context was created successfully. */
    CHECK_OSSL_PTR(ctx);

    /* Initialize the context for KEM encapsulation. */
    CHECK_OSSL_CALL(EVP_PKEY_encapsulate_init(ctx, NULL));

    /*
     * First encapsulation pass:
     * passing NULL output buffers asks OpenSSL for required output lengths.
     */
    CHECK_OSSL_CALL(EVP_PKEY_encapsulate(
        ctx,                             /* Encapsulation context. */
        NULL,                            /* No encap buffer yet: query encap length. */
        &result.encap_len,               /* Receives required encap length. */
        NULL,                            /* No shared-secret buffer yet: query length. */
        &result.sk_len));                /* Receives required shared-secret length. */

    /* Allocate the encapsulation/ciphertext buffer. */
    result.encap = OPENSSL_malloc(result.encap_len);

    /* Ensure the encapsulation buffer allocation succeeded. */
    CHECK_OSSL_PTR(result.encap);

    /* Allocate the shared-secret buffer. */
    result.sk = OPENSSL_malloc(result.sk_len);

    /* Ensure the shared-secret buffer allocation succeeded. */
    CHECK_OSSL_PTR(result.sk);

    /*
     * Second encapsulation pass:
     * OpenSSL now writes both the encapsulation value and the shared secret.
     */
    CHECK_OSSL_CALL(EVP_PKEY_encapsulate(
        ctx,                             /* Encapsulation context. */
        result.encap,                    /* Output buffer for encapsulation value. */
        &result.encap_len,               /* In/out length for encapsulation value. */
        result.sk,                       /* Output buffer for shared secret. */
        &result.sk_len));                /* In/out length for shared secret. */

    /* Release the operation context. */
    EVP_PKEY_CTX_free(ctx);

    /* Release the temporary public-key object reconstructed from encoded bytes. */
    EVP_PKEY_free(peer_pubkey);

    /* Return encapsulation value and shared secret to the caller. */
    return result;
}

/*
 * kem_decapsulate()
 *
 * Performs KEM decapsulation using the private key and received encapsulation.
 *
 * Parameters:
 *   privkey   Receiver's private key.
 *   encap     Encapsulation value/ciphertext produced by kem_encapsulate().
 *   encap_len Length of encap in bytes.
 *
 * Return value:
 *   A KemDecapResult containing the decapsulated shared secret.
 */
KemDecapResult kem_decapsulate(EVP_PKEY *privkey,
                               const unsigned char *encap,
                               size_t encap_len) {
    /* Initialize result.sk to NULL and result.sk_len to zero. */
    KemDecapResult result = {0};

    /* Create a decapsulation context bound to the private key. */
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(privkey, NULL);

    /* Ensure the context was allocated successfully. */
    CHECK_OSSL_PTR(ctx);

    /* Initialize the context for KEM decapsulation. */
    CHECK_OSSL_CALL(EVP_PKEY_decapsulate_init(ctx, NULL));

    /*
     * First decapsulation pass:
     * passing a NULL shared-secret buffer asks for the required output length.
     */
    CHECK_OSSL_CALL(EVP_PKEY_decapsulate(
        ctx,                             /* Decapsulation context. */
        NULL,                            /* No output buffer yet: query length only. */
        &result.sk_len,                  /* Receives required shared-secret length. */
        encap,                           /* Input encapsulation value. */
        encap_len));                     /* Length of input encapsulation value. */

    /* Allocate the buffer that will receive the recovered shared secret. */
    result.sk = OPENSSL_malloc(result.sk_len);

    /* Ensure the shared-secret buffer allocation succeeded. */
    CHECK_OSSL_PTR(result.sk);

    /*
     * Second decapsulation pass:
     * OpenSSL writes the recovered shared secret into result.sk.
     */
    CHECK_OSSL_CALL(EVP_PKEY_decapsulate(
        ctx,                             /* Decapsulation context. */
        result.sk,                       /* Output buffer for recovered shared secret. */
        &result.sk_len,                  /* In/out length for recovered shared secret. */
        encap,                           /* Input encapsulation value. */
        encap_len));                     /* Input encapsulation length. */

    /* Release the operation context. */
    EVP_PKEY_CTX_free(ctx);

    /* Return the recovered shared secret to the caller. */
    return result;
}

/*
 * run_kem_exchange()
 *
 * Runs one complete KEM exchange for a selected algorithm and prints timings.
 *
 * Parameter:
 *   alg_name  OpenSSL algorithm name, e.g. "X25519" or "MLKEM768".
 *
 * Benchmark note:
 *   This simple timing code is useful for classroom experiments, but it is not a
 *   rigorous microbenchmark.  For stronger measurements, run many iterations,
 *   discard warm-up runs, pin CPU frequency/cores if possible, and compute
 *   statistics such as median and percentiles.
 */
void run_kem_exchange(const char *alg_name) {
    /* Print a section header identifying the algorithm being tested. */
    printf("\nKEM Key Exchange using %s\n", alg_name);

    /* Start timing key generation. */
    start_timer();

    /* Generate the receiver's KEM key pair. */
    KemGenResult gen = kem_generate(alg_name);

    /* Stop timing key generation and compute elapsed milliseconds. */
    double elapsed_ms = stop_timer();

    /* Report encoded public-key size and key-generation time. */
    printf("pubkey size: %zu, time: %.3f ms\n", gen.pubkey_len, elapsed_ms);

    /* Start timing encapsulation. */
    start_timer();

    /* Encapsulate to the receiver's public key. */
    KemEncapResult encap = kem_encapsulate(
        alg_name,                       /* Algorithm to use for encapsulation. */
        gen.pubkey,                     /* Receiver's encoded public key. */
        gen.pubkey_len);                /* Receiver public-key length. */

    /* Stop timing encapsulation. */
    elapsed_ms = stop_timer();

    /* Report encapsulation/ciphertext size and encapsulation time. */
    printf("encap size: %zu, time: %.3f ms\n", encap.encap_len, elapsed_ms);

    /* Start timing decapsulation. */
    start_timer();

    /* Decapsulate using the receiver's private key and the encapsulation value. */
    KemDecapResult decap = kem_decapsulate(
        gen.privkey,                    /* Receiver's private key. */
        encap.encap,                    /* Encapsulation value produced earlier. */
        encap.encap_len);               /* Encapsulation value length. */

    /* Stop timing decapsulation. */
    elapsed_ms = stop_timer();

    /* Report decapsulation time. */
    printf("decap time: %.3f ms\n", elapsed_ms);

    /*
     * A successful KEM exchange means both sides derived identical shared-secret
     * bytes of identical length.
     */
    if (encap.sk_len == decap.sk_len &&
        memcmp(encap.sk, decap.sk, encap.sk_len) == 0) {
        /* Shared-secret verification succeeded. */
        printf("Shared secrets match (%zu bytes)\n", encap.sk_len);
    } else {
        /* Shared-secret verification failed; this indicates an error or mismatch. */
        printf("Shared secrets DO NOT match\n");
    }

    /* Release the encoded public-key buffer allocated with OPENSSL_malloc(). */
    OPENSSL_free(gen.pubkey);

    /*
     * Release the private-key object.
     *
     * Important correction: EVP_PKEY objects must be freed with EVP_PKEY_free(),
     * not OPENSSL_free().  Calling OPENSSL_free(gen.privkey) would be incorrect
     * because EVP_PKEY is an OpenSSL object with internal reference counts and
     * provider-owned resources.
     */
    EVP_PKEY_free(gen.privkey);

    /* Release the encapsulation/ciphertext buffer. */
    OPENSSL_free(encap.encap);

    /* Release the encapsulator's shared-secret buffer. */
    OPENSSL_free(encap.sk);

    /* Release the decapsulator's shared-secret buffer. */
    OPENSSL_free(decap.sk);
}

/*
 * main()
 *
 * Program entry point.
 *
 * The two sample algorithms are:
 *   X25519    Classical elliptic-curve Diffie-Hellman style key agreement exposed
 *             through OpenSSL's KEM-like encapsulate/decapsulate interface.
 *   MLKEM768  NIST-standardized post-quantum KEM security level commonly used
 *             for practical PQC experiments.
 */
int main(void) {
    /* Run one complete exchange using X25519. */
    run_kem_exchange("X25519");

    /* Run one complete exchange using ML-KEM-768. */
    run_kem_exchange("MLKEM768");

    /* Return zero to indicate successful program termination. */
    return 0;
}
