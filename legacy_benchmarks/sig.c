/*
 * sig.c
 *
 * Teaching example: measure the time needed to create and verify digital
 * signatures through OpenSSL's high-level EVP API.
 *
 * The same source can be used with classic EC-based signature keys and
 * OpenSSL 3.5.0-supported post-quantum signature keys, provided that the
 * input key files are compatible with the OpenSSL build/provider in use.
 *
 * Important teaching notes:
 *   - The EVP API hides most algorithm-specific details behind EVP_PKEY.
 *   - EVP_DigestSign* and EVP_DigestVerify* are "one-shot" operations here:
 *     the whole message is signed or verified in a single call.
 *   - For some modern signature algorithms, especially pure or pre-hash
 *     algorithms, the digest argument passed to DigestSignInit/DigestVerifyInit
 *     may need algorithm-specific treatment. This program passes NULL and lets
 *     OpenSSL/provider defaults decide.
 *   - The benchmark is intentionally minimal. For serious measurements,
 *     repeat operations many times, discard warm-up runs, pin CPU frequency if
 *     possible, and avoid printing inside the measured loop.
 */

#include <string.h>             /* Standard C string utilities; not currently used directly. */
#include <stdio.h>              /* printf(), fprintf(), stderr. */
#include <openssl/err.h>        /* OpenSSL error queue printing through ERR_print_errors_fp(). */
#include <openssl/evp.h>        /* High-level OpenSSL EVP_PKEY and EVP_DigestSign/Verify APIs. */
#include <openssl/decoder.h>    /* OpenSSL decoder interface; included but not directly used here. */
#include <openssl/dsa.h>        /* DSA declarations; included but not directly used here. */
#include <openssl/bio.h>        /* BIO file abstraction used to read key files. */
#include <openssl/pem.h>        /* PEM_read_bio_PrivateKey() and PEM_read_bio_PUBKEY(). */

#include <stdlib.h>             /* exit(), EXIT_FAILURE. */
#include <time.h>               /* clock_gettime(), struct timespec, CLOCK_MONOTONIC. */

/*
 * Global timestamps used by start_timer() and stop_timer().
 *
 * This design is simple for a teaching program, but it is not thread-safe and
 * only supports one active timing interval at a time.
 */
struct timespec start_time, end_time;

/*
 * Start a timing interval.
 *
 * CLOCK_MONOTONIC is used because it is not affected by wall-clock changes
 * such as NTP corrections or manual clock updates.
 */
void start_timer() {
    /* Store the current monotonic time in the global start_time variable. */
    clock_gettime(CLOCK_MONOTONIC, &start_time);
}

/*
 * Stop the current timing interval and return elapsed time in milliseconds.
 *
 * Return value:
 *   elapsed time, measured from the latest start_timer() call, in milliseconds.
 */
double stop_timer() {
    /* Store the current monotonic time in the global end_time variable. */
    clock_gettime(CLOCK_MONOTONIC, &end_time);

    /* Calculate the whole-second part of the elapsed time. */
    long seconds = end_time.tv_sec - start_time.tv_sec;

    /* Calculate the nanosecond remainder of the elapsed time. */
    long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;

    /*
     * Convert seconds to milliseconds and nanoseconds to fractional
     * milliseconds, then add them together.
     */
    double elapsed_ms = seconds * 1000.0 + nanoseconds / 1e6;

    /* Return the elapsed time to the caller. */
    return elapsed_ms;
}

/*
 * Macro used to check OpenSSL functions that return 1 on success.
 *
 * Many OpenSSL EVP functions return:
 *   1  -> success
 *   0  -> operation-specific failure
 *  <0  -> error
 *
 * This macro is appropriate only for calls where "1 means success" is the
 * documented behavior. It prints OpenSSL's error queue and terminates the
 * program when the call fails.
 */
#define CHECK_OSSL_CALL(call)                          \
    do {                                               \
        /* Execute the OpenSSL call and require success code 1. */ \
        if ((call) != 1) {                             \
            /* Print the source location where the failed check occurred. */ \
            fprintf(stderr, "OpenSSL error at %s:%d\n", __FILE__, __LINE__); \
            /* Print detailed OpenSSL errors accumulated on this thread. */ \
            ERR_print_errors_fp(stderr);               \
            /* Abort the program because this teaching example cannot continue safely. */ \
            exit(EXIT_FAILURE);                        \
        }                                              \
    } while (0)

/*
 * Macro used to check OpenSSL functions that return a pointer.
 *
 * A NULL pointer usually indicates allocation failure, parsing failure, or
 * provider/algorithm/key-loading failure.
 */
#define CHECK_OSSL_PTR(ptr)                            \
    do {                                               \
        /* Treat NULL as an unrecoverable error in this simple program. */ \
        if ((ptr) == NULL) {                           \
            /* Print the source location where the failed check occurred. */ \
            fprintf(stderr, "OpenSSL error at %s:%d\n", __FILE__, __LINE__); \
            /* Print detailed OpenSSL errors accumulated on this thread. */ \
            ERR_print_errors_fp(stderr);               \
            /* Abort the program because this teaching example cannot continue safely. */ \
            exit(EXIT_FAILURE);                        \
        }                                              \
    } while (0)

/*
 * Create a digital signature for a message.
 *
 * Parameters:
 *   pkey     - private key used to sign the message.
 *   msg      - pointer to the message bytes.
 *   msg_len  - length of the message in bytes.
 *   sig      - output parameter; receives an allocated signature buffer.
 *   sig_len  - output parameter; receives the signature length in bytes.
 *
 * Memory ownership:
 *   The caller owns *sig after this function returns and must free it with
 *   OPENSSL_free().
 */
void do_sign(EVP_PKEY *pkey, unsigned char *msg, size_t msg_len, unsigned char **sig, size_t *sig_len)
{
    /*
     * Allocate a message-digest/signature context.
     *
     * Even though the variable is called md_ctx, the context is also used by
     * signature algorithms that may not use a traditional hash digest.
     */
    EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();

    /* Verify that context allocation succeeded. */
    CHECK_OSSL_PTR(md_ctx);

    /*
     * Initialize signing with the supplied private key.
     *
     * The digest name is NULL. With OpenSSL 3.x providers, this asks OpenSSL to
     * use the algorithm/provider default where permitted. For some algorithms,
     * a specific digest or parameter setting may be required.
     */
    CHECK_OSSL_CALL(EVP_DigestSignInit_ex(md_ctx, NULL, NULL, NULL, NULL, pkey, NULL));

    /*
     * First signing pass: ask OpenSSL how large the signature buffer must be.
     *
     * Passing NULL as the output buffer does not write a signature. Instead,
     * OpenSSL stores the required size in *sig_len.
     */
    CHECK_OSSL_CALL(EVP_DigestSign(md_ctx, NULL, sig_len, msg, msg_len));

    /*
     * Allocate a zero-initialized buffer of the required signature size.
     *
     * OPENSSL_zalloc() uses OpenSSL's allocator and must be paired with
     * OPENSSL_free().
     */
    *sig = OPENSSL_zalloc(*sig_len);

    /*
     * Teaching note:
     *   In production-quality code, check *sig for NULL before using it.
     *   This original program relies on the next OpenSSL call to fail if the
     *   allocation did not succeed.
     */

    /*
     * Second signing pass: write the actual signature bytes into *sig.
     *
     * On return, *sig_len contains the actual signature length. It is usually
     * equal to the size requested above, but callers should use the returned
     * length rather than assuming this.
     */
    CHECK_OSSL_CALL(EVP_DigestSign(md_ctx, *sig, sig_len, msg, msg_len));

    /* Release the signing context and any internal OpenSSL resources it owns. */
    EVP_MD_CTX_free(md_ctx);
}

/*
 * Verify a digital signature for a message.
 *
 * Parameters:
 *   pub      - public key used to verify the signature.
 *   msg      - pointer to the original message bytes.
 *   msg_len  - length of the original message in bytes.
 *   sig      - pointer to the signature bytes.
 *   sig_len  - length of the signature in bytes.
 *
 * Return value:
 *   1 if the signature is valid.
 *   0 if the signature is well-formed but invalid for this message/key.
 *
 * The function exits the program on OpenSSL errors.
 */
int do_verify(EVP_PKEY *pub, unsigned char *msg, size_t msg_len, unsigned char *sig, size_t sig_len)
{
    /* Allocate a message-digest/signature context for verification. */
    EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();

    /* Verify that context allocation succeeded. */
    CHECK_OSSL_PTR(md_ctx);

    /*
     * Initialize verification with the supplied public key.
     *
     * As in do_sign(), the digest argument is NULL, so OpenSSL/provider defaults
     * are used where the selected signature algorithm permits that.
     */
    CHECK_OSSL_CALL(EVP_DigestVerifyInit(md_ctx, NULL, NULL, NULL, pub));

    /*
     * Perform one-shot signature verification.
     *
     * OpenSSL returns:
     *   1  -> signature verification succeeded.
     *   0  -> signature verification failed.
     *  <0  -> OpenSSL/provider error.
     */
    int ret = EVP_DigestVerify(md_ctx, sig, sig_len, msg, msg_len);

    /* Treat negative return values as errors, not as ordinary verification failure. */
    if (ret < 0) {
        /* Print a short diagnostic message for the user. */
        fprintf(stderr, "Error in EVP_DigestVerify\n");

        /* Print the detailed OpenSSL error queue. */
        ERR_print_errors_fp(stderr);

        /* Abort because the program cannot interpret the verification result safely. */
        exit(EXIT_FAILURE);
    }

    /* Release the verification context and any internal OpenSSL resources it owns. */
    EVP_MD_CTX_free(md_ctx);

    /* Return 1 for valid signature or 0 for invalid signature. */
    return ret;
}

/*
 * Program entry point.
 *
 * Command line:
 *   ./sig <private_key_file> <public_key_file>
 *
 * The private key is used to sign a fixed message. The public key is then used
 * to verify the resulting signature. The program prints signing time,
 * verification time, and signature length.
 */
int main(int argc, char *argv[]) {
    /*
     * Require exactly two command-line arguments:
     *   argv[1] -> private key file
     *   argv[2] -> public key file
     */
    if (argc != 3) {
        /* Print correct usage to standard error when arguments are missing. */
        fprintf(stderr, "Usage: %s <private_key_file> <public_key_file>\n", argv[0]);

        /* Return non-zero status to indicate incorrect invocation. */
        return 1;
    }

    /*
     * Create a file BIO for reading the private key.
     *
     * A BIO is OpenSSL's generic I/O abstraction. Here it wraps a file.
     */
    BIO *bio_pkey = BIO_new(BIO_s_file());

    /*
     * Associate the private-key BIO with argv[1].
     *
     * Teaching note:
     *   The original code ignores the return value. Production code should
     *   check that BIO_read_filename() returns 1.
     */
    (void) BIO_read_filename(bio_pkey, argv[1]);

    /*
     * Read a PEM-encoded private key from the BIO.
     *
     * The NULL arguments mean:
     *   - no pre-existing EVP_PKEY object is supplied,
     *   - no password callback is supplied,
     *   - no password callback user data is supplied.
     *
     * Therefore, encrypted private keys may require additional handling.
     */
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio_pkey, NULL, NULL, NULL);

    /* Abort if the private key could not be loaded. */
    CHECK_OSSL_PTR(pkey);

    /*
     * Print a short OpenSSL description of the key type/provider.
     *
     * This is useful in class because students can confirm whether they are
     * testing EC, RSA, or a PQC signature key.
     */
    printf("description: %s\n", EVP_PKEY_get0_description(pkey));

    /*
     * Variable intended to receive the length of a raw public key.
     *
     * Not all key types support raw public-key extraction. For example, many
     * traditional ASN.1/PEM key types are not represented as "raw" keys.
     */
    size_t len;

    /*
     * Ask OpenSSL for the raw public-key length.
     *
     * Teaching note:
     *   The return value is ignored in the original code. If the key type does
     *   not support raw public keys, len may not contain meaningful data.
     */
    EVP_PKEY_get_raw_public_key(pkey, NULL, &len);

    /* Print the reported raw public-key length. */
    printf("Public key length: %zu\n", len);

    /* Pointer that will later receive the allocated signature buffer. */
    unsigned char *sig = NULL;

    /* Variable that will later receive the signature length in bytes. */
    size_t sig_len;

    /*
     * Fixed message used for all measurements in this teaching example.
     *
     * sizeof(msg) includes the trailing '\0' byte because msg is a C string
     * literal stored in an array. Therefore the signed message is 12 bytes:
     * "Hello world" plus the terminating null byte.
     */
    unsigned char msg[] = "Hello world";

    /* Start measuring the signing operation. */
    start_timer();

    /*
     * Sign the fixed message with the private key.
     *
     * On success, sig points to an allocated signature and sig_len contains its
     * length.
     */
    do_sign(pkey, msg, sizeof(msg), &sig, &sig_len);

    /* Stop the timer and print signing time and signature size. */
    printf("Signature time: %.3f ms, size %zu\n", stop_timer(), sig_len);

    /*
     * Create a file BIO for reading the public key.
     *
     * This key should correspond to the private key used above.
     */
    BIO *bio_pub = BIO_new(BIO_s_file());

    /*
     * Associate the public-key BIO with argv[2].
     *
     * Teaching note:
     *   The original code ignores the return value. Production code should
     *   check that BIO_read_filename() returns 1.
     */
    (void) BIO_read_filename(bio_pub, argv[2]);

    /*
     * Read a PEM-encoded public key from the BIO.
     *
     * PEM_read_bio_PUBKEY() expects a SubjectPublicKeyInfo-style public key,
     * such as one produced by many OpenSSL public-key export commands.
     */
    EVP_PKEY *pub = PEM_read_bio_PUBKEY(bio_pub, NULL, NULL, NULL);

    /* Abort if the public key could not be loaded. */
    CHECK_OSSL_PTR(pub);

    /* Start measuring the verification operation. */
    start_timer();

    /*
     * Verify the signature over the same message.
     *
     * ret will be:
     *   1 -> valid signature
     *   0 -> invalid signature
     */
    int ret = do_verify(pub, msg, sizeof(msg), sig, sig_len);

    /* Stop the timer and print verification time. */
    printf("Verify time: %.3f ms\n", stop_timer());

    /* Interpret the verification result for the user. */
    if (ret == 1) {
        /* ret == 1 means the public key verified the signature successfully. */
        printf("Signature verified successfully!\n");
    } else {
        /* ret == 0 means the signature did not verify for this key/message. */
        printf("Signature verification failed!\n");
    }

    /*
     * Free the signature buffer allocated with OPENSSL_zalloc().
     *
     * OpenSSL allocation routines should be paired with OpenSSL free routines.
     */
    OPENSSL_free(sig);

    /* Free the loaded private key. */
    EVP_PKEY_free(pkey);

    /* Free the loaded public key. */
    EVP_PKEY_free(pub);

    /* Free the public-key BIO. */
    BIO_free(bio_pub);

    /* Free the private-key BIO. */
    BIO_free(bio_pkey);

    /*
     * OpenSSL 1.0.x-style cleanup.
     *
     * Teaching note:
     *   In OpenSSL 1.1.0 and later, including OpenSSL 3.5.0, explicit global
     *   cleanup is generally not required. These calls are retained because
     *   they appear in the original source, but modern OpenSSL performs most
     *   library cleanup automatically.
     */
    EVP_cleanup();

    /*
     * Free OpenSSL error strings.
     *
     * Teaching note:
     *   Like EVP_cleanup(), this is not normally needed in modern OpenSSL.
     */
    ERR_free_strings();

    /*
     * The original source reaches the end of main without an explicit return.
     * In C99 and later, falling off the end of main is equivalent to return 0.
     */
}
