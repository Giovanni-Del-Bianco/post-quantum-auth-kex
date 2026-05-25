/*
 * auth_kex_skeleton.c
 *
 * Exercise skeleton for an authenticated Key Encapsulation Mechanism (KEM)
 * experiment using OpenSSL 3.5.0.
 *
 * Scenario implemented:
 * 1. Client generates a KEM key pair.
 * 2. Client "sends" encoded public key to Server.
 * 3. Server encapsulates to the Client's public key -> generates ciphertext & shared secret.
 * 4. Server builds and signs transcript (ClientPubKey || Ciphertext).
 * 5. Client verifies Server signature.
 * 6. Client decapsulates the shared secret ONLY if signature is valid.
 */

#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/decoder.h>
#include <openssl/core_names.h>
#include <openssl/dsa.h>
#include <openssl/bio.h>
#include <openssl/pem.h>

/*
 * Macro to check OpenSSL function calls.
 * OpenSSL functions usually return 1 on success.
 * If the result is not 1, it prints the error stack and terminates.
 */
#define CHECK_OSSL_CALL(call)                                      \
    do {                                                           \
        if ((call) != 1) {                                         \
            fprintf(stderr, "OpenSSL Call Error at %s:%d\n", __FILE__, __LINE__); \
            ERR_print_errors_fp(stderr);                           \
            exit(EXIT_FAILURE);                                    \
        }                                                          \
    } while (0)

/*
 * Macro to check OpenSSL pointer allocations.
 * If an OpenSSL context or allocation returns NULL, it prints errors and terminates.
 */
#define CHECK_OSSL_PTR(ptr)                                        \
    do {                                                           \
        if ((ptr) == NULL) {                                       \
            fprintf(stderr, "Pointer Allocation Error at %s:%d\n", __FILE__, __LINE__); \
            ERR_print_errors_fp(stderr);                           \
            exit(EXIT_FAILURE);                                    \
        }                                                          \
    } while (0)

/* Result of client-side KEM key generation. */
typedef struct {
    EVP_PKEY *privkey;          /* Generated KEM private key object. */
    unsigned char *pubkey;      /* Encoded KEM public key bytes (octet string). */
    size_t pubkey_len;          /* Length of the encoded public key. */
} KemGenResult;

/* Result of server-side KEM encapsulation. */
typedef struct {
    unsigned char *encap;       /* KEM encapsulation (ciphertext) to send back. */
    size_t encap_len;           /* Length of the encapsulation. */
    unsigned char *sk;          /* Server-side derived shared secret. */
    size_t sk_len;              /* Length of the shared secret. */
} KemEncapResult;

/* Result of client-side KEM decapsulation. */
typedef struct {
    unsigned char *sk;          /* Client-side derived shared secret. */
    size_t sk_len;              /* Length of the shared secret. */
} KemDecapResult;

/* * Helper function used to print bytes in hexadecimal format.
 */
void print_hex(const char *label, const unsigned char *data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}


/* =====================================================================
 * KEM GENERATION (CLIENT SIDE)
 * ===================================================================== */
KemGenResult kem_generate(const char *alg) {
    KemGenResult result = {0};
    EVP_PKEY_CTX *ctx = NULL;

    /* 1. Create a key-generation context based on the algorithm name. */
    ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    CHECK_OSSL_PTR(ctx);

    /* 2. Initialise key generation. */
    CHECK_OSSL_CALL(EVP_PKEY_keygen_init(ctx));

    /* 3. Generate the actual key pair (private and public in one object). */
    CHECK_OSSL_CALL(EVP_PKEY_keygen(ctx, &result.privkey));
    CHECK_OSSL_PTR(result.privkey);

    /* 4. Free the generation context, it's no longer needed. */
    EVP_PKEY_CTX_free(ctx);

    /* 5. Query the exact length required to store the public key bytes. */
    CHECK_OSSL_CALL(EVP_PKEY_get_octet_string_param(
        result.privkey, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &result.pubkey_len));

    /* 6. Allocate memory for the public key raw bytes. */
    result.pubkey = OPENSSL_malloc(result.pubkey_len);
    CHECK_OSSL_PTR(result.pubkey);

    /* 7. Extract the encoded public key bytes into the allocated buffer. */
    CHECK_OSSL_CALL(EVP_PKEY_get_octet_string_param(
        result.privkey, OSSL_PKEY_PARAM_PUB_KEY, result.pubkey, result.pubkey_len, &result.pubkey_len));

    return result;
}


/* =====================================================================
 * KEM PUBLIC KEY RECONSTRUCTION (SERVER SIDE)
 * ===================================================================== */
EVP_PKEY *kem_pubkey_from_encoded(const char *alg,
                                  const unsigned char *pubkey,
                                  size_t pubkey_len) {
    EVP_PKEY *pub = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM params[2];

    /* 1. Build an OSSL_PARAM array linking the macro PUB_KEY to the raw bytes. */
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (unsigned char *)pubkey, pubkey_len);
    params[1] = OSSL_PARAM_construct_end(); /* Must always end with the termination parameter. */

    /* 2. Create an EVP_PKEY_CTX for the specific algorithm. */
    ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    CHECK_OSSL_PTR(ctx);

    /* 3. Initialise the from-data operation context. */
    CHECK_OSSL_CALL(EVP_PKEY_fromdata_init(ctx));

    /* 4. Import the public key raw bytes into a fully structured EVP_PKEY object. */
    CHECK_OSSL_CALL(EVP_PKEY_fromdata(ctx, &pub, EVP_PKEY_PUBLIC_KEY, params));
    CHECK_OSSL_PTR(pub);

    /* 5. Free the context. */
    EVP_PKEY_CTX_free(ctx);

    return pub;
}


/* =====================================================================
 * KEM ENCAPSULATION (SERVER SIDE)
 * ===================================================================== */
KemEncapResult kem_encapsulate(const char *alg,
                               unsigned char *peer_pubkey_encoded,
                               size_t pubkey_len) {
    KemEncapResult result = {0};
    EVP_PKEY *peer_pub = NULL;
    EVP_PKEY_CTX *ctx = NULL;

    /* 1. Import the peer (Client) public key bytes into an OpenSSL object. */
    peer_pub = kem_pubkey_from_encoded(alg, peer_pubkey_encoded, pubkey_len);
    CHECK_OSSL_PTR(peer_pub);

    /* 2. Create an encapsulation context tied specifically to the peer's public key. */
    ctx = EVP_PKEY_CTX_new(peer_pub, NULL);
    CHECK_OSSL_PTR(ctx);

    /* 3. Initialise KEM encapsulation process. */
    CHECK_OSSL_CALL(EVP_PKEY_encapsulate_init(ctx, NULL));

    /* 4. Query output lengths. Passing NULL buffers makes OpenSSL calculate sizes. */
    CHECK_OSSL_CALL(EVP_PKEY_encapsulate(ctx, NULL, &result.encap_len, NULL, &result.sk_len));

    /* 5. Safely allocate memory for both the ciphertext and the shared secret. */
    result.encap = OPENSSL_malloc(result.encap_len);
    CHECK_OSSL_PTR(result.encap);
    
    result.sk = OPENSSL_malloc(result.sk_len);
    CHECK_OSSL_PTR(result.sk);

    /* 6. Perform the actual cryptographic encapsulation to populate the buffers. */
    CHECK_OSSL_CALL(EVP_PKEY_encapsulate(ctx, result.encap, &result.encap_len, result.sk, &result.sk_len));

    /* 7. Clean up context and the imported temporary public key object. */
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer_pub);

    return result;
}


/* =====================================================================
 * KEM DECAPSULATION (CLIENT SIDE)
 * ===================================================================== */
KemDecapResult kem_decapsulate(EVP_PKEY *privkey,
                               const unsigned char *encap,
                               size_t encap_len) {
    KemDecapResult result = {0};
    EVP_PKEY_CTX *ctx = NULL;

    /* 1. Create a decapsulation context bound to the Client's private key. */
    ctx = EVP_PKEY_CTX_new(privkey, NULL);
    CHECK_OSSL_PTR(ctx);

    /* 2. Initialise the decapsulation process. */
    CHECK_OSSL_CALL(EVP_PKEY_decapsulate_init(ctx, NULL));

    /* 3. First dry-run to query the required shared-secret buffer length. */
    CHECK_OSSL_CALL(EVP_PKEY_decapsulate(ctx, NULL, &result.sk_len, encap, encap_len));

    /* 4. Allocate memory for the Client's shared secret buffer. */
    result.sk = OPENSSL_malloc(result.sk_len);
    CHECK_OSSL_PTR(result.sk);

    /* 5. Perform real decapsulation: unlocks the shared secret from the ciphertext. */
    CHECK_OSSL_CALL(EVP_PKEY_decapsulate(ctx, result.sk, &result.sk_len, encap, encap_len));

    /* 6. Cleanup context. */
    EVP_PKEY_CTX_free(ctx);

    return result;
}


/* =====================================================================
 * TRANSCRIPT SIGNATURE (SERVER SIDE)
 * ===================================================================== */
void do_sign(EVP_PKEY *pkey,
             unsigned char *msg,
             size_t msg_len,
             unsigned char **sig,
             size_t *sig_len) {
    EVP_MD_CTX *ctx = NULL;

    /* 1. Allocate an empty Message Digest context. */
    ctx = EVP_MD_CTX_new();
    CHECK_OSSL_PTR(ctx);

    /* 2. Initialise signing with the server private key. No prior digest needed for Ed25519/PQC. */
    CHECK_OSSL_CALL(EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, pkey, NULL));

    /* 3. Perform a dry-run to calculate the maximum signature length required. */
    CHECK_OSSL_CALL(EVP_DigestSign(ctx, NULL, sig_len, msg, msg_len));

    /* 4. Allocate memory for the signature. We use OPENSSL_zalloc to zero-initialize the memory. */
    *sig = OPENSSL_zalloc(*sig_len);
    CHECK_OSSL_PTR(*sig);

    /* 5. Actually compute the signature and place it in the newly allocated buffer. */
    CHECK_OSSL_CALL(EVP_DigestSign(ctx, *sig, sig_len, msg, msg_len));

    /* 6. Free the context. */
    EVP_MD_CTX_free(ctx);
}


/* =====================================================================
 * SIGNATURE VERIFICATION (CLIENT SIDE)
 * ===================================================================== */
int do_verify(EVP_PKEY *pub,
              unsigned char *msg,
              size_t msg_len,
              unsigned char *sig,
              size_t sig_len) {
    int ret = 0;
    EVP_MD_CTX *ctx = NULL;

    /* 1. Allocate an empty Message Digest context. */
    ctx = EVP_MD_CTX_new();
    CHECK_OSSL_PTR(ctx);

    /* 2. Initialise verification process locking it to the server's public key. */
    CHECK_OSSL_CALL(EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pub));

    /* 3. Execute the cryptographic verification logic. */
    ret = EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len);

    /* 4. Check for catastrophic system failures during verification (returns < 0). */
    if (ret < 0) {
        fprintf(stderr, "Fatal error occurred during signature verification process.\n");
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

    /* 5. Free the context and return the outcome (1 = success, 0 = invalid signature). */
    EVP_MD_CTX_free(ctx);
    
    return ret;
}


/* =====================================================================
 * MAIN PROGRAM: ORCHESTRATION 
 * ===================================================================== */
int main(int argc, char *argv[]) {
    
    /* Ensure the user passes exactly 3 arguments (plus the program name). */
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <private_key_file> <public_key_file> <kem_alg>\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    /* Extract arguments mapped to variables for clarity. */
    const char *server_priv_key_path = argv[1];
    const char *server_pub_key_path = argv[2];
    const char *kem_alg = argv[3];

    /* Variables to hold the Server's long-term signing keys. */
    EVP_PKEY *server_sig_priv = NULL;
    EVP_PKEY *server_sig_pub = NULL;

    printf("=== Starting Authenticated KEM Experiment [%s] ===\n\n", kem_alg);

    /*
     * ---------------------------------------------------------
     * CLIENT SIDE, PART 1: KEM Generation
     * ---------------------------------------------------------
     */
    printf("[CLIENT] Generating KEM keys...\n");
    KemGenResult client_gen = kem_generate(kem_alg);
    printf("[CLIENT] Generated Key Pair. Public Key length: %zu bytes.\n\n", client_gen.pubkey_len);


    /*
     * ---------------------------------------------------------
     * SERVER SIDE: Load Key, Encapsulate, Sign Transcript
     * ---------------------------------------------------------
     */
    printf("[SERVER] Loading private signing key from '%s'...\n", server_priv_key_path);
    
    /* Load Server Private Key via BIO */
    BIO *bio_priv = BIO_new(BIO_s_file());
    CHECK_OSSL_PTR(bio_priv);
    CHECK_OSSL_CALL(BIO_read_filename(bio_priv, server_priv_key_path));
    
    server_sig_priv = PEM_read_bio_PrivateKey(bio_priv, NULL, NULL, NULL);
    CHECK_OSSL_PTR(server_sig_priv);
    BIO_free(bio_priv); /* Close the file channel */

    /* Server encapsulating to the Client's Public Key */
    printf("[SERVER] Encapsulating shared secret...\n");
    KemEncapResult server_encap = kem_encapsulate(kem_alg, client_gen.pubkey, client_gen.pubkey_len);
    
    print_hex("[SERVER] Generated Shared Secret", server_encap.sk, server_encap.sk_len);
    printf("[SERVER] Generated Ciphertext length: %zu bytes.\n", server_encap.encap_len);

    /* Transcript creation: Combine Client's Public Key + Server's Ciphertext */
    printf("[SERVER] Building and signing Transcript...\n");
    size_t transcript_len = client_gen.pubkey_len + server_encap.encap_len;
    unsigned char *transcript = OPENSSL_malloc(transcript_len);
    CHECK_OSSL_PTR(transcript);
    
    /* Copy data contiguously */
    memcpy(transcript, client_gen.pubkey, client_gen.pubkey_len);
    memcpy(transcript + client_gen.pubkey_len, server_encap.encap, server_encap.encap_len);

    /* Server signs the transcript */
    unsigned char *server_sig = NULL;
    size_t server_sig_len = 0;
    do_sign(server_sig_priv, transcript, transcript_len, &server_sig, &server_sig_len);
    printf("[SERVER] Transcript Signed. Signature length: %zu bytes.\n\n", server_sig_len);


    /*
     * ---------------------------------------------------------
     * CLIENT SIDE, PART 2: Load PubKey, Verify, Decapsulate
     * ---------------------------------------------------------
     */
    printf("[CLIENT] Loading server public key from '%s'...\n", server_pub_key_path);
    
    /* Load Server Public Key via BIO */
    BIO *bio_pub = BIO_new(BIO_s_file());
    CHECK_OSSL_PTR(bio_pub);
    CHECK_OSSL_CALL(BIO_read_filename(bio_pub, server_pub_key_path));
    
    server_sig_pub = PEM_read_bio_PUBKEY(bio_pub, NULL, NULL, NULL);
    CHECK_OSSL_PTR(server_sig_pub);
    BIO_free(bio_pub);

    /* Verify the signature sent by the Server */
    printf("[CLIENT] Verifying Server signature...\n");
    int sig_ok = do_verify(server_sig_pub, transcript, transcript_len, server_sig, server_sig_len);

    if (sig_ok == 1) {
        printf("[CLIENT] Signature OK! Server authenticated successfully.\n");
        
        /* Proceed safely to decapsulation because identity is verified */
        printf("[CLIENT] Decapsulating ciphertext to extract shared secret...\n");
        KemDecapResult client_decap = kem_decapsulate(client_gen.privkey, server_encap.encap, server_encap.encap_len);
        
        print_hex("[CLIENT] Extracted Shared Secret", client_decap.sk, client_decap.sk_len);

        /* Final check to ensure cryptography worked */
        if (client_decap.sk_len == server_encap.sk_len && 
            memcmp(client_decap.sk, server_encap.sk, client_decap.sk_len) == 0) {
            printf("\n>>> SUCCESS: Both Shared Secrets Match Perfectly! <<<\n");
        } else {
            fprintf(stderr, "\n>>> CRITICAL ERROR: Shared Secrets Mismatch! <<<\n");
        }

        /* Free the client decapsulation secret buffer */
        OPENSSL_free(client_decap.sk);
        
    } else {
        /* Signature check failed. Halt execution. */
        fprintf(stderr, "[CLIENT] ERROR: Signature verification failed. Aborting protocol.\n");
        /* Do NOT attempt to decapsulate */
    }


    /*
     * ---------------------------------------------------------
     * GLOBAL CLEANUP (Memory Leak Prevention)
     * ---------------------------------------------------------
     */
    printf("\n[SYSTEM] Cleaning up memory...\n");
    
    EVP_PKEY_free(client_gen.privkey);
    OPENSSL_free(client_gen.pubkey);
    
    OPENSSL_free(server_encap.encap);
    OPENSSL_free(server_encap.sk);
    
    OPENSSL_free(transcript);
    OPENSSL_free(server_sig);
    
    EVP_PKEY_free(server_sig_priv);
    EVP_PKEY_free(server_sig_pub);

    printf("=== Experiment Terminated ===\n");
    return 0;
}