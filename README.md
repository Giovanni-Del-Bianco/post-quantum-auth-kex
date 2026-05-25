# Post-Quantum Authenticated Key Encapsulation (KEM): Defending Against Active MitM and Quantum Adversaries with OpenSSL 3.5.0

> **University Project | Foundations of Cybersecurity Laboratory**
> **MSc in Cybersecurity | University of Pisa**
> A rigorous C implementation of an Authenticated Key Encapsulation Mechanism (KEM) protocol built natively upon OpenSSL 3.5.0. This framework enforces algorithmic resistance against future quantum adversaries using lattice-based primitives (ML-KEM) while neutralizing active Man-in-the-Middle (MitM) positioning through strict, multi-layered transcript binding and digital signature validation (ML-DSA).

| Info | Details |
| --- | --- |
| **👤 Author** | **Giovanni Del Bianco** |
| **💻 Language** | **C (ISO C11 Standard)** |
| **🛠️ Tools & Libraries** | **OpenSSL 3.5.0 (EVP High-Level API & Native PQC Providers), GCC, GNU Make** |
| **🧠 Key Concepts** | **Lattice-Based Cryptography, NIST FIPS 203 (ML-KEM), NIST FIPS 204 (ML-DSA), Active Man-in-the-Middle (MitM) Mitigation, Transcript Binding, Error Oracle Prevention, Volatile Memory Hygiene** |
| **🎯 Objective** | Architect a secure cryptographic handshake that establishes an authenticated, quantum-resistant shared secret between two remote peers over untrusted channels, mitigating retroactive decryption and active session manipulation. |



## 🚨 The Scenario: The Quantum Threat & The MitM Vulnerability

### 1. The "Store Now, Decrypt Later" (SNDL) Threat Model
Modern digital infrastructure relies heavily on asymmetric cryptography (RSA, ECC) to secure handshakes and exchange symmetric keys. While symmetric primitives like AES-256 degrade gracefully under quantum analysis—retaining a robust 128 bits of security against Grover's quadratic speedup algorithm—classical public-key cryptography is fundamentally broken. Shor's algorithm solves prime factorization and discrete logarithms in polynomial time, collapsing the security of RSA and Elliptic Curve Diffie-Hellman (ECDH) to zero bits.

This architectural collapse drives an immediate, high-priority threat known as **Store Now, Decrypt Later (SNDL)**. Adversaries and state-sponsored actors are actively intercepting and archiving encrypted network traffic today. Even though they cannot read the payloads right now, they will retroactively decrypt the historical ciphertext as soon as a Cryptographically Relevant Quantum Computer (CRQC) becomes operational. Consequently, transitioning Key Encapsulation Mechanisms (KEMs) to quantum-resistant alternatives is a critical, immediate necessity, whereas digital signatures only require deployment prior to the physical emergence of quantum hardware.

### 2. The Vulnerability of Unauthenticated KEMs
To mitigate the quantum threat, the industry is transitioning to lattice-based key encapsulation mechanisms, such as **ML-KEM** (standardized under NIST FIPS 203). A raw, unauthenticated KEM successfully mathematically prevents passive eavesdropping. However, distributing a "naked" KEM public key introduces a catastrophic vulnerability to active network attacks.



```mermaid
sequenceDiagram
    autonumber
    actor Client as Client
    actor MitM as Active MitM Adversary
    actor Server as Server

    Client->>MitM: Sends Client KEM PubKey (pk_client)
    Note over MitM: Intercepts & substitutes key material
    MitM->>Server: Injects Attacker KEM PubKey (pk_adv)
    Note over Server: Processes encryption under adversarial key
    Server->>MitM: Responds with Ciphertext (C) & Signature
    Note over MitM: Strips/forges context credentials
    MitM->>Client: Forwards Ciphertext & Malicious Signature                |
```

Without authentication, an adversary positioned as a **Man-in-the-Middle (MitM)** can intercept the Client's ephemeral KEM public key during transmission. The attacker generates a malicious KEM key pair, substitutes the Client's public key with their own, and forwards it to the Server. The Server, blind to the identity of the source, encapsulates a session key against the attacker's public key. This structural bypass allows the adversary to decrypt, manipulate, and re-encrypt the payload, rendering the raw post-quantum confidentiality guarantees useless. True quantum safety requires explicit cryptographic identity binding.



## 🛡️ Protocol Architecture: The Signed Transcript Design

### 1. Cryptographic Binding via Linear Memory Concatenation
A naive cryptographic protocol might attempt to authenticate the handshake by signing only the server's generated KEM encapsulation/ciphertext ($C_{server}$). However, signing the ciphertext in isolation leaves a structural loophole: an active adversary could intercept the handshake, drop the original client public key, substitute it with their own, and pass it to the server. If the server signs only the ciphertext, the client receives a valid signature over a payload that was processed under a compromised context.

To eliminate this vulnerability, this architecture implements **Strict Transcript Binding**. The server binds its identity not just to its output, but directly to the exact ephemeral request initiated by the client. The transcript is modeled as a single, immutable, linearly contiguous block of memory combining both context parameters:

$$\text{Transcript} = pk_{client} \parallel C_{server}$$

In the C implementation, this mathematical binding is enforced by calculating the combined size, allocating a dedicated heap buffer via `OPENSSL_malloc()`, and executing sequential `memcpy` operations with exact byte offsets:

```c
size_t transcript_len = client_gen.pubkey_len + server_encap.encap_len;
unsigned char *transcript = OPENSSL_malloc(transcript_len);

// Enforce non-separable binding of public key and ciphertext
memcpy(transcript, client_gen.pubkey, client_gen.pubkey_len);
memcpy(transcript + client_gen.pubkey_len, server_encap.encap, server_encap.encap_len);

```

By signing this cryptographic bundle, the server explicitly attests: *"I, the authenticated server, generated this specific ciphertext $C_{server}$ uniquely in response to this exact client public key $pk_{client}$."* Any active alteration of the key or the ciphertext on the wire breaks the contiguity of the hash state, causing an immediate verification failure.

### 2. The Conditional Decapsulation Gate (Zero-Trust Flow Control)

From a software defensive posture, the order of cryptographic operations determines the resilience of the application against active exploitation. This framework implements a strict **Verify-then-Decapsulate** conditional gate.


```mermaid
graph TD
    A[Receive Message: Ciphertext + Signature] --> B[do_verify]
    B --> C{Is Signature OK?}
    
    C -- YES --> D[kem_decapsulate<br/>Extract Shared Secret]
    C -- NO --> E[CRITICAL ERROR: Abort Handshake<br/>Wipe volatile buffers & zeroize states]

    style D fill:#d4edda,stroke:#28a745,stroke-width:2px,color:#155724;
    style E fill:#f8d7da,stroke:#dc3545,stroke-width:2px,color:#721c24;
    style C fill:#fff3cd,stroke:#ffc107,stroke-width:2px,color:#856404;
```

The client processes the received transcript and signature using the server's trusted public signing key before passing any data to the KEM engine. If `do_verify()` does not yield an absolute success code (`1`), the client halts execution immediately, flags a critical security event, and exits without ever interacting with the private KEM key material.

**Why this sequence is mandatory:** Passing unauthenticated ciphertext into a post-quantum KEM decapsulation engine (like ML-KEM) before verifying identity creates a dangerous vulnerability. If an attacker can force the client to execute `EVP_PKEY_decapsulate()` on manipulated data, they can observe fine-grained execution metrics—such as processing time variances or distinct error patterns. This transforms the client into an **Error Oracle** or a target for **Timing Side-Channel Attacks**, allowing the adversary to gradually reconstruct the structural algebraic properties of the client's private lattice key. The conditional gate guarantees that the KEM engine remains entirely dark unless identity is mathematically proven.



## 🧠 Under the Hood: Post-Quantum Primitives (NIST FIPS 203/204)

To defend against quantum cryptanalysis, this implementation abandons traditional algebraic structures (such as multiplicative groups and elliptic curve groups) in favor of **Lattice-Based Cryptography**. Specifically, the protocol relies on the hard mathematical problems officially standardized by the NIST in August 2024.

### 1. ML-KEM (FIPS 203) — Module Learning With Errors
The key encapsulation component uses **ML-KEM** (derived from the CRYSTALS-Kyber algorithm). Unlike RSA or Diffie-Hellman, which rely on the hardness of factoring or computing discrete logarithms, ML-KEM's security is rooted in the computational hardness of the **Module Learning With Errors (M-LWE)** problem over modules of algebraic lattices.

* **Mathematical Foundation:** The security relies on the hardness of distinguishing noisy linear equations from completely random ones. An adversary is presented with a matrix equation $A \cdot s + e = b$ (over a polynomial ring modularly reduced), where $s$ is the secret vector and $e$ is a small error vector. Without knowledge of the error distribution, recovering $s$ is asymptotically intractable for both classical and quantum architectures.
* **Parameter Selection (ML-KEM-768):** This repository targets the **ML-KEM-768** parameter set, which corresponds to NIST Security Category 3 (providing a quantum security margin equivalent to the classical brute-force security of AES-192). It represents the optimal engineering sweet spot for production environments, balancing robust quantum-safe margins with network packet transmission times.
* **Bandwidth Overhead Trade-off:** As demonstrated by the execution logs of this laboratory, transitioning to lattice-based cryptography implies a major shift in public data footprints:
    * *Classical X25519:* Public Key = 32 bytes, Ciphertext = 32 bytes.
    * *Post-Quantum ML-KEM-768:* Public Key = **1184 bytes**, Ciphertext = **1088 bytes**.

### 2. ML-DSA (FIPS 204) — Module Short Integer Solution
The long-term server authentication component implements **ML-DSA** (derived from the CRYSTALS-Dilithium algorithm). Its security relies on a combination of **Module-LWE** and the **Module Short Integer Solution (M-SIS)** problem over modular lattices.

* **Design Framework:** ML-DSA utilizes the "Fiat-Shamir with Aborts" framework. During signature generation, the algorithm samples noise vectors. If a specific vector threatens to leak even a fractional statistical footprint of the private key via side-channels, the generation loop silently aborts and restarts with fresh noise, ensuring zero long-term cryptographic leakage.
* **Parameter Selection (ML-DSA-44):** The project utilizes the **ML-DSA-44** variant, providing NIST Level 1 security (~128 bits of quantum-resistant safety). This choice guarantees extremely fast signature verification on the client side, which is critical for scaling high-throughput network gateways and TLS termination endpoints.
* **Data Inflation Trade-off:** Lattice-based signatures introduce substantial data inflation compared to classical counterparts:
    * *Classical Ed25519:* Public Key = 32 bytes, Signature = 64 bytes.
    * *Post-Quantum ML-DSA-44:* Public Key = **1312 bytes**, Signature = **2420 bytes**.

The massive structural footprint (~2.4 KB for a single signature block) underscores why transcript binding must be executed linearly in memory: manipulating and hashing these sprawling, high-dimensional matrices demands explicit buffer safety and byte alignment.



## 💻 Software Engineering Blueprint & OpenSSL 3.5.0 Paradigm

### 1. Cryptographic Agility via EVP Abstraction
A core requirement of modern secure software engineering is **Cryptographic Agility**—the ability of an application to swap underlying cryptographic primitives without requiring architectural refactoring or breaking downstream business logic. This project achieves total agility by strictly interacting with the OpenSSL **EVP (Envelope) API layer**.

The application code never references algorithm-specific structures or proprietary provider formats. Instead, it utilizes generic, opaque handles such as `EVP_PKEY` for keys and `EVP_PKEY_CTX` for operational contexts. For instance, generating an ephemeral key pair does not involve calling dedicated lattice routines; it is completely abstracted through string-based object fetching:

```c
// Dynamic algorithm instantiation via name fetching
ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
CHECK_OSSL_PTR(ctx);
CHECK_OSSL_CALL(EVP_PKEY_keygen_init(ctx));
CHECK_OSSL_CALL(EVP_PKEY_keygen(ctx, &result.privkey));

```

This disassociation ensures that if the naming parameter `alg` transitions from a classical primitive (e.g., `"X25519"`) to a post-quantum standard (e.g., `"ML-KEM-768"`), the execution pipeline remains identical. The cryptographic framework handles the underlying provider callbacks transparently.

### 2. The Dual-Call Allocation Pattern (Defeating Buffer Overflows)

Post-quantum primitives do not have fixed-size outputs; public keys, ciphertexts, and signatures vary drastically across algorithms and security tiers. Hardcoding buffer limits in C introduces a critical vulnerabilities vectors like stack or heap-based buffer overflows.

To mitigate this, this framework uniformly implements OpenSSL’s **Dual-Call Pattern**. Whenever a cryptographic buffer needs allocation (for public keys, encapsulations, or digital signatures), the operational function is invoked twice:

1. **The Profiling Call:** The destination buffer pointer is passed as `NULL`. The engine computes the mathematical space required for that specific algorithm runtime and writes the value to a size variable.
2. **The Execution Call:** The application allocates the exact amount of heap memory using `OPENSSL_malloc()`, checks the pointer sanity, and then calls the function a second time to execute the real cryptographic write.

```c
// Step 1: Query the exact size required for encapsulation data
CHECK_OSSL_CALL(EVP_PKEY_encapsulate(ctx, NULL, &result.encap_len, NULL, &result.sk_len));

// Step 2: Allocate safely based on runtime-calculated dimensions
result.encap = OPENSSL_malloc(result.encap_len);
CHECK_OSSL_PTR(result.encap);

// Step 3: Populate the allocated heap space with actual cryptographic bytes
CHECK_OSSL_CALL(EVP_PKEY_encapsulate(ctx, result.encap, &result.encap_len, result.sk, &result.sk_len));

```

### 3. OSSL_PARAM Structure Integration for Key Reimportation

Because OpenSSL 3.x treats keys as opaque provider objects, raw key bytes received from an untrusted socket or pipeline cannot be directly bound to an `EVP_PKEY` pointer via basic casting. The data must be formally reimported through the **`OSSL_PARAM` framework**.

`OSSL_PARAM` acts as a type-safe, descriptive key-value array that passes generic metadata across the application/provider boundaries. Reconstructing the client's public key on the server requires binding the raw octet string to the structural macro `OSSL_PKEY_PARAM_PUB_KEY`, followed by an explicit compilation gate using `EVP_PKEY_fromdata()`:

```c
OSSL_PARAM params[2];
// Map raw memory buffer to OpenSSL parameter definitions
params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (unsigned char *)pubkey, pubkey_len);
params[1] = OSSL_PARAM_construct_end(); // Explicit end-of-array sentinel

ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
CHECK_OSSL_CALL(EVP_PKEY_fromdata_init(ctx));
// Reconstruct the cryptographic object safely
CHECK_OSSL_CALL(EVP_PKEY_fromdata(ctx, &pub, EVP_PKEY_PUBLIC_KEY, params));

```

This data-driven serialization protects the internal state of the provider and validates that imported buffers conform to strict type specifications before any operation occurs.



## 🚀 Compilation & Build Automation

### 1. Multi-Target Compilation Strategy
To automate the build process while enforcing specific runtime link paths (`rpath`) over the custom OpenSSL 3.5.0 library context, the workspace utilizes a structured GNU Make automation layer. 

* **To compile all operational binaries and benchmarks simultaneously:**

```bash
# Clone the repository
git clone https://github.com/Giovanni-Del-Bianco/post-quantum-auth-kex.git
cd post-quantum-auth-kem

# Compile all targets using the automated Makefile
make

```

This pipeline reads the production source code from `src/` and the evaluation utilities from `legacy_benchmarks/`. It securely generates the standalone executables (`auth_kex`, `kem`, and `sig`) directly inside the root directory, configured to pull post-quantum primitives natively at runtime.

### 2. Workspace Hygiene & Pre-Commit Purging

Maintaining proper software configuration management requires keeping intermediate binary targets and platform-dependent object code out of the Git revision history.

* **To purge compiled binaries and clear ephemeral cryptographic artifacts before a commit:**

```bash
make clean

```

Executing this target triggers an absolute workspace cleanup, deleting the compiled binaries from the root directory. This guarantees that your local environmental builds remain decoupled from the shared repository timeline, ensuring flawless cross-compilation for downstream collaborators.





## 🚀 Experimental Validation & Hardening Tests

To validate the cryptographic correctness and execution posture of the protocol, the compiled binary was subjected to two distinct execution scenarios inside a Windows Subsystem for Linux (WSL) environment running custom-built OpenSSL 3.5.0 shared libraries.

### Scenario 1: Nominal Execution (Successful Authenticated Key Exchange)
In this test, the server signs the linear transcript using its genuine long-term private key (`ml-dsa-44.pem`), and the client verifies the signature using the matching authenticated public key (`ml-dsa-44_pub.pem`). The ephemeral session targets the NIST Category 3 post-quantum algorithm `ML-KEM-768`.

```bash
$ ./auth_kex ml-dsa-44.pem ml-dsa-44_pub.pem ML-KEM-768
=== Starting Authenticated KEM Experiment [ML-KEM-768] ===

[CLIENT] Generating KEM keys...
[CLIENT] Generated Key Pair. Public Key length: 1184 bytes.

[SERVER] Loading private signing key from 'ml-dsa-44.pem'...
[SERVER] Encapsulating shared secret...
[SERVER] Generated Shared Secret: b1bbe0167449b6c54526a4c6ee345e6511ab7ad391d1ac1710895ce50b8025bf
[SERVER] Generated Ciphertext length: 1088 bytes.
[SERVER] Building and signing Transcript...
[SERVER] Transcript Signed. Signature length: 2420 bytes.

[CLIENT] Loading server public key from 'ml-dsa-44_pub.pem'...
[CLIENT] Verifying Server signature...
[CLIENT] Signature OK! Server authenticated successfully.
[CLIENT] Decapsulating ciphertext to extract shared secret...
[CLIENT] Extracted Shared Secret: b1bbe0167449b6c54526a4c6ee345e6511ab7ad391d1ac1710895ce50b8025bf

>>> SUCCESS: Both Shared Secrets Match Perfectly! <<<

[SYSTEM] Cleaning up memory...
=== Experiment Terminated ===

```

**Security Analysis of Scenario 1:**

* The client's public key encapsulation footprint (**1184 bytes**) and ciphertext payload (**1088 bytes**) conform strictly to the mathematical boundaries defined by FIPS 203 for polynomial module vectors of dimension $k=3$.
* The generated digital signature uses **2420 bytes**, mapping to the algebraic lattice bounds of ML-DSA-44.
* Because the signature over the contiguous transcript ($pk_{client} \parallel C_{server}$) is valid, the client securely triggers decapsulation. Both endpoints arrive at the identical cryptographic symmetric key (`b1bbe0167449...`), establishing a secure session state.


### Scenario 2: Active Handshake Manipulation (Hardening & Mitigation Check)

To simulate an active Man-in-the-Middle attack or a key substitution event, the environment was altered. The server processed the handshake and signed the transcript using its private ML-DSA-44 key. However, the client was forced to verify the incoming packet using an unauthenticated public key from an unrelated cryptographic family (`ed25519_pub.pem`).

```bash
$ ./auth_kex ml-dsa-44.pem ed25519_pub.pem ML-KEM-768
=== Starting Authenticated KEM Experiment [ML-KEM-768] ===

[CLIENT] Generating KEM keys...
[CLIENT] Generated Key Pair. Public Key length: 1184 bytes.

[SERVER] Loading private signing key from 'ml-dsa-44.pem'...
[SERVER] Encapsulating shared secret...
[SERVER] Generated Shared Secret: 236b6475c1666097f2f570299eedfde73330e19b228261bd5deb7c92801da867
[SERVER] Generated Ciphertext length: 1088 bytes.
[SERVER] Building and signing Transcript...
[SERVER] Transcript Signed. Signature length: 2420 bytes.

[CLIENT] Loading server public key from 'ed25519_pub.pem'...
[CLIENT] Verifying Server signature...
[CLIENT] ERROR: Signature verification failed. Aborting protocol.

[SYSTEM] Cleaning up memory...
=== Experiment Terminated ===

```

**Security Analysis of Scenario 2:**

* The server executed nominal processing, unaware of the downstream attack, producing a valid internal secret (`236b6475...`) and signature.
* On the client side, the `do_verify()` execution block detected the structural and mathematical misalignment between the signature payload and the verification key material. `EVP_DigestVerify` safely returned `0`.
* The control loop intercepted the validation failure, immediately choked the execution path, and triggered an emergency cleanup sequence. **Crucially, the client completely bypassed `EVP_PKEY_decapsulate()`.** * The system successfully defended itself against a potential side-channel leak or an unauthorized session negotiation by maintaining an absolute zero-trust execution posture.



## 🧼 Engineering Takeaways & Volatile Memory Hygiene

### 1. Hardening Against Cryptographic Data Remanence
Writing secure C applications requires looking beyond mere compilation success; it demands total control over the lifecycle of secrets in volatile RAM. In high-performance or multi-tenant network environments, raw cryptographic assets (such as symmetric shared secrets or ephemeral private scalars) must not linger in memory after a session terminates. 

If a process memory dump occurs—or if an attacker exploits a separate read-over-read vulnerability like Heartbleed—any left-over data in uninitialized heap blocks becomes a massive exposure vector. To neutralize this threat, this project enforces two strict practices:
* **`OPENSSL_zalloc()` Execution:** When allocating memory for high-stakes cryptographic targets (like digital signatures), the runtime explicitly employs `OPENSSL_zalloc()`. This zeroes out the allocated buffer immediately upon birth, ensuring no legacy stack or heap remnants pollute the new cryptographic boundary.
* **Proactive State Scrubbing:** Immediately after the final verification check, all derived symmetric buffers (`server_ss` and `client_ss`) are passed to matching deallocation handlers, minimizing their temporal lifespan in memory.

### 2. Hierarchical Deallocation and Reference Management
Working with modern OpenSSL 3.5.0 providers involves managing complex, opaque structures that maintain internal reference counts, linked allocation frames, and hardware-backed provider states. A critical engineering takeaway from this laboratory is the strict distinction between standard memory free operations and object-specific destructions:

* **Opaque Object Disassembly:** Calling standard `free()` or even `OPENSSL_free()` on complex handles like an `EVP_PKEY` or an `EVP_PKEY_CTX` is a fatal software flaw. It leaves internal provider-owned resources dangling, leading to catastrophic memory leaks. These must always be freed via their official, reference-tracked destructors: `EVP_PKEY_free()` and `EVP_PKEY_CTX_free()`.
* **Symmetric Memory Release:** Conversely, flat byte arrays allocated dynamically for transport (e.g., the serialized public key buffer or the linear transcript array) must be paired strictly with `OPENSSL_free()` to clean the heap without corrupting the underlying OS allocator.

### 3. DevSecOps Repository Governance
A robust security posture cannot be isolated to source code semantics; it must encompass the entire repository workflow. By refactoring the workspace from a flat academic layout into an industrialized directory tree, this project demonstrates real-world software governance:
* **Credential Isolation:** Long-term server signing identity files (`.pem`) are kept strictly separated from production source trees.
* **Zero-Trust Version Control:** A defensive `.gitignore` policy acts as an automated gate, guaranteeing that no private parameters or volatile compiled build artifacts can ever accidentally leak into the public Git revision history.


## 📂 Repository Architecture

```text
.
├── .gitignore               # Enforces zero-trust boundary by excluding .pem keys and binary targets
├── Makefile                 # Automated build script with explicit multi-directory compilation rules
├── README.md                # Technical brief and portfolio architectural documentation
├── src/                     # Production source tree
│   └── auth_kex.c           # Core Authenticated KEM protocol implementation code
├── legacy_benchmarks/       # Isolated standalone cryptographic baseline code
│   ├── kem.c                # Standalone unauthenticated KEM mechanism test
│   └── sig.c                # Standalone asymmetric digital signature test
├── scripts/                 # Operational automation and tooling
│   └── gen_keys.sh          # Server long-term identity generation wrapper script
└── docs/                    # Reference materials and architectural specifications
    ├── 06-01-Notes_on_EVP-OSSL.pdf
    ├── 06-OpenSSL-API-PQC.pdf
    └── setup-openssl350.pdf

```


## 📜 License

This project is open-source software distributed under the terms of the **MIT License**. Feel free to leverage, adapt, and build upon this architecture for research, academic evaluation, or post-quantum transition modeling.

