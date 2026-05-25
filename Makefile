# Paths to your custom OpenSSL build
OPENSSL_DIR         = /home/giovanni/openssl-3.5.0
OPENSSL_INCLUDE_DIR = $(OPENSSL_DIR)/include
OPENSSL_LIB_DIR     = $(OPENSSL_DIR)

# Compiler and flags
CC      = gcc
CFLAGS  = -Wall -Wextra -I$(OPENSSL_INCLUDE_DIR)
LDFLAGS = -L$(OPENSSL_LIB_DIR) -Wl,-rpath=$(OPENSSL_LIB_DIR)
LDLIBS  = -lssl -lcrypto

# Executable targets to be generated in the root directory
TARGETS = auth_kex kem sig

# Default rule: builds all binaries
all: $(TARGETS)

# Rule for the main Authenticated KEM laboratory code
auth_kex: src/auth_kex.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

# Rule for the standalone KEM benchmark
kem: legacy_benchmarks/kem.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

# Rule for the standalone Signature benchmark
sig: legacy_benchmarks/sig.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

# Clean rule: removes all compiled binaries from the root directory
clean:
	rm -f $(TARGETS)