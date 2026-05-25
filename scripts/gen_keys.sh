#!/bin/bash
# Use Bash as the command interpreter for this helper script.

###############################################################################
# Helper script to generate a public/private key pair with OpenSSL 3.5.0.
#
# Teaching purpose:
#   Students can pass an algorithm name on the command line and obtain:
#     1. a private key file: <algorithm>.pem
#     2. a public key file:  <algorithm>_pub.pem
#
# Example:
#   ./gen_commented.sh ed25519
#   ./gen_commented.sh ml-dsa-44
#   ./gen_commented.sh slh-dsa-sha2-128s
#
# The actual list of valid algorithms depends on the OpenSSL build and on the
# providers loaded by that build. Classical EC algorithms may be available from
# the default provider, while PQC algorithms require an OpenSSL version/provider
# that implements them.
###############################################################################

# Example algorithm families that may be useful in the laboratory:
#   SLH-DSA / SPHINCS+ examples:
#     slh-dsa-sha2-128s
#     slh-dsa-sha2-128f
#
#   ML-DSA / Dilithium example:
#     ml-dsa-44
#
#   EC-based signature example:
#     ed25519
#
# Note:
#   Algorithm names are passed directly to:
#     openssl genpkey -algorithm <algorithm>
#   Therefore, the spelling must match what the OpenSSL command line accepts.

set -e
# Stop the script immediately if any command exits with a non-zero status.
# This is useful in a teaching helper because a failed key generation step should
# not be silently followed by a public-key extraction step.

###############################################################################
# Function: main input check
#
# The script expects exactly one important argument:
#   $1 = algorithm name
#
# If the user does not provide an algorithm, the script prints a usage message
# and exits with an error status.
###############################################################################

if [ -z "$1" ]; then
    # Test whether the first command-line argument is empty or missing.
    # -z returns true when the string has zero length.

    echo "Usage: $0 <algorithm>"
    # Show the correct command syntax.
    # $0 is the name used to invoke this script.

    exit 1
    # Exit with a non-zero status to signal incorrect usage.
fi
# End of the input validation block.

ALGO="$1"
# Store the requested algorithm name in a clearly named variable.
# Examples: "ed25519", "ml-dsa-44", "slh-dsa-sha2-128s".

OPENSSL_BIN="/home/giovanni/openssl-3.5.0/apps/openssl"
# Absolute path to the OpenSSL 3.5.0 command-line executable used in the lab.
# Using an absolute path avoids accidentally using the system OpenSSL version.

LD_LIBRARY_PATH="/home/giovanni/openssl-3.5.0"
# Directory containing the OpenSSL 3.5.0 shared libraries for this lab setup.
# This helps the openssl executable find the matching libcrypto/libssl libraries.

export LD_LIBRARY_PATH
# Export LD_LIBRARY_PATH so that it is visible to child processes.
# The child process here is the OpenSSL command-line program.

###############################################################################
# Step 1: Generate the private key
#
# Command structure:
#   openssl genpkey -algorithm <algorithm> -out <algorithm>.pem
#
# Meaning:
#   genpkey      = generic OpenSSL key-generation command.
#   -algorithm   = selects the key type / algorithm implementation.
#   -out         = writes the generated private key to a PEM file.
###############################################################################

"$OPENSSL_BIN" genpkey -algorithm "$ALGO" -out "${ALGO}.pem"
# Generate a new private key for the chosen algorithm.
# "$OPENSSL_BIN" is quoted so paths containing spaces would still work.
# "$ALGO" is quoted to avoid shell word-splitting.
# "${ALGO}.pem" is the private-key output file, for example:
#   ed25519.pem
#   ml-dsa-44.pem

###############################################################################
# Step 2: Extract the public key
#
# Command structure:
#   openssl pkey -in <algorithm>.pem -pubout -out <algorithm>_pub.pem
#
# Meaning:
#   pkey         = generic OpenSSL public/private key processing command.
#   -in          = reads the private key generated in Step 1.
#   -pubout      = outputs only the public component of the key.
#   -out         = writes the public key to a PEM file.
###############################################################################

"$OPENSSL_BIN" pkey -in "${ALGO}.pem" -pubout -out "${ALGO}_pub.pem"
# Read the private key and derive/export the corresponding public key.
# The public key is written to a separate PEM file, for example:
#   ed25519_pub.pem
#   ml-dsa-44_pub.pem
#
# The private key must be protected; the public key can be shared.
