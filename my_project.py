"""CryptoBench: time classical and post-quantum algorithms from pyca/cryptography.

Usage:
    python my_project.py results/run-1

Writes <outdir>/raw.csv with one row per timed run (warm-ups included) and
<outdir>/system_info.txt describing the environment. Only pyca/cryptography
and the Python standard library are used.
"""

import csv
import os
import platform
import sys
import time

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend as openssl_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305

RUNS = 101          # run 0 is the warm-up
RSA_KEYGEN_RUNS = 21
PUBLIC_EXPONENT = 65537
SIGN_MESSAGE_BYTES = 1024
AEAD_MESSAGE_LENGTHS = [64, 1024, 16384, 1048576]
NONCE_BYTES = 12

HEADER = ["part", "algorithm", "operation", "message_bytes", "run", "nanoseconds"]


# --------------------------------------------------------------------------
# Timing
# --------------------------------------------------------------------------

def measure(writer, part, algorithm, operation, op, runs=RUNS, message_bytes=0, prepare=None):
    """Time `op` `runs` times, one run at a time, and write each run to the CSV.

    If `prepare` is given it is called before the clock starts and its result is
    passed to `op` (used only for the AEAD nonce). Otherwise `op` takes no args.
    """
    clock = time.perf_counter_ns
    times = []
    for run in range(runs):
        if prepare is None:
            start = clock()
            op()
            end = clock()
        else:
            arg = prepare()
            start = clock()
            op(arg)
            end = clock()
        times.append(end - start)
    for run, ns in enumerate(times):
        writer.writerow([part, algorithm, operation, message_bytes, run, ns])
    kept = sorted(times[1:])
    median_ms = kept[len(kept) // 2] / 1e6
    print(f"  {part:9} {algorithm:18} {operation:11} {message_bytes:>8} B  ~{median_ms:.4g} ms",
          flush=True)


# --------------------------------------------------------------------------
# Part 2: key establishment
# --------------------------------------------------------------------------

def bench_rsa_oaep(writer, name, bits):
    oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)

    def keygen():
        rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=bits)

    private_key = rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=bits)
    public_key = private_key.public_key()

    def encapsulate():
        secret = os.urandom(32)
        return secret, public_key.encrypt(secret, oaep)

    _, ciphertext = encapsulate()

    def decapsulate():
        return private_key.decrypt(ciphertext, oaep)

    measure(writer, "kem", name, "keygen", keygen, runs=RSA_KEYGEN_RUNS)
    measure(writer, "kem", name, "encapsulate", encapsulate)
    measure(writer, "kem", name, "decapsulate", decapsulate)


def bench_ecdh(writer, name, curve_cls):
    def keygen():
        ec.generate_private_key(curve_cls())

    private_key = ec.generate_private_key(curve_cls())
    public_key = private_key.public_key()

    def encapsulate():
        ephemeral = ec.generate_private_key(curve_cls())
        secret = ephemeral.exchange(ec.ECDH(), public_key)
        ciphertext = ephemeral.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        return secret, ciphertext

    _, ciphertext = encapsulate()

    def decapsulate():
        peer = ec.EllipticCurvePublicKey.from_encoded_point(curve_cls(), ciphertext)
        return private_key.exchange(ec.ECDH(), peer)

    measure(writer, "kem", name, "keygen", keygen)
    measure(writer, "kem", name, "encapsulate", encapsulate)
    measure(writer, "kem", name, "decapsulate", decapsulate)


def bench_x25519(writer, name):
    def keygen():
        x25519.X25519PrivateKey.generate()

    private_key = x25519.X25519PrivateKey.generate()
    public_key = private_key.public_key()

    def encapsulate():
        ephemeral = x25519.X25519PrivateKey.generate()
        secret = ephemeral.exchange(public_key)
        ciphertext = ephemeral.public_key().public_bytes_raw()
        return secret, ciphertext

    _, ciphertext = encapsulate()

    def decapsulate():
        peer = x25519.X25519PublicKey.from_public_bytes(ciphertext)
        return private_key.exchange(peer)

    measure(writer, "kem", name, "keygen", keygen)
    measure(writer, "kem", name, "encapsulate", encapsulate)
    measure(writer, "kem", name, "decapsulate", decapsulate)


def bench_mlkem(writer, name, key_cls):
    private_key = key_cls.generate()
    public_key = private_key.public_key()
    _, ciphertext = public_key.encapsulate()   # returns (shared_secret, ciphertext)

    measure(writer, "kem", name, "keygen", key_cls.generate)
    measure(writer, "kem", name, "encapsulate", public_key.encapsulate)
    measure(writer, "kem", name, "decapsulate", lambda: private_key.decapsulate(ciphertext))


# --------------------------------------------------------------------------
# Part 3: digital signatures
# --------------------------------------------------------------------------

def bench_rsa_pss(writer, name, bits, message):
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)

    def keygen():
        rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=bits)

    private_key = rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=bits)
    public_key = private_key.public_key()
    signature = private_key.sign(message, pss, hashes.SHA256())

    measure(writer, "signature", name, "keygen", keygen, runs=RSA_KEYGEN_RUNS)
    measure(writer, "signature", name, "sign",
            lambda: private_key.sign(message, pss, hashes.SHA256()))
    measure(writer, "signature", name, "verify",
            lambda: public_key.verify(signature, message, pss, hashes.SHA256()))


def bench_ecdsa(writer, name, curve_cls, hash_cls, message):
    def keygen():
        ec.generate_private_key(curve_cls())

    private_key = ec.generate_private_key(curve_cls())
    public_key = private_key.public_key()
    signature = private_key.sign(message, ec.ECDSA(hash_cls()))

    measure(writer, "signature", name, "keygen", keygen)
    measure(writer, "signature", name, "sign",
            lambda: private_key.sign(message, ec.ECDSA(hash_cls())))
    measure(writer, "signature", name, "verify",
            lambda: public_key.verify(signature, message, ec.ECDSA(hash_cls())))


def bench_direct_signer(writer, name, key_cls, message):
    """Ed25519 and ML-DSA: the message is passed straight to sign/verify."""
    private_key = key_cls.generate()
    public_key = private_key.public_key()
    signature = private_key.sign(message)

    measure(writer, "signature", name, "keygen", key_cls.generate)
    measure(writer, "signature", name, "sign", lambda: private_key.sign(message))
    measure(writer, "signature", name, "verify", lambda: public_key.verify(signature, message))


# --------------------------------------------------------------------------
# Part 4: authenticated encryption
# --------------------------------------------------------------------------

def bench_aead(writer, name, cipher_cls, key_bytes):
    for length in AEAD_MESSAGE_LENGTHS:
        cipher = cipher_cls(os.urandom(key_bytes))
        message = os.urandom(length)
        nonce = os.urandom(NONCE_BYTES)
        ciphertext = cipher.encrypt(nonce, message, None)

        measure(writer, "aead", name, "encrypt",
                lambda n: cipher.encrypt(n, message, None),
                message_bytes=length, prepare=lambda: os.urandom(NONCE_BYTES))
        measure(writer, "aead", name, "decrypt",
                lambda: cipher.decrypt(nonce, ciphertext, None),
                message_bytes=length)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def write_system_info(outdir):
    lines = [
        f"python: {sys.version.split()[0]} ({platform.python_implementation()})",
        f"cryptography: {cryptography.__version__}",
        f"openssl: {openssl_backend.openssl_version_text()}",
        f"platform: {platform.platform()}",
        f"machine: {platform.machine()}",
        f"processor: {platform.processor()}",
        f"logical_cpus: {os.cpu_count()}",
    ]
    with open(os.path.join(outdir, "system_info.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines), flush=True)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python my_project.py <output-directory>")
    outdir = sys.argv[1]
    os.makedirs(outdir, exist_ok=True)
    write_system_info(outdir)

    sign_message = os.urandom(SIGN_MESSAGE_BYTES)
    started = time.time()

    with open(os.path.join(outdir, "raw.csv"), "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(HEADER)

        print("\nKey establishment", flush=True)
        bench_rsa_oaep(writer, "RSA-OAEP-3072", 3072)
        bench_rsa_oaep(writer, "RSA-OAEP-7680", 7680)
        bench_ecdh(writer, "ECDH-P-256", ec.SECP256R1)
        bench_ecdh(writer, "ECDH-P-384", ec.SECP384R1)
        bench_ecdh(writer, "ECDH-P-521", ec.SECP521R1)
        bench_x25519(writer, "X25519")
        bench_mlkem(writer, "ML-KEM-768", mlkem.MLKEM768PrivateKey)
        bench_mlkem(writer, "ML-KEM-1024", mlkem.MLKEM1024PrivateKey)
        f.flush()

        print("\nDigital signatures", flush=True)
        bench_rsa_pss(writer, "RSA-PSS-3072", 3072, sign_message)
        bench_rsa_pss(writer, "RSA-PSS-7680", 7680, sign_message)
        bench_ecdsa(writer, "ECDSA-P-256", ec.SECP256R1, hashes.SHA256, sign_message)
        bench_ecdsa(writer, "ECDSA-P-384", ec.SECP384R1, hashes.SHA384, sign_message)
        bench_ecdsa(writer, "ECDSA-P-521", ec.SECP521R1, hashes.SHA512, sign_message)
        bench_direct_signer(writer, "Ed25519", ed25519.Ed25519PrivateKey, sign_message)
        bench_direct_signer(writer, "ML-DSA-44", mldsa.MLDSA44PrivateKey, sign_message)
        bench_direct_signer(writer, "ML-DSA-65", mldsa.MLDSA65PrivateKey, sign_message)
        bench_direct_signer(writer, "ML-DSA-87", mldsa.MLDSA87PrivateKey, sign_message)
        f.flush()

        print("\nAuthenticated encryption", flush=True)
        bench_aead(writer, "AES-128-GCM", AESGCM, 16)
        bench_aead(writer, "AES-256-GCM", AESGCM, 32)
        bench_aead(writer, "ChaCha20-Poly1305", ChaCha20Poly1305, 32)
        bench_aead(writer, "AES-256-GCM-SIV", AESGCMSIV, 32)

    print(f"\nDone in {time.time() - started:.0f} s. Wrote {os.path.join(outdir, 'raw.csv')}",
          flush=True)


if __name__ == "__main__":
    main()
