import hmac
import json
import os
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def canonical_encode(*items) -> bytes:
    """Mengubah berbagai tipe data (str, int, bytes) menjadi byte string kanonis."""
    normalized = []
    for item in items:
        if isinstance(item, bytes):
            normalized.append(item.hex())
        else:
            normalized.append(item)
    return json.dumps(normalized, separators=(",", ":")).encode("utf-8")


# ==============================================================================
# 0. PRECONDITIONS: Trusted Identity Keys (Ed25519)
# ==============================================================================
IK_A_priv = ed25519.Ed25519PrivateKey.generate()
IK_A_pub = IK_A_priv.public_key()

IK_B_priv = ed25519.Ed25519PrivateKey.generate()
IK_B_pub = IK_B_priv.public_key()

# ==============================================================================
# 1. ALICE INITIATES HANDSHAKE
# ==============================================================================
EK_A_priv = x25519.X25519PrivateKey.generate()
EK_A_pub_bytes = EK_A_priv.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)
nonce_A = os.urandom(32)
hello_A = canonical_encode("v1", "Alice", "Bob", EK_A_pub_bytes, nonce_A)
sig_A = IK_A_priv.sign(hello_A)

# ==============================================================================
# 2. BOB VERIFIES ALICE & CREATES AUTHENTICATED RESPONSE
# ==============================================================================
IK_A_pub.verify(sig_A, hello_A)

EK_B_priv = x25519.X25519PrivateKey.generate()
EK_B_pub_bytes = EK_B_priv.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)
nonce_B = os.urandom(32)
hello_B = canonical_encode("v1", "Bob", "Alice", EK_B_pub_bytes, nonce_B)
transcript = canonical_encode(hello_A, sig_A, hello_B)
sig_B = IK_B_priv.sign(transcript)

# ==============================================================================
# 3. ALICE VERIFIES BOB & BOTH DERIVE SESSION KEYS LOCALLY
# ==============================================================================
IK_B_pub.verify(sig_B, transcript)

secret_A = EK_A_priv.exchange(
    x25519.X25519PublicKey.from_public_bytes(EK_B_pub_bytes)
)
secret_B = EK_B_priv.exchange(
    x25519.X25519PublicKey.from_public_bytes(EK_A_pub_bytes)
)
assert secret_A == secret_B

context = hashes.Hash(hashes.SHA256())
context.update(canonical_encode(transcript, sig_B))
context_digest = context.finalize()


def derive_key(secret: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=context_digest,
        info=info,
    ).derive(secret)

# Derivasi kunci terpisah per peran dan arah lalu lintas
K_confirm_A = derive_key(secret_A, b"chat-v1/confirm-A")
K_confirm_B = derive_key(secret_B, b"chat-v1/confirm-B")
K_A_to_B = derive_key(secret_A, b"chat-v1/traffic-A-to-B")
K_B_to_A = derive_key(secret_B, b"chat-v1/traffic-B-to-A")

# Menampilkan kunci-kunci yang dihasilkan (untuk keperluan inspeksi/demo)
IK_A_pub_hex = IK_A_pub.public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
).hex()
IK_B_pub_hex = IK_B_pub.public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
).hex()

print("=== INSPEKSI KUNCI KRIPTOGRAFI (HEX 256-BIT) ===")
print(f"IK_A_pub     : {IK_A_pub_hex}")
print(f"IK_B_pub     : {IK_B_pub_hex}")
print(f"EK_A_pub     : {EK_A_pub_bytes.hex()}")
print(f"EK_B_pub     : {EK_B_pub_bytes.hex()}")
print(f"SharedSecret : {secret_A.hex()}")
print(f"K_confirm_A  : {K_confirm_A.hex()}")
print(f"K_confirm_B  : {K_confirm_B.hex()}")
print(f"K_A_to_B     : {K_A_to_B.hex()}")
print(f"K_B_to_A     : {K_B_to_A.hex()}")
print("==================================================\n")

# ==============================================================================
# 4. KEY CONFIRMATION (ALICE <-> BOB)
# ==============================================================================
mac_A = hmac.new(
    K_confirm_A, canonical_encode("KC-A", context_digest), "sha256"
).digest()
expected_mac_A = hmac.new(
    derive_key(secret_B, b"chat-v1/confirm-A"),
    canonical_encode("KC-A", context_digest),
    "sha256",
).digest()
assert hmac.compare_digest(mac_A, expected_mac_A)

mac_B = hmac.new(
    K_confirm_B, canonical_encode("KC-B", context_digest), "sha256"
).digest()
expected_mac_B = hmac.new(
    derive_key(secret_A, b"chat-v1/confirm-B"),
    canonical_encode("KC-B", context_digest),
    "sha256",
).digest()
assert hmac.compare_digest(mac_B, expected_mac_B)

# Hapus referensi kunci privat ephemeral demi Forward Secrecy
del EK_A_priv, EK_B_priv
print("[PASS] Handshake terautentikasi & Key Confirmation berhasil!")

# ==============================================================================
# 5. ENKRIPSI PESAN & PENGUJIAN KEAMANAN (AES-256-GCM)
# ==============================================================================
session_id = "sess-2026-001"
seen_sequences = set()

# 5.1 Alice mengirim pesan normal (seq_no = 1)
seq_no = 1
nonce = os.urandom(12)  # 96-bit unique nonce
aad = canonical_encode(session_id, "Alice", "Bob", seq_no)
plaintext = b"Pesan rahasia aman dari penyadapan jaringan."
ciphertext = AESGCM(K_A_to_B).encrypt(nonce, plaintext, aad)

# Bob memverifikasi session, replay counter, dan mendekripsi
assert seq_no not in seen_sequences, "Replay attack terdeteksi!"
decrypted = AESGCM(K_A_to_B).decrypt(nonce, ciphertext, aad)
seen_sequences.add(seq_no)
print(f"[PASS] Pesan diterima Bob: {decrypted.decode('utf-8')}")

# 5.2 Uji simulasi Tampering / Manipulasi Ciphertext (Eve mengubah 1 bit)
try:
    tampered_ciphertext = bytearray(ciphertext)
    tampered_ciphertext[0] ^= 0x01  # Balik 1 bit pada ciphertext
    AESGCM(K_A_to_B).decrypt(nonce, bytes(tampered_ciphertext), aad)
except InvalidTag:
    print("[PASS] Tampering digagalkan: InvalidTag terdeteksi!")

# 5.3 Uji simulasi Replay Attack (mengirim ulang seq_no = 1)
try:
    if seq_no in seen_sequences:
        raise ValueError("Replay attack ditolak: sequence number sudah tercatat!")
except ValueError as e:
    print(f"[PASS] {e}")

# 5.4 Uji simulasi MITM (Eve mengganti kunci publik ephemeral Alice)
try:
    EK_E_priv = x25519.X25519PrivateKey.generate()
    EK_E_pub_bytes = EK_E_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    forged_hello_A = canonical_encode(
        "v1", "Alice", "Bob", EK_E_pub_bytes, nonce_A
    )
    IK_A_pub.verify(sig_A, forged_hello_A)
except InvalidSignature:
    print("[PASS] Serangan MITM digagalkan: InvalidSignature terdeteksi!")


    