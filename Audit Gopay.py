import hashlib
import hmac
import os
import time


# ==========================================
# BAGIAN 1: Audit Token Sesi & Device Binding
# ==========================================
def issue_session_token(user_id: str, device_id: str, issued_at: int, secret_key: bytes) -> str:
    payload = f"{user_id}|{device_id}|{issued_at}"
    mac = hmac.new(secret_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{mac}"


def verify_session_token(
    token: str,
    request_device_id: str,
    current_time: int,
    ttl: int,
    secret_key: bytes,
) -> tuple[bool, str]:
    try:
        payload, received_mac = token.rsplit(".", 1)
        user_id, bound_device_id, issued_at_str = payload.split("|")
        issued_at = int(issued_at_str)
    except ValueError:
        return False, "REJECT: Format token tidak valid"

    expected_mac = hmac.new(secret_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(received_mac, expected_mac):
        return False, "REJECT: Integritas token gagal (MAC tidak cocok)"

    if bound_device_id != request_device_id:
        return False, "REJECT: Token dicuri/dipakai dari perangkat berbeda (Device Binding gagal)"

    if current_time - issued_at > ttl:
        return False, "REJECT: Token kedaluwarsa (Replay attack dicegah)"

    return True, f"ACCEPT: Sesi valid untuk user '{user_id}' pada '{bound_device_id}'"


# ==========================================
# BAGIAN 2: Audit Penyimpanan PIN 6 Digit
# ==========================================
def benchmark_pin_cracking(target_pin: str = "849201") -> None:
    salt = os.urandom(16)

    # 1. Desain Buruk: Fast Hash (SHA-256)
    fast_digest = hashlib.sha256(salt + target_pin.encode()).hexdigest()
    t0 = time.perf_counter()
    for candidate in range(1_000_000):
        guess = f"{candidate:06d}".encode()
        if hashlib.sha256(salt + guess).hexdigest() == fast_digest:
            elapsed_fast = time.perf_counter() - t0
            print(f"[SHA-256] PIN ditemukan ({candidate:06d}) dalam {elapsed_fast:.4f} detik -> TIDAK AMAN")
            break

    # 2. Desain Lebih Baik: Slow KDF (PBKDF2 300.000 iterasi)
    slow_digest = hashlib.pbkdf2_hmac("sha256", target_pin.encode(), salt, 300_000)
    t1 = time.perf_counter()
    _ = hashlib.pbkdf2_hmac("sha256", b"000000", salt, 300_000)
    per_guess = time.perf_counter() - t1
    est_worst_case = per_guess * 1_000_000
    print(f"[PBKDF2] 1 tebakan = {per_guess:.4f} detik | Estimasi 10^6 tebakan = {est_worst_case / 3600:.2f} jam")


if __name__ == "__main__":
    SERVER_KEY = os.urandom(32)
    t_login = int(time.time())

    print("=== UJI 1: VERIFIKASI TOKEN & DEVICE BINDING ===")
    token = issue_session_token("user_vincent", "device_A_secure_enclave", t_login, SERVER_KEY)
    print("Skenario Normal     :", verify_session_token(token, "device_A_secure_enclave", t_login + 15, 300, SERVER_KEY))
    print("Skenario Token Theft:", verify_session_token(token, "device_B_attacker", t_login + 15, 300, SERVER_KEY))
    print("Skenario Replay Lama:", verify_session_token(token, "dev  ice_A_secure_enclave", t_login + 600, 300, SERVER_KEY))

    print("\n=== UJI 2: RESISTENSI OFFLINE BRUTE-FORCE PIN ===")
    benchmark_pin_cracking() 
