from collections import Counter

# --- LANGKAH 1: Pencarian Pola Berulang ---
ciphertext = "CICCCYUYWKXCKYKSUCBEXCICCCYUYUVSTZUYCKPS"
seq_len = 3

sequences = {}
for i in range(len(ciphertext) - seq_len + 1):
    sub = ciphertext[i:i + seq_len]
    sequences.setdefault(sub, []).append(i)

print("=== HASIL LANGKAH 1: PENCARIAN POLA BERULANG ===")
for sub, pos in sequences.items():
    if len(pos) > 1:
        print(f"Pola '{sub}' ditemukan pada indeks: {pos}")


# --- LANGKAH 2: Menghitung Jarak (Gap) & Menentukan Panjang Kunci ---
print("\n=== HASIL LANGKAH 2: PERHITUNGAN JARAK (GAP) ===")
gaps = []
for sub, pos in sequences.items():
    if len(pos) > 1:
        for j in range(1, len(pos)):
            gap = pos[j] - pos[j-1]
            gaps.append(gap)
            print(f"Pola '{sub}' jarak indeks: {pos[j]} - {pos[j-1]} = {gap}")

factor_counts = Counter()
for gap in gaps:
    for factor in range(2, 13):
        if gap % factor == 0:
            factor_counts[factor] += 1

if factor_counts:
    panjang_kunci = factor_counts.most_common(1)[0][0]
    print(f"\n[KESIMPULAN KASISKI]: Panjang kunci yang paling mungkin adalah m = {panjang_kunci}")
else:
    panjang_kunci = 3


# --- LANGKAH 3: Pemecahan Kolom & Pencarian Kunci ---
print(f"\n=== HASIL LANGKAH 3: PEMECAHAN KOLOM (PANJANG KUNCI = {panjang_kunci}) ===")
clean_ciphertext = "".join(c for c in ciphertext.upper() if c.isalpha())

def break_caesar_column(column_text):
    """Mencari huruf kunci untuk satu kolom menggunakan analisis frekuensi sederhana."""
    clean_col = "".join(c for c in column_text.upper() if c.isalpha())
    if not clean_col:
        return 'A'
    counts = Counter(clean_col)
    most_common_char, _ = counts.most_common(1)[0]
    # Asumsi huruf yang paling sering muncul mewakili huruf 'A'
    shift = (ord(most_common_char) - ord('A')) % 26
    return chr(shift + ord('A'))

kunci_terbentuk = []
for i in range(panjang_kunci):
    # Mengambil huruf per kolom menggunakan teknik slicing step = panjang_kunci
    kolom = clean_ciphertext[i::panjang_kunci]
    huruf_kunci = break_caesar_column(kolom)
    kunci_terbentuk.append(huruf_kunci)
    print(f"Kolom ke-{i+1} (indeks mulai {i}): teks kolom = '{kolom}' -> Tebakan Huruf Kunci = '{huruf_kunci}'")

kunci_final = "".join(kunci_terbentuk)
print(f"\n[KESIMPULAN AKHIR KUNCI]: Kata Kunci (Key) yang berhasil ditebak adalah: {kunci_final}")

# --- LANGKAH 4: Proses Dekripsi Akhir & Validasi ---
print("\n=== HASIL LANGKAH 4: DEKRIPSI FINAL ===")

def vigenere_decrypt(text, key):
    result = []
    key = key.upper()
    key_idx = 0
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            k = ord(key[key_idx % len(key)]) - ord('A')
            p = (ord(ch) - base - k) % 26
            result.append(chr(p + base))
            key_idx += 1
        else:
            result.append(ch)
    return "".join(result)

# Menguji dekripsi menggunakan kata kunci dari hasil Langkah 3
plaintext_hasil = vigenere_decrypt(ciphertext, kunci_final)
print(f"Ciphertext : {ciphertext}")
print(f"Kunci      : {kunci_final}")
print(f"Plaintext  : {plaintext_hasil}")
