# --- PRAKTIKUM 4A
def toy_block_encrypt(block):
    return block[::-1] + "|X"

def ecb_encrypt_demo(message, block_size=4):
    blocks = [message[i:i+block_size] for i in range(0, len(message), block_size)]
    ciphertext_blocks = [toy_block_encrypt(block) for block in blocks]
    return blocks, ciphertext_blocks

message = "AAAAAAAABBBBBBBBAAAAAAAABBBBBBBB"
blocks, cblocks = ecb_encrypt_demo(message, block_size=4)

print("=== Plaintext blocks ===")
for i, b in enumerate(blocks, 1):
    print(f"Block {i}: {b}")

print("\n=== Ciphertext blocks ===")
for i, c in enumerate(cblocks, 1):
    print(f"Block {i}: {c}")

# --- PRAKTIKUM 4B
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

key = b'1234567890abcdef'
plaintext = b'AAAAAAAABBBBBBBBAAAAAAAABBBBBBBB'

cipher = AES.new(key, AES.MODE_ECB)
ciphertext = cipher.encrypt(pad(plaintext, 16))

print("Ciphertext hex:", ciphertext.hex())

print("\n=== Blok ciphertext ===")
blocks = [ciphertext[i:i+16] for i in range(0, len(ciphertext), 16)]
for i, block in enumerate(blocks, 1):
    print(f"Block {i}: {block.hex()}")

print("\nApakah blok 1 == blok 2?", blocks[0] == blocks[1])

# --- PRAKTIKUM 4C
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes

key = b'1234567890abcdef'
plaintext = b'AAAAAAAABBBBBBBBAAAAAAAABBBBBBBB'

ecb_cipher = AES.new(key, AES.MODE_ECB)
ecb_ct = ecb_cipher.encrypt(pad(plaintext, 16))

iv = get_random_bytes(16)
cbc_cipher = AES.new(key, AES.MODE_CBC, iv)
cbc_ct = cbc_cipher.encrypt(pad(plaintext, 16))

print("IV (hex)       :", iv.hex())
print("ECB ciphertext :", ecb_ct.hex())
print("CBC ciphertext :", cbc_ct.hex())

print("\n=== Perbandingan Blok Ciphertext ===")
ecb_blocks = [ecb_ct[i:i+16].hex() for i in range(0, len(ecb_ct), 16)]
cbc_blocks = [cbc_ct[i:i+16].hex() for i in range(0, len(cbc_ct), 16)]

print(f"ECB Blok 1 == Blok 2? : {ecb_blocks[0] == ecb_blocks[1]}")
print(f"CBC Blok 1 == Blok 2? : {cbc_blocks[0] == cbc_blocks[1]}")
