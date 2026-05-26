import os
import sys
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.decrepit.ciphers.modes import CFB, OFB
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from PIL import Image, ImageDraw

# ─────────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────────
# AES-128 key (128 bits = 16 bytes) — chosen manually as required
AES_KEY = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")
AES_IV  = bytes.fromhex("000102030405060708090A0B0C0D0E0F")

OUTPUT_DIR = "output"
os.makedirs(OUTPUT_DIR, exist_ok=True)

BACKEND = default_backend()


# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────
def load_image_as_bmp(image_path: str) -> tuple[bytes, bytes]:
    """Load any image, convert to 24-bit BMP, return (header, pixel_payload)."""
    img = Image.open(image_path).convert("RGB")
    bmp_path = os.path.join(OUTPUT_DIR, "original.bmp")
    img.save(bmp_path)
    with open(bmp_path, "rb") as f:
        raw = f.read()
    header  = raw[:54]   # BMP header is always 54 bytes for 24-bit images
    payload = raw[54:]
    return header, payload


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def save_encrypted_bmp(header: bytes, enc_bytes: bytes,
                       original_len: int, path: str) -> None:
    """Preserve BMP header; replace pixel data with ciphertext."""
    with open(path, "wb") as f:
        f.write(header + enc_bytes[:original_len])


def generate_sample_image() -> str:
    """Create a structured test image when no input is provided."""
    img  = Image.new("RGB", (256, 256), color=(70, 130, 180))
    draw = ImageDraw.Draw(img)
    draw.rectangle([32, 32, 224, 224], fill=(255, 200, 100))
    draw.ellipse([80, 80, 176, 176], fill=(200, 80, 80))
    # Repeated pattern makes ECB weakness more visible
    for y in range(0, 256, 32):
        draw.rectangle([0, y, 256, y + 16], fill=(50, 50, 200))
    path = os.path.join(OUTPUT_DIR, "sample_input.png")
    img.save(path)
    print(f"[INFO] No input image provided — sample image saved to: {path}")
    return path


# ─────────────────────────────────────────────
#  TASK 1 — AES-128 Encryption (ECB, CBC, CFB, OFB)
# ─────────────────────────────────────────────
def task1_encrypt(header: bytes, payload: bytes) -> dict[str, bytes]:
    """
    Encrypt the image pixel data using AES-128 in four modes.
    Returns dict: mode_name -> ciphertext bytes.
    """
    padded = pkcs7_pad(payload)
    original_len = len(payload)
    print("\n" + "="*55)
    print("  TASK 1 — AES-128 Image Encryption")
    print("="*55)
    print(f"  AES-128 Key : {AES_KEY.hex().upper()}")
    print(f"  IV          : {AES_IV.hex().upper()}")
    print(f"  Image size  : {len(payload)} bytes (padded to {len(padded)})")

    modes_config = {
        "ECB": Cipher(algorithms.AES(AES_KEY), modes.ECB(),        backend=BACKEND),
        "CBC": Cipher(algorithms.AES(AES_KEY), modes.CBC(AES_IV),  backend=BACKEND),
        "CFB": Cipher(algorithms.AES(AES_KEY), CFB(AES_IV),  backend=BACKEND),
        "OFB": Cipher(algorithms.AES(AES_KEY), OFB(AES_IV),  backend=BACKEND),
    }
    ciphertexts = {}
    for mode_name, cipher_obj in modes_config.items():
        enc = cipher_obj.encryptor()
        ct  = enc.update(padded) + enc.finalize()
        ciphertexts[mode_name] = ct

        out_path = os.path.join(OUTPUT_DIR, f"encrypted_{mode_name.lower()}.bmp")
        save_encrypted_bmp(header, ct, original_len, out_path)
        print(f"  [{mode_name}] Saved → {out_path}  (first 16 bytes: {ct[:16].hex()})")

    print("\n  [NOTE] Open the BMP files in any image viewer.")
    print("  ECB preserves block-level patterns; CBC/CFB/OFB look fully random.")
    return ciphertexts


# ─────────────────────────────────────────────
#  TASK 2 — RSA-2048 Key Gen, SHA1 Hash, Sign & Verify
# ─────────────────────────────────────────────
def task2_sign(cbc_ciphertext: bytes) -> None:
    """
    1. Generate RSA-2048 key pair.
    2. Hash the CBC-encrypted image with SHA-1.
    3. Sign the hash with the private key.
    4. Verify the signature with the public key.
    """
    print("\n" + "="*55)
    print("  TASK 2 — RSA-2048 Digital Signature")
    print("="*55)

    # Step 1 — Key generation
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=BACKEND
    )
    public_key = private_key.public_key()
    print("  [1] RSA-2048 key pair generated.")

    # Save keys to PEM files
    priv_path = os.path.join(OUTPUT_DIR, "private_key.pem")
    pub_path  = os.path.join(OUTPUT_DIR, "public_key.pem")
    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()
        ))
    with open(pub_path, "wb") as f:
        f.write(public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    print(f"      Private key → {priv_path}")
    print(f"      Public key  → {pub_path}")

    # Step 2 — SHA-1 hash of CBC ciphertext
    sha1_hash = hashlib.sha1(cbc_ciphertext).digest()
    print(f"\n  [2] SHA-1 hash of CBC-encrypted image:")
    print(f"      {sha1_hash.hex()}")

    # Step 3 — RSA signature (sign the raw SHA-1 digest with PKCS#1 v1.5)
    signature = private_key.sign(
        sha1_hash,
        padding.PKCS1v15(),
        hashes.SHA1()
    )
    sig_path = os.path.join(OUTPUT_DIR, "signature.bin")
    with open(sig_path, "wb") as f:
        f.write(signature)
    print(f"\n  [3] RSA Signature (256 bytes):")
    print(f"      {signature.hex()[:64]}... (truncated)")
    print(f"      Full signature saved → {sig_path}")

    # Step 4 — Verification
    try:
        public_key.verify(
            signature,
            sha1_hash,
            padding.PKCS1v15(),
            hashes.SHA1()
        )
        verified = True
    except Exception as ex:
        verified = False
        print(f"      Verification error: {ex}")

    print(f"\n  [4] Signature Verification Result: {verified}")
    if verified:
        print("      ✔ The signature is VALID — the image has not been tampered with.")
    else:
        print("      ✘ The signature is INVALID.")


# ─────────────────────────────────────────────
#  TASK 3 — NIST Randomness Test (basic Python implementation)
# ─────────────────────────────────────────────
def monobit_test(data: bytes) -> float:
    """NIST Frequency (Monobit) Test — returns p-value."""
    import math
    bits = ''.join(f'{b:08b}' for b in data)
    n = len(bits)
    s = sum(1 if b == '1' else -1 for b in bits)
    s_obs = abs(s) / math.sqrt(n)
    p_value = math.erfc(s_obs / math.sqrt(2))
    return p_value


def runs_test(data: bytes) -> float:
    """NIST Runs Test — returns p-value."""
    import math
    bits = ''.join(f'{b:08b}' for b in data)
    n = len(bits)
    ones = bits.count('1')
    pi = ones / n
    if abs(pi - 0.5) >= (2 / math.sqrt(n)):
        return 0.0
    runs = sum(1 for i in range(n - 1) if bits[i] != bits[i+1]) + 1
    p_value = math.erfc(
        abs(runs - 2 * n * pi * (1 - pi)) /
        (2 * math.sqrt(2 * n) * pi * (1 - pi))
    )
    return p_value


def task3_randomness(original_payload: bytes, ciphertexts: dict[str, bytes]) -> None:
    print("\n" + "="*55)
    print("  TASK 3 — Randomness Analysis")
    print("="*55)
    print(f"  {'Source':<12} {'Monobit p-val':>14} {'Runs p-val':>12} {'Pass (>0.01)':>13}")
    print("  " + "-"*53)

    all_data = {"Original": original_payload}
    all_data.update(ciphertexts)

    results = []
    for name, data in all_data.items():
        # Use first 10 000 bytes for speed (NIST recommends ≥100 bits)
        sample = data[:10000]
        mb = monobit_test(sample)
        rn = runs_test(sample)
        passed = "✔ PASS" if mb > 0.01 and rn > 0.01 else "✘ FAIL"
        print(f"  {name:<12} {mb:>14.6f} {rn:>12.6f} {passed:>13}")
        results.append((name, mb, rn, mb > 0.01 and rn > 0.01))




# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────
def main():
    print("\n╔══════════════════════════════════════════════════════╗")
    print("║  CSE362 Project — Image Encryption & Digital Signature ║")
    print("╚══════════════════════════════════════════════════════╝")

    # Resolve input image
    if len(sys.argv) > 1:
        image_path = sys.argv[1]
        if not os.path.isfile(image_path):
            print(f"[ERROR] File not found: {image_path}")
            sys.exit(1)
    else:
        image_path = generate_sample_image()

    # Load image
    header, payload = load_image_as_bmp(image_path)
    print(f"\n  Input image  : {image_path}")
    print(f"  Pixel data   : {len(payload)} bytes")

    # Run tasks
    ciphertexts = task1_encrypt(header, payload)
    task2_sign(ciphertexts["CBC"])
    task3_randomness(payload, ciphertexts)

    print("\n" + "="*55)
    print(f"  All outputs saved in: ./{OUTPUT_DIR}/")
    print("="*55 + "\n")


if __name__ == "__main__":
    sys.argv = ["", "IMG_6376.jpg"]
    main()