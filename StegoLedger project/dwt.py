import os
import cv2
import numpy as np
import pywt
from PIL import Image
from Crypto.Random import get_random_bytes
from concurrent.futures import ThreadPoolExecutor

# ============================================================
# CONFIG
# ============================================================
SYNC = b"STEGO_SYNC_2026"

# 🔐 Encryption thresholds
PARALLEL_THRESHOLD = 5 * 1024 * 1024        # 5 MB message
IMAGE_PARALLEL_THRESHOLD = 10 * 1024 * 1024 # 10 MB image
CHUNK_SIZE = 1024 * 1024                    # 1 MB chunks

# 🧠 Stego safety threshold
SAFE_THRESHOLD = 0.4

# ============================================================
# 🧠 STEGO RISK ANALYSIS
# ============================================================
def extract_risk_features(image_path, payload_bytes):
    img = cv2.imread(image_path)
    h, w, _ = img.shape

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    hist = cv2.calcHist([gray], [0], None, [256], [0, 256])
    hist = hist / hist.sum()

    return {
        "embedding_rate": (payload_bytes * 8) / (h * w),
        "variance": np.var(gray),
        "entropy": -np.sum(hist * np.log2(hist + 1e-9)),
        "resolution": h * w
    }


def heuristic_risk_score(f):
    score = 0.0
    if f["embedding_rate"] > 0.15: score += 0.5
    elif f["embedding_rate"] > 0.08: score += 0.3
    elif f["embedding_rate"] > 0.04: score += 0.15
    if f["variance"] < 300: score += 0.2
    if f["entropy"] < 6.5: score += 0.15
    if f["resolution"] < 256 * 256: score += 0.25
    return min(score, 1.0)


def safe_to_embed(image_path, msg_len):
    f = extract_risk_features(image_path, msg_len)
    risk = heuristic_risk_score(f)

    print("\n🧠 STEGO RISK ANALYSIS")
    for k, v in f.items():
        print(f"{k:15}: {v:.4f}")
    print(f"📊 Risk Score: {risk:.3f}")

    return risk, risk < SAFE_THRESHOLD


# ============================================================
# 🔐 NORMAL XOR
# ============================================================
def xor_encrypt(data: bytes):
    key = get_random_bytes(32)
    encrypted = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    return encrypted, key


def xor_decrypt(data: bytes, key: bytes):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


# ============================================================
# 🔐 PARALLEL XOR
# ============================================================
def _xor_chunk(chunk, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(chunk))


def parallel_xor_encrypt(data: bytes):
    key = get_random_bytes(32)
    chunks = [data[i:i + CHUNK_SIZE] for i in range(0, len(data), CHUNK_SIZE)]
    with ThreadPoolExecutor() as ex:
        enc = list(ex.map(lambda c: _xor_chunk(c, key), chunks))
    return b"".join(enc), key


def parallel_xor_decrypt(data: bytes, key: bytes):
    chunks = [data[i:i + CHUNK_SIZE] for i in range(0, len(data), CHUNK_SIZE)]
    with ThreadPoolExecutor() as ex:
        dec = list(ex.map(lambda c: _xor_chunk(c, key), chunks))
    return b"".join(dec)


# ============================================================
# 🔀 AUTO ENCRYPTION (THRESHOLD-BASED)
# ============================================================
def encrypt_message_auto(message: str, image_path: str):
    data = message.encode()
    image_size = os.path.getsize(image_path)

    if len(data) > PARALLEL_THRESHOLD or image_size > IMAGE_PARALLEL_THRESHOLD:
        payload, key = parallel_xor_encrypt(data)
        enc_type = "PARALLEL"
    else:
        payload, key = xor_encrypt(data)
        enc_type = "NORMAL"

    return payload, key, enc_type


def decrypt_message_auto(payload: bytes, key: bytes, enc_type: str):
    if enc_type == "PARALLEL":
        return parallel_xor_decrypt(payload, key).decode()
    else:
        return xor_decrypt(payload, key).decode()


# ============================================================
# 🧩 DWT UTILITIES
# ============================================================
def make_even(img):
    w, h = img.size
    return img.crop((0, 0, w - w % 2, h - h % 2))


def bytes_to_bits(data: bytes):
    return ''.join(f"{b:08b}" for b in data)


# ============================================================
# 🧩 SIGN-BASED DWT EMBEDDING
# ============================================================
def embed_rgb(image_path, payload: bytes, out_path):
    img = make_even(Image.open(image_path).convert("L"))
    arr = np.array(img, dtype=np.float32)

    cA, (cH, cV, cD) = pywt.dwt2(arr, "haar")

    header = SYNC + len(payload).to_bytes(4, "big")
    bits = bytes_to_bits(header + payload)

    coeffs = np.concatenate([cH.flat, cV.flat])
    if len(bits) > len(coeffs):
        raise ValueError("Payload too large for image")

    for i, bit in enumerate(bits):
        coeffs[i] = abs(coeffs[i]) + 1 if bit == "1" else -abs(coeffs[i]) - 1

    cH.flat[:] = coeffs[:cH.size]
    cV.flat[:] = coeffs[cH.size:]

    stego = pywt.idwt2((cA, (cH, cV, cD)), "haar")
    Image.fromarray(np.clip(stego, 0, 255).astype(np.uint8)).save(out_path, "PNG")


# ============================================================
# 🧩 DWT EXTRACTION
# ============================================================
def extract_rgb(image_path):
    img = make_even(Image.open(image_path).convert("L"))
    arr = np.array(img, dtype=np.float32)

    _, (cH, cV, _) = pywt.dwt2(arr, "haar")
    bits = ''.join("1" if x > 0 else "0" for x in np.concatenate([cH.flat, cV.flat]))

    header_len = (len(SYNC) + 4) * 8
    header = bytes(int(bits[i:i + 8], 2) for i in range(0, header_len, 8))

    if not header.startswith(SYNC):
        raise ValueError("Sync mismatch")

    length = int.from_bytes(header[len(SYNC):len(SYNC) + 4], "big")
    data_bits = bits[header_len:header_len + length * 8]

    return bytes(int(data_bits[i:i + 8], 2) for i in range(0, len(data_bits), 8))
