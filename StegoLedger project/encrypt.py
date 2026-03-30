import hashlib, json, datetime, os
import numpy as np
from PIL import Image
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from web3 import Web3
from solcx import compile_source, install_solc

GANACHE_URL = "http://127.0.0.1:7545"

def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()

# ---------------- AES-GCM ----------------
def encrypt_message(message):
    key = get_random_bytes(16)
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(message.encode())
    payload = nonce + tag + ciphertext
    return len(payload).to_bytes(4, "big") + payload, key

# ---------------- RGB LSB ----------------
def embed_rgb(image_path, payload, out_path):
    img = Image.open(image_path).convert("RGB")
    arr = np.array(img)
    flat = arr.reshape(-1, 3)

    bits = ''.join(f"{b:08b}" for b in payload)
    if len(bits) > flat.shape[0]:
        raise ValueError("Payload too large")

    for i, bit in enumerate(bits):
        flat[i][0] = (flat[i][0] & ~1) | int(bit)

    Image.fromarray(arr).save(out_path, "PNG")

from web3 import Web3
from solcx import compile_source, install_solc

def deploy_contract(from_address=None):
    w3 = Web3(Web3.HTTPProvider(GANACHE_URL))
    assert w3.is_connected(), "Ganache not running"

    # ✅ Use Ganache default account if not provided
    acct = from_address if from_address else w3.eth.accounts[0]

    install_solc("0.8.0")

    source = """
    pragma solidity ^0.8.0;
    contract HashStore {
        string private h;
        function set(string memory _h) public { h = _h; }
        function get() public view returns (string memory) { return h; }
    }
    """

    compiled = compile_source(source, solc_version="0.8.0")
    iface = compiled["<stdin>:HashStore"]

    contract = w3.eth.contract(
        abi=iface["abi"],
        bytecode=iface["bin"]
    )

    tx_hash = contract.constructor().transact({
        "from": acct,
        "gas": 3000000
    })

    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

    return w3, acct, receipt.contractAddress, iface["abi"]

def extract_rgb(image_path):
    img = Image.open(image_path).convert("RGB")
    arr = np.array(img)
    flat = arr.reshape(-1, 3)

    bits = ''.join(str(pixel[0] & 1) for pixel in flat)

    length = int(bits[:32], 2)
    data_bits = bits[32:32 + length * 8]

    data = bytearray()
    for i in range(0, len(data_bits), 8):
        data.append(int(data_bits[i:i + 8], 2))

    return bytes(data)

def decrypt_message(payload: bytes, key: bytes):
    nonce = payload[:12]
    tag = payload[12:28]
    ciphertext = payload[28:]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag).decode()

def load_contract(w3, address):
    abi = compile_source("""
    pragma solidity ^0.8.0;
    contract ImageHash {
        function get() public view returns (string memory) {}
    }
    """, solc_version="0.8.0")["<stdin>:ImageHash"]["abi"]

    return w3.eth.contract(address=address, abi=abi)