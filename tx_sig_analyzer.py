from pathlib import Path
import csv
import os
import requests
import hashlib
from ecdsa.util import sigdecode_der
from ecdsa import SECP256k1, VerifyingKey
import binascii
import logging

# Настройка логирования
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)

# Папка для вывода
OUTPUT_DIR = "tx_sig_analysis"
Path(OUTPUT_DIR).mkdir(exist_ok=True)

# Базовый URL Blockstream API
BASE_URL = "https://blockstream.info/api"

# Извлекаем z (message hash) из txid, как SHA256(SHA256(serialized_tx))
def get_z_from_tx(tx_hex):
    tx_bin = bytes.fromhex(tx_hex)
    hash1 = hashlib.sha256(tx_bin).digest()
    hash2 = hashlib.sha256(hash1).digest()
    return int.from_bytes(hash2, byteorder="big")

# Проверка non-canonical S (если S > N/2)
def is_non_canonical_s(s):
    N = SECP256k1.order
    return s > (N // 2)

# Получение транзакции по TXID
def fetch_tx(txid):
    r = requests.get(f"{BASE_URL}/tx/{txid}/hex")
    r.raise_for_status()
    return r.text

# Получение decoded транзакции
def fetch_tx_json(txid):
    r = requests.get(f"{BASE_URL}/tx/{txid}")
    r.raise_for_status()
    return r.json()

# Получение raw подписи и адреса
def extract_sigs(tx_json, raw_tx_hex, target_address):
    signatures = []
    for vin_index, vin in enumerate(tx_json.get("vin", [])):
        if "txid" not in vin:
            continue  # coinbase

        scriptsig = vin.get("scriptsig", "")
        if not scriptsig:
            continue

        try:
            script_bytes = bytes.fromhex(scriptsig)
            if len(script_bytes) < 10:
                continue
            sig_len = script_bytes[0]
            sig = script_bytes[1:1 + sig_len - 1]  # -1 to exclude sighash flag
            r, s = sigdecode_der(sig, SECP256k1.order)

            # Проверим адрес по prevout
            prev_txid = vin["txid"]
            vout = vin["vout"]
            prev_tx = fetch_tx_json(prev_txid)
            prev_output = prev_tx["vout"][vout]
            prev_address = prev_output["scriptpubkey_address"]

            if prev_address != target_address:
                continue  # чужая подпись

            # Получаем z
            z = get_z_from_tx(raw_tx_hex)
            non_canonical = is_non_canonical_s(s)

            signatures.append({
                "txid": tx_json["txid"],
                "vin_txid": prev_txid,
                "r": format(r, "x"),
                "s": format(s, "x"),
                "non_canonical_s": non_canonical,
                "z": hex(z)
            })
        except Exception as e:
            logging.warning(f"[SKIP VIN] {vin.get('txid')}:{vin.get('vout')} — {e}")
            continue

    return signatures

# Сохранение CSV
def save_csv(data, filename):
    if not data:
        return
    keys = data[0].keys()
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows(data)

# Поиск повторов R
def find_duplicate_r(signatures):
    seen = {}
    duplicates = []
    for sig in signatures:
        r = sig["r"]
        if r in seen:
            duplicates.append((seen[r], sig))
        else:
            seen[r] = sig
    return duplicates

# Проверка "близости" r значений (RNG баги)
def find_similar_r(signatures, threshold=1000):
    similar = []
    for i in range(len(signatures)):
        for j in range(i + 1, len(signatures)):
            r1 = int(signatures[i]["r"], 16)
            r2 = int(signatures[j]["r"], 16)
            if abs(r1 - r2) < threshold:
                similar.append((signatures[i], signatures[j]))
    return similar

# MAIN
def main():
    addr = input("Введите Bitcoin-адрес:\n").strip()
    txids = input("Введите TXID через запятую (2+ штук):\n").strip().replace(" ", "").split(",")

    logging.info(f"Анализируем {len(txids)} транзакций для адреса {addr}...")

    all_signatures = []
    for txid in txids:
        try:
            raw_tx = fetch_tx(txid)
            tx_json = fetch_tx_json(txid)
            sigs = extract_sigs(tx_json, raw_tx, addr)
            all_signatures.extend(sigs)
        except Exception as e:
            logging.error(f"[TX ERROR] {txid}: {e}")

    if not all_signatures:
        logging.warning("Подписей не найдено.")
        return

    save_csv(all_signatures, os.path.join(OUTPUT_DIR, "signatures.csv"))
    logging.info(f"[CSV] Сигнатуры сохранены в {OUTPUT_DIR}/signatures.csv")

    duplicates = find_duplicate_r(all_signatures)
    similar = find_similar_r(all_signatures)

    logging.info(f"[RESULT] Подписей собрано: {len(all_signatures)}")
    if duplicates:
        logging.warning(f"[!] Найдены повторы r ({len(duplicates)}):")
        for d1, d2 in duplicates:
            logging.warning(f"TX {d1['txid']} и TX {d2['txid']} имеют одинаковый r: {d1['r']}")
    else:
        logging.info("Повторных r не найдено.")

    if similar:
        logging.warning(f"[!] Найдены похожие r (разница < 1000):")
        for s1, s2 in similar:
            logging.warning(f"TX {s1['txid']} ~ TX {s2['txid']} → r1: {s1['r']} r2: {s2['r']}")

if __name__ == "__main__":
    main()
