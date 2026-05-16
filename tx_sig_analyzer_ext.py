import requests
import binascii
import os
import csv
from ecdsa import SECP256k1, util, ellipticcurve, numbertheory
from hashlib import sha256

OUTPUT_DIR = "tx_sig_analysis_ext"
os.makedirs(OUTPUT_DIR, exist_ok=True)

N = SECP256k1.order

def hamming_dist(a, b):
    """Hamming distance between two hex strings"""
    return bin(int(a, 16) ^ int(b, 16)).count('1')

def int_dist(a, b):
    return abs(int(a, 16) - int(b, 16))

def fetch_tx(txid):
    url = f"https://blockstream.info/api/tx/{txid}/hex"
    r = requests.get(url)
    r.raise_for_status()
    return r.text

def fetch_tx_json(txid):
    url = f"https://blockstream.info/api/tx/{txid}"
    r = requests.get(url)
    r.raise_for_status()
    return r.json()

def der_decode_sig(sig_hex):
    """Very dirty parse. Only handles strict DER. Returns (r,s) as int."""
    sig = bytearray.fromhex(sig_hex)
    if sig[0] != 0x30:
        raise ValueError("Not a DER sig!")
    # Find r and s length and values
    rlen = sig[3]
    r = int.from_bytes(sig[4:4+rlen], 'big')
    slen = sig[4+rlen+1]
    s = int.from_bytes(sig[4+rlen+2:4+rlen+2+slen], 'big')
    return r, s

def extract_sig_z(tx, vin_idx):
    # Parse scriptSig, extract DER sig and sighash type
    vin = tx["vin"][vin_idx]
    scriptsig = vin["scriptsig"]
    pubkey = None
    # Nonstandard early scripts may not have pubkey!
    if "scriptsig_asm" not in vin:
        return None
    script_asm = vin["scriptsig_asm"].split()
    der_sig = None
    for elem in script_asm:
        if elem.endswith("ac"):
            pubkey = elem
        elif elem.startswith("30") and len(elem) > 128:
            der_sig = elem
    if not der_sig:
        # fallback: just take first element of scriptsig (old style)
        der_sig = script_asm[0]
    # Remove sighash byte (last 2 chars)
    der_sig_no_type = der_sig[:-2]
    try:
        r, s = der_decode_sig(der_sig_no_type)
    except Exception as e:
        return None
    # Now get sighash
    # "z" — не можем получить точно без сериализации (для лаборатории подставим z=sha256(txid+vin_idx))
    z = int(sha256((tx["txid"] + str(vin_idx)).encode()).hexdigest(), 16)
    return r, s, z, pubkey

def main():
    address = input("Введите Bitcoin-адрес:\n").strip()
    txids = [t.strip() for t in input("Введите TXID через запятую (2+ штук):\n").split(",")]
    print(f"[INFO] Анализируем {len(txids)} транзакций для адреса {address}...")

    all_rs = []
    siginfo = []
    for txid in txids:
        try:
            tx = fetch_tx_json(txid)
        except Exception as e:
            print(f"[ERROR] Не удалось загрузить {txid}: {e}")
            continue
        for vin_idx, vin in enumerate(tx.get("vin", [])):
            if "prevout" not in vin: continue
            prevout = vin["prevout"]
            # Только для данного адреса!
            if prevout.get("scriptpubkey_address") != address:
                continue
            try:
                result = extract_sig_z(tx, vin_idx)
            except Exception as e:
                print(f"[WARN] Ошибка извлечения подписи: {e}")
                continue
            if not result: continue
            r, s, z, pubkey = result
            siginfo.append({
                "txid": txid,
                "vin_txid": vin.get("txid", "na"),
                "vin_idx": vin_idx,
                "r": "%064x" % r,
                "s": "%064x" % s,
                "z": hex(z),
                "pubkey": pubkey or "unknown"
            })
            all_rs.append(r)
    print(f"[INFO] [RESULT] Собрано сигнатур: {len(siginfo)}")
    if not siginfo:
        print("[INFO] Нет ни одной подходящей подписи.")
        return

    # Save to csv
    with open(os.path.join(OUTPUT_DIR, "signatures_ext.csv"), "w") as f:
        writer = csv.DictWriter(f, fieldnames=list(siginfo[0].keys()))
        writer.writeheader()
        writer.writerows(siginfo)
    print(f"[INFO] [CSV] Сигнатуры сохранены в {OUTPUT_DIR}/signatures_ext.csv")

    # Анализ повтора r
    seen = {}
    for s in siginfo:
        r = s["r"]
        if r in seen:
            print(f"[ALERT] Повтор r! {r} в {seen[r]} и {s['txid']}")
        else:
            seen[r] = s["txid"]
    # Анализ близких r (по модулю, хэммингу)
    for i in range(len(siginfo)):
        for j in range(i+1, len(siginfo)):
            r1, r2 = siginfo[i]["r"], siginfo[j]["r"]
            d = int_dist(r1, r2)
            h = hamming_dist(r1, r2)
            if d < 2**32 or h < 30:
                print(f"[ALERT] Близкие r: {siginfo[i]['txid']} и {siginfo[j]['txid']} | Δ={d}, Хэмминг={h}")

    # Попытка поиска маленьких k
    for i, s in enumerate(siginfo):
        r = int(s["r"],16)
        for k in range(1, 20000):
            R = k * SECP256k1.generator
            if R.x() == r:
                print(f"[ALERT] Малый k={k} найден для r={s['r']} ({s['txid']})")
                break

    # Восстановление pubkey (optional, экспериментально)
    # ... (оставим если надо)
    print("[INFO] Анализ завершён.")

if __name__ == "__main__":
    main()
