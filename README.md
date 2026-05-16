# Bitcoin ECDSA Signature Analyzer

Educational Bitcoin transaction-signature analysis toolkit for inspecting ECDSA signature parameters across multiple transactions associated with a target address.

The project fetches raw and decoded Bitcoin transactions through the Blockstream API, extracts DER-encoded ECDSA signatures from transaction inputs, decodes the `r` and `s` components, records derived message-hash metadata, and checks for suspicious signature patterns such as repeated `r` values, unusually close `r` values, non-canonical `s` values, and small nonce candidates in an experimental extended scanner.

> This repository is intended for educational cryptography research, defensive analysis, and wallet/security diagnostics. It does not include private-key recovery logic and should not be used against addresses or transactions you do not own or have permission to analyze.

## Features

* Fetch raw and decoded Bitcoin transaction data from the Blockstream API.
* Parse legacy `scriptSig` inputs and extract DER-encoded ECDSA signatures.
* Decode signature parameters `r` and `s` over the secp256k1 curve.
* Filter signatures by a target Bitcoin address using previous-output metadata.
* Detect repeated `r` values, which may indicate nonce reuse.
* Detect numerically close `r` values as a heuristic signal for weak RNG behavior.
* Flag non-canonical high-`s` signatures.
* Export collected signature metadata to CSV for offline review.
* Extended scanner includes Hamming-distance checks and a bounded small-`k` experiment.

## Repository structure

```text
tx\_sig\_analyzer.py      # Main analyzer: fetches tx data, extracts signatures, checks duplicate/similar r values
tx\_sig\_analyzer\_ext.py  # Experimental extended analyzer with Hamming-distance and small-k checks
```

Runtime output is written to:

```text
tx\_sig\_analysis/signatures.csv
tx\_sig\_analysis\_ext/signatures\_ext.csv
```

These generated directories are ignored by Git.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Main analyzer:

```bash
python tx\_sig\_analyzer.py
```

Extended analyzer:

```bash
python tx\_sig\_analyzer\_ext.py
```

The scripts prompt for:

1. A Bitcoin address.
2. A comma-separated list of transaction IDs.

## Important limitations

* The scripts are primarily designed around legacy ECDSA `scriptSig` parsing.
* SegWit witness signatures, Taproot/Schnorr signatures, multisig scripts, and non-standard scripts are not fully supported.
* The `z` value is approximated in the current implementation and is not a full Bitcoin sighash preimage reconstruction for every input type.
* Results should be treated as research signals rather than definitive vulnerability proofs.
* The project does not recover private keys and does not automate fund movement.

## Safety and ethics

Use this project only for your own transactions, public research datasets, CTF/lab data, or systems where you have explicit authorization. Signature weakness analysis can be sensitive; do not use it to target third-party wallets.

