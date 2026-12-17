# BTCWHALE Receipt Verifier

Receipts, not promises.

BTCWHALE is a California-based first project on Solana, built around a simple test: can a real established operation publish proof of completed work without exposing clients or private records? Our own Bay Area operation is trying it first.

Completed work is reduced to aggregate receipts, fingerprinted, hash-chained, and signed with **ML-DSA-44** (NIST FIPS 204), a post-quantum signature standard. Anyone can inspect the public verifier and see a valid chain pass and tampered data fail.

- **Live verifier:** https://btcwhale-verifier.pages.dev/
- **$BTCWHALE Solana mint:** `Xw8qbHSdUKKZEgbUwCLUQctuof7ocbyU1Syy158pump`
- **X:** [@BTCWHALEcoin](https://x.com/BTCWHALEcoin)
- **Telegram:** https://t.me/BTCWHALEcoin
- **TikTok:** https://www.tiktok.com/@btcwhalecoin

BTCWHALE is a Solana project, not Bitcoin.

![BTCWHALE receipt verifier](verifier/screenshot.png)

## Exactly what this protects

- **Receipt authenticity:** only the holder of the ML-DSA-44 signing key can produce a valid receipt signature, to the strength of NIST FIPS 204 ML-DSA-44.
- **Receipt integrity and order:** an edit breaks the SHA-256 hash and signature; removing, inserting, or reordering receipts breaks the hash chain.
- **Privacy by design:** receipts carry aggregate, allowlisted fields only. No client names, addresses, private records, or permit numbers.

The format uses key-sorted canonical JSON, SHA-256 hex hashes, a genesis `prev` of 64 zeros, domain separation, and the FIPS 204 context `btcwhale-pq-receipt-v1`. The pinned public key is in [`public-key.json`](public-key.json), key ID `395efa71256d1172`.

## Exactly what this does not protect

That protection applies to the **receipts only**.

- It does **not** make the token, the mint, Solana, Solana wallets, transfers, Ed25519 keys, or user funds quantum-safe or bulletproof.
- A signature proves a receipt was issued by the key holder and is unchanged. It does not by itself prove the underlying event is true; public records do that.
- ML-DSA-44 is one of the schemes named in Solana's public post-quantum roadmap. That is alignment only: no registration, no endorsement, and no partnership.

## Status, honestly

BTCWHALE is early and still ungraduated on Pump.fun. Our own established Bay Area operation goes first. We claim no outside-company adoption, partnership, exchange listing, price, yield, return, buyback, or liquidity promise.

The sample chain in this repository is a generic genesis and chain test. It contains no client, permit, or private data.

## Run the verifier

The verifier is static and fully client-side. No server, wallet connection, tracking, CDN, or network calls are needed for verification.

```bash
python3 -m http.server -d verifier 8000
```

Then open `http://localhost:8000`. ES modules need HTTP rather than `file://`.

## Run the tests

```bash
node verifier/test.mjs
```

The tests cover canonical JSON, the valid sample receipt and chain, tampered data, a tampered signature, the wrong pinned key, reordering, allowlist rejection, and malformed input.

## Repository contents

- `verifier/` — static browser verifier, tests, mascot, screenshot, and vendored MIT cryptography libraries with their license files
- `samples/` — two generic public sample receipts
- `public-key.json` — pinned ML-DSA-44 public key

The private signing key and internal signing system are not in this repository.

## Third-party code

- `@noble/post-quantum` 0.8.0, MIT
- `@noble/hashes` 2.5.0, MIT

Only the modules needed by the verifier are vendored, with their original `LICENSE` files. Import specifiers were rewritten to the local vendor path.
