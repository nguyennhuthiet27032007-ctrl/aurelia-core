<p align="center"><img src="logo.png" alt="AURELIA coin" width="150"></p>

# AURELIA (AER) — Core node & miner

> **Status: real running software, public source. AER has no market listing or price yet,
> and no independent security audit has been completed.**
> AURELIA is a self-standing proof-of-work chain: its own genesis, its own consensus
> rules, no dependency on Bitcoin/Ethereum/Solana infrastructure and no central server.

This repository contains **only the chain core**: the C++ node/miner sources (`src/`/),
the prebuilt miner package (`miner/`, Windows x64), and the public emission schedule.
The website and browser wallet live in the separate `aurelia-web` repository.

## What works (verified by running the code)

- **Independent C++ node** (`src/main.cpp`): own genesis (premine 0), emission schedule,
  timestamp-bound difficulty retarget, checkpoints, reorg guard.
  - Cap: 10,000,000,000 AER. Reward: 100 AER/unit (miner 95% / treasury 5%).
  - Halving every 50,000,000 units (~951 years at 600s/unit); halving chain sums exactly to the 10B cap.
  - Annual issuance fixed by the height schedule (5,259,600 AER/year in epoch 0) regardless
    of miner count — difficulty keeps the ~600s pace.
- **Ed25519 via libsodium** (audited, constant-time; vendored under `src/libsodium/`).
  The old self-written `ed25519.h` is reference-only and is NOT compiled. Same seed → same
  address; old signatures still verify (RFC 8032 wire-compatible).
- **BIP39 wallet in C++**: 24-word mnemonic (official 2048-word list), PBKDF2-HMAC-SHA512,
  signed transfers with per-sender nonce (replay-proof), signed miner fee.
  HD derivation (`hd_wallet.h`, hardened `m/44'/0xA0E1'/account'/0'/index'`):
  `aurelia_node.exe hd [account] [max_index]`.
- **Durable mining**: `minehere` persists the chain atomically after **every** mined unit.
  Killing the process mid-session loses at most the unit being ground (verified by SIGKILL test).
- **P2P over TCP (Winsock) with signed node handshake**: every connection proves node
  identity with Ed25519 before any BLOCK/BRANCH is accepted; forged handshakes are rejected.
  Blocks are fully re-validated before append (hash chain, PoW target, difficulty schedule,
  checkpoint guard, cumulative-work fork choice, reorg ≤ 100).

## Known limitations (read before running)

- P2P verified on localhost (two processes). No public-Internet/NAT evidence yet;
  transport is plain TCP — run on trusted networks/LAN/VPN.
- Persistence is an auditable append-only text store, not a production database.
- Treasury credits accumulate in the public `__treasury__` account; the multisig spend
  predicate for treasury funds is not implemented yet.
- Chain code has not had an independent third-party audit. AER has no market price.

## Build & run (Windows, MinGW g++)

From `src/` (keep `libsodium/libsodium.dll` next to the `.exe` at runtime):

```bat
g++ -O2 -std=gnu++14 -pthread -Ilibsodium/include -o aurelia_node.exe main.cpp -Llibsodium -lsodium
aurelia_node.exe test
:: expected: ALL TESTS PASS

g++ -O2 -std=gnu++14 -o p2p_node.exe p2p_node.cpp -lws2_32 -pthread -Ilibsodium/include -Llibsodium -lsodium
```

Quick start with the prebuilt package in `miner/`: run `start-seed.bat` and `start-miner.bat`
(see `miner/RUNNING.md`).

## Security rules for contributors

- Never commit private keys, mnemonics, node key files (`node_key_*.txt`), chain stores,
  or `.env` files.
- Treat every seed in tests as public test data only — never reuse for real value.
- If you find a validation bug, open an issue with the failing block/transfer payload.

## License

MIT — see `LICENSE`. Open-source software; AER has no market price or listing.
