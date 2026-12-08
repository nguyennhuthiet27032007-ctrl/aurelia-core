# AURELIA (AER) — Mining guide

This package is a **lab network**: AER here has no monetary value. Its purpose
is to mine, sync P2P nodes, and verify the chain.

## You need
- Windows 10/11
- (Optional) TCP port open if other machines should connect to you

## Mine (one machine, two windows — or use `start-all.bat`)
Seed node (stays listening until its window closes):
```bat
p2p_node.exe 27181 "" B 0
```
Miner:
```bat
p2p_node.exe 27180 127.0.0.1:27181 A 2000
```
The last number is how many blocks to mine this session. Replace `127.0.0.1`
with the seed machine's IP to mine across a network.

If `miner_mnemonic.txt` (24-word BIP39 phrase) sits next to the exe, rewards
pay your real wallet address. Without it, lab miner names are used.

## Quick checks (no mining)
```bat
aurelia_node.exe test
aurelia_node.exe demo 5000
aurelia_node.exe wallet
aurelia_node.exe audit
```

## Emission rules (fixed in `src/consensus.h`, independent of miner count)
- Total supply: 10,000,000,000 AER. Premine: 0.
- Epoch-0 reward: 100 AER/block — miners 95 AER, public treasury 5% (5 AER).
- Annual issuance in epoch 0: exactly 5,259,600 AER (4,996,620 miners + 262,980 treasury)
  whether there is 1 miner or 1 million. More miners only raise difficulty to hold ~600s/block.
- Reward halves every 50,000,000 blocks (~951 years).

## Honest notes
- Verified: real PoW mining + TCP sync between 2 nodes on one machine,
  fork convergence by cumulative work, tx gossip, on-disk persistence.
- Not yet: public Internet/NAT hardening, multisig treasury, mainnet.
- Do not send real funds to addresses from this lab build.
