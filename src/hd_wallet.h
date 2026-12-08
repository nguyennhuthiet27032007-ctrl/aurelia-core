// AURELIA HD wallet derivation (BIP32-style for Ed25519, hardened-only paths).
// From the 64-byte BIP39 seed, derive child keys along m/purpose'/coin'/account'/index'
// (hardened, SLIP-0010 Ed25519): I = HMAC-SHA512(chain_code, 0x00 || master_key || index_be32)
// child_key = I_left (32B), child_chain = I_right (32B). Purpose 44 (BIP44 family),
// coin type 0xA0E1 (AURELIA custom; SLIP-0044 registration is a mainnet TODO).
// Account 0 / index 0 reproduces the legacy single-account wallet? NO -- legacy
// used seed[0..32] directly. HD index 0 is a DIFFERENT address by design; the
// legacy address remains reachable via Wallet::from_seed(seed64[0..32]).
// This header keeps both derivations explicit so no funds migrate silently.
#pragma once
#include <cstdint>
#include <cstring>
#include <array>
#include <string>
#include "sha256.h"
#include "bip39.h"
#include "wallet.h"

namespace aurelia {

struct HdNode {
    unsigned char key[32];   // Ed25519 seed material for this node
    unsigned char chain[32]; // chain code
};

inline HdNode hd_master_from_bip39_seed(const unsigned char seed64[64]){
    // BIP32 master: I = HMAC-SHA512(key="Bitcoin seed", data=seed) -- reused as the
    // standard master-key extraction for the AURELIA tree (seed is already 64B BIP39).
    const char* k = "Bitcoin seed";
    auto I = hmac_sha512(reinterpret_cast<const unsigned char*>(k), 10, seed64, 64);
    HdNode n; std::memcpy(n.key, I.data(), 32); std::memcpy(n.chain, I.data()+32, 32);
    return n;
}

// Hardened child derivation only (Ed25519 has no public derivation; hardened is correct).
inline HdNode hd_child_hardened(const HdNode& parent, uint32_t index){
    if(index < 0x80000000u) index |= 0x80000000u; // force hardened
    unsigned char buf[1+32+4];
    buf[0]=0x00; std::memcpy(buf+1, parent.key, 32);
    buf[33]=(unsigned char)((index>>24)&0xff); buf[34]=(unsigned char)((index>>16)&0xff);
    buf[35]=(unsigned char)((index>>8)&0xff);  buf[36]=(unsigned char)(index&0xff);
    auto I = hmac_sha512(parent.chain, 32, buf, sizeof(buf));
    HdNode n; std::memcpy(n.key, I.data(), 32); std::memcpy(n.chain, I.data()+32, 32);
    return n;
}

// m/44'/AER_COIN'/account'/change'/address_index' hardened wallet.
inline Wallet hd_wallet_from_bip39_seed(const unsigned char seed64[64],
                                        uint32_t account, uint32_t index){
    const uint32_t AER_COIN_TYPE = 0xA0E1u; // AURELIA custom coin type (pre-registration)
    HdNode n = hd_master_from_bip39_seed(seed64);
    n = hd_child_hardened(n, 44u);
    n = hd_child_hardened(n, AER_COIN_TYPE);
    n = hd_child_hardened(n, account);
    n = hd_child_hardened(n, 0u);    // external chain
    n = hd_child_hardened(n, index);
    return Wallet::from_seed(n.key);
}

} // namespace aurelia
