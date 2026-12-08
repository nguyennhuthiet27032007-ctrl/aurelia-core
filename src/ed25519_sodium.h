// AURELIA crypto backend: libsodium Ed25519 (audited, constant-time).
// Replaces the self-written ed25519.h implementation while keeping the EXACT
// same API and wire format (RFC 8032: seed[32] -> pk[32], sk[64]=seed||pk):
//   - same seed -> same public key -> same AER address (wallets keep working)
//   - same signature scheme (pure Ed25519, no context) -> old signatures verify
// Build: link libsodium (-lsodium). See README "Build" for the exact command.
// The old self-written ed25519.h remains in the repo as a reference only and
// is NOT compiled; do not re-enable it for anything holding value.
#pragma once
#include <cstdint>
#include <cstring>
#include <sodium.h>

namespace aurelia {
namespace ed {

// One-time init (libsodium is safe to init repeatedly; call once at startup).
inline void ensure_init(){
    static int done = 0;
    if(!done){ if(sodium_init() < 0) { /* fatal: cannot continue securely */ } done = 1; }
}

inline void keypair_from_seed(unsigned char pk[32], unsigned char sk[64], const unsigned char seed[32]){
    ensure_init();
    unsigned char pk_out[32], sk_out[64];
    if(crypto_sign_seed_keypair(pk_out, sk_out, seed) != 0){
        // libsodium seed keypair derivation cannot fail for a 32-byte seed; fail closed.
        std::memset(pk,0,32); std::memset(sk,0,64); return;
    }
    std::memcpy(pk, pk_out, 32);
    std::memcpy(sk, sk_out, 64); // libsodium layout: sk = seed(32) || pk(32), same as before
}

inline void sign(unsigned char sig[64], const unsigned char* m, size_t mlen, const unsigned char sk[64]){
    ensure_init();
    unsigned long long siglen = 0;
    crypto_sign_detached(sig, &siglen, m, (unsigned long long)mlen, sk);
}

inline bool verify_sig(const unsigned char sig[64], const unsigned char* m, size_t mlen, const unsigned char pk[32]){
    ensure_init();
    return crypto_sign_verify_detached(sig, m, (unsigned long long)mlen, pk) == 0;
}

// OS CSPRNG (libsodium randombytes: BCryptGenRandom on Windows).
// NEVER use std::random_device/mt19937 for wallet entropy: on legacy MinGW
// libstdc++ random_device returns a FIXED stream (same "random" wallet every
// run -- verified live: identical mnemonic+address across creations). Every
// distinct wallet must draw fresh OS entropy here.
inline void secure_random_bytes(unsigned char* buf, size_t n){
    ensure_init();
    randombytes_buf(buf, n);
}

} // namespace ed
} // namespace aurelia
