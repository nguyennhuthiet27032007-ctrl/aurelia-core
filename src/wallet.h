// AURELIA wallet (C++): BIP39 24-word recovery (see bip39.h), Ed25519 keypair via
// libsodium (audited, constant-time; see ed25519_sodium.h), AER address (base58),
// signed transfers with per-sender nonce (replay-proof). Same seed -> same address
// as the old self-written Ed25519 backend; old signatures still verify (RFC 8032).
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <array>
#include "sha256.h"
#include "sha512.h"
#include "ed25519_sodium.h"

namespace aurelia {

inline std::string tohex_str(const unsigned char* p, size_t n){
    static const char* H="0123456789abcdef"; std::string s;
    for(size_t i=0;i<n;i++){ s+=H[p[i]>>4]; s+=H[p[i]&15]; } return s;
}
static inline std::string b58encode_wallet(const unsigned char* b, size_t n){
    // big-integer base58 (n <= 28 bytes here)
    unsigned char buf[64]; std::memcpy(buf,b,n);
    std::string s;
    static const char* A="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    // convert via repeated division on a mutable copy
    unsigned char tmp[64]; std::memcpy(tmp,b,n); size_t len=n;
    std::string rev;
    while(len>0){
        unsigned int rem=0;
        for(size_t i=0;i<len;i++){
            unsigned int cur = rem*256 + tmp[i];
            tmp[i] = (unsigned char)(cur/58);
            rem = cur%58;
        }
        rev += A[rem];
        size_t skip=0; while(skip<len && tmp[skip]==0) skip++;
        if(skip==len){ len=0; break; }
        if(skip>0){ std::memmove(tmp,tmp+skip,len-skip); len-=skip; }
    }
    size_t pad=0; while(pad<n && b[pad]==0) pad++;
    s.assign(pad,'1');
    for(int i=(int)rev.size()-1;i>=0;i--) s+=rev[i];
    return s;
}

struct Wallet {
    unsigned char seed[32];
    unsigned char pk[32];
    unsigned char sk[64];
    std::string address; // AER + base58(sha256(pk)[0:24] + checksum4)

    static Wallet from_seed(const unsigned char seed32[32]){
        Wallet w; std::memcpy(w.seed,seed32,32);
        ed::keypair_from_seed(w.pk,w.sk,seed32);
        auto h = sha512(std::string("")); (void)h;
        unsigned char digest[32];
        {
            // sha256(pk) via header sha256_hex -> decode hex back is wasteful; compute directly:
            // reuse Sha256 class from sha256.h
            Sha256 s; s.update(w.pk,32); auto d=s.final(); std::memcpy(digest,d.data(),32);
        }
        unsigned char payload[28];
        std::memcpy(payload,digest,24);
        auto h2 = sha512(std::string("")); (void)h2;
        unsigned char chk_src[24]; std::memcpy(chk_src,digest,24);
        Sha256 s2; s2.update(chk_src,24); auto d2=s2.final();
        std::memcpy(payload+24,d2.data(),4);
        w.address = "AER" + b58encode_wallet(payload,28);
        return w;
    }
    static Wallet create_random(const unsigned char entropy32[32]){
        return from_seed(entropy32);
    }
    // Signed payload covers amount AND fee: "AER-TX2|from|to|amount|fee|nonce".
    // v1 (no fee) signatures are rejected -- v2 is the only accepted format.
    void sign_transfer(unsigned char sig[64], const std::string& to,
                       int64_t amount_micro, int64_t fee_micro, uint64_t nonce) const {
        std::string msg = "AER-TX2|" + address + "|" + to + "|" + std::to_string(amount_micro) + "|" + std::to_string(fee_micro) + "|" + std::to_string(nonce);
        ed::sign(sig, reinterpret_cast<const unsigned char*>(msg.data()), msg.size(), sk);
    }
    void sign_transfer(unsigned char sig[64], const std::string& to,
                       int64_t amount_micro, uint64_t nonce) const {
        sign_transfer(sig, to, amount_micro, 0, nonce);
    }
    static bool verify_transfer(const std::string& from, const unsigned char pk[32],
                                const std::string& to, int64_t amount_micro, int64_t fee_micro, uint64_t nonce,
                                const unsigned char sig[64]){
        std::string msg = "AER-TX2|" + from + "|" + to + "|" + std::to_string(amount_micro) + "|" + std::to_string(fee_micro) + "|" + std::to_string(nonce);
        // bind address to pk
        unsigned char digest[32];
        { Sha256 s; s.update(pk,32); auto d=s.final(); std::memcpy(digest,d.data(),32); }
        unsigned char payload[28]; std::memcpy(payload,digest,24);
        { Sha256 s2; s2.update(digest,24); auto d2=s2.final(); std::memcpy(payload+24,d2.data(),4); }
        if("AER" + b58encode_wallet(payload,28) != from) return false;
        return ed::verify_sig(sig, reinterpret_cast<const unsigned char*>(msg.data()), msg.size(), pk);
    }
    static bool verify_transfer(const std::string& from, const unsigned char pk[32],
                                const std::string& to, int64_t amount_micro, uint64_t nonce,
                                const unsigned char sig[64]){
        return verify_transfer(from, pk, to, amount_micro, 0, nonce, sig);
    }
};

struct Ledger {
    std::map<std::string,int64_t> balances;   // address -> micro
    std::map<std::string,uint64_t> nonces;    // address -> next nonce
    void fund(const std::string& addr, int64_t amt){ balances[addr]+=amt; }
    bool transfer(const Wallet& sender, const std::string& to, int64_t amount,
                  uint64_t nonce, const unsigned char sig[64], std::string& err){
        if(amount<=0){ err="amount<=0"; return false; }
        uint64_t expect = nonces[sender.address];
        if(nonce!=expect){ err="bad nonce (replay/gap)"; return false; }
        if(!Wallet::verify_transfer(sender.address, sender.pk, to, amount, 0, nonce, sig)){ err="bad signature"; return false; }
        if(balances[sender.address] < amount){ err="insufficient"; return false; }
        balances[sender.address]-=amount;
        balances[to]+=amount;
        nonces[sender.address]=expect+1;
        return true;
    }
};

} // namespace aurelia
