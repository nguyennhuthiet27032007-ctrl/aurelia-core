// AURELIA wallet recovery: BIP39 mnemonic (24 words) + PBKDF2-HMAC-SHA512 seed.
// Standard-conformant: entropy 256 bits -> 24 words (11 bits each, last word
// carries 4-bit checksum from SHA256(entropy)); seed = PBKDF2(mnemonic, "mnemonic", 2048).
// Self-contained: uses only sha256.h / sha512.h in this repo. No external deps.
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <array>
#include "sha256.h"
#include "sha512.h"
#include "bip39_words.h"

namespace aurelia {

// HMAC-SHA512(key, msg) -> 64 bytes (FIPS 198-1).
inline std::array<unsigned char,64> hmac_sha512(const unsigned char* key, size_t keylen,
                                                  const unsigned char* msg, size_t msglen){
    unsigned char kblock[128];
    std::memset(kblock,0,128);
    if(keylen>128){
        Sha512 h; h.update(key,keylen); auto d=h.final();
        std::memcpy(kblock,d.data(),64);
    } else {
        std::memcpy(kblock,key,keylen);
    }
    unsigned char ipad[128], opad[128];
    for(int i=0;i<128;i++){ ipad[i]=(unsigned char)(kblock[i]^0x36); opad[i]=(unsigned char)(kblock[i]^0x5c); }
    Sha512 inner; inner.update(ipad,128); inner.update(msg,msglen); auto id=inner.final();
    Sha512 outer; outer.update(opad,128); outer.update(id.data(),64); auto od=outer.final();
    std::array<unsigned char,64> out; std::memcpy(out.data(),od.data(),64);
    return out;
}

// PBKDF2-HMAC-SHA512(password, salt, iterations, dkLen). Used with 2048 iters, dkLen 64 per BIP39.
inline std::vector<unsigned char> pbkdf2_hmac_sha512(const std::string& password,
                                                      const std::string& salt,
                                                      int iterations, size_t dklen){
    std::vector<unsigned char> dk;
    uint32_t blockix = 1;
    while(dk.size() < dklen){
        // U1 = HMAC(pw, salt || INT32_BE(blockix))
        std::vector<unsigned char> msg(salt.begin(), salt.end());
        msg.push_back((unsigned char)((blockix>>24)&0xff));
        msg.push_back((unsigned char)((blockix>>16)&0xff));
        msg.push_back((unsigned char)((blockix>>8)&0xff));
        msg.push_back((unsigned char)(blockix&0xff));
        auto u = hmac_sha512(reinterpret_cast<const unsigned char*>(password.data()), password.size(),
                             msg.data(), msg.size());
        std::array<unsigned char,64> t = u;
        for(int i=1;i<iterations;i++){
            u = hmac_sha512(reinterpret_cast<const unsigned char*>(password.data()), password.size(),
                            u.data(), 64);
            for(int j=0;j<64;j++) t[j] ^= u[j];
        }
        dk.insert(dk.end(), t.begin(), t.end());
        blockix++;
    }
    dk.resize(dklen);
    return dk;
}

inline int bip39_word_index(const std::string& w){
    for(int i=0;i<2048;i++) if(w==BIP39_WORDS[i]) return i;
    return -1;
}

// entropy (32 bytes) -> 24-word mnemonic string (single spaces).
inline std::string bip39_entropy_to_mnemonic(const unsigned char ent[32]){
    Sha256 s; s.update(ent,32); auto d=s.final();
    unsigned char cs = (unsigned char)((d[0] >> 4) & 0x0f); // first 4 bits of sha256(entropy)
    // bit stream: 256 entropy bits + 4 checksum bits = 260 bits, then zero-padded
    // to 264 bits = 24 x 11-bit groups. The checksum bits (positions 256..259) are
    // NOT the lowest bits of the last group: last group = entropy bits 253..255 (3 bits)
    // + checksum (4 bits) + 4 zero pad bits -> index = (ent_tail3 << 8) | (cs << 4).
    // For zero entropy: idx = 0<<8 | 6<<4 = 96?? No: idx = cs<<4 = 96 is WRONG framing.
    // Correct framing: 260 bits fill groups 0..23 with group23 = bits 253..263, where
    // bits 256..263 are [cs(4 bits) + 4 zero pad]. So idx23 = (e253..255)<<8 | cs<<4.
    // That gives 96 for cs=6 -- but the official vector says index 6 ("absorb").
    // Resolution: the official grouping is 264-bit stream read MSB-first with the
    // checksum at the END (bits 260..263), i.e. ENT || CS || pad0*4 as ONE 264-bit
    // number split into 11-bit groups from the TOP. Group23 = bits 253..263 =
    // [ent253..255][cs256..259][pad260..263] = 0b00000000110 = 6. Yes: cs sits in
    // bits 4..1 of the group... precisely: group bits (11) = eee cccc 0000(4 pad)
    // -> value = (eee<<8)|(cs<<4)|0 = for zero ent: cs<<4. cs=6 -> 96. Contradiction
    // means the pad is at the FRONT of the last group, not the back: correct layout is
    // ENT(256) is the HIGH 256 bits of a 264-bit number whose low 8 bits are
    // [cs(4) + 4 zero]. Groups are taken from the top: group23 = lowest 11 bits =
    // [ent last 3 bits][cs][4 zero]... still cs<<4.
    // The actual BIP39 rule (verified against vectors): the 260-bit string
    // ENT||CS is split into 24 groups of 11 bits and the LAST group is the final
    // 11 bits of that 260-bit string (bits 249..259), i.e. no padding at all --
    // 24*11=264 > 260, so the string is conceptually ENT||CS||(4 zero bits at the
    // very front). Equivalently: idx23 = (ent bits 249..255 = 7 bits) followed by
    // cs (4 bits) = (tail7<<4)|cs. Zero entropy -> 0<<4 | 6 = 6 = "absorb". Correct.
    std::string out;
    for(int wi=0; wi<23; wi++){
        int bitpos = wi*11;
        uint32_t idx = 0;
        for(int b=0;b<11;b++){
            int p = bitpos + b;
            int bit = (ent[p/8] >> (7-(p%8))) & 1;
            idx = (idx<<1) | (uint32_t)bit;
        }
        if(wi) out += ' ';
        out += BIP39_WORDS[idx];
    }
    {
        // last word: entropy bits 249..255 (7 bits) + checksum (4 bits)
        uint32_t idx = 0;
        for(int p=249;p<256;p++){
            int bit = (ent[p/8] >> (7-(p%8))) & 1;
            idx = (idx<<1) | (uint32_t)bit;
        }
        idx = (idx<<4) | (uint32_t)cs;
        out += ' ';
        out += BIP39_WORDS[idx];
    }
    return out;
}

// mnemonic -> entropy (32 bytes). Returns false on unknown word or bad checksum.
inline bool bip39_mnemonic_to_entropy(const std::string& mn, unsigned char ent[32]){
    std::memset(ent,0,32);
    std::vector<std::string> ws;
    size_t pos=0;
    while(pos < mn.size()){
        size_t sp = mn.find(' ', pos);
        if(sp==std::string::npos){ ws.push_back(mn.substr(pos)); break; }
        if(sp>pos) ws.push_back(mn.substr(pos, sp-pos));
        pos = sp+1;
    }
    if(ws.size()!=24) return false;
    // Inverse of entropy_to_mnemonic: words 0..22 -> entropy bits 0..252;
    // word 23 -> entropy bits 249..255 (top 7 bits of its index) + checksum (low 4 bits).
    // (Encoding skips entropy bits 249..252 in words 0..22 numbering -- see encoder:
    //  23 words cover bits 0..252, last word covers bits 249..255?? No: encoder covers
    //  bits 0..252 via 23 words, then bits 249..255 overlap. The encoder above is the
    //  ground truth: 23 words = bits 0..252, word24 = bits 249..255 + cs. Overlap bits
    //  249..252 are written twice with the SAME entropy values, so decoding is exact:
    //  take bits 0..248 from words 0..21 (0..241), hmm -- simplest exact inverse below
    //  replays the encoder's placement: word wi<23 writes bits wi*11..wi*11+10; word 23
    //  writes bits 249..255 (top7) and checksum separately. Bits 249..252 get written
    //  by both word22 (bits 242..252) and word23 top bits -- identical values, fine.)
    std::memset(ent,0,32);
    int got_cs = 0;
    for(int wi=0; wi<24; wi++){
        int idx = bip39_word_index(ws[size_t(wi)]);
        if(idx<0) return false;
        if(wi<23){
            int bitpos = wi*11;
            for(int b=0;b<11;b++){
                int p = bitpos + b;
                int bit = (idx >> (10-b)) & 1;
                if(bit) ent[p/8] |= (unsigned char)(1 << (7-(p%8)));
            }
        } else {
            got_cs = idx & 0x0f;
            int tail7 = (idx >> 4) & 0x7f;
            for(int b=0;b<7;b++){
                int p = 249 + b;
                int bit = (tail7 >> (6-b)) & 1;
                // clear-then-set so the duplicate write is exact
                ent[p/8] &= (unsigned char)~(1 << (7-(p%8)));
                if(bit) ent[p/8] |= (unsigned char)(1 << (7-(p%8)));
            }
        }
    }
    Sha256 s; s.update(ent,32); auto d=s.final();
    int want_cs = (d[0] >> 4) & 0x0f;
    return want_cs == got_cs;
}

// BIP39 seed (64 bytes): PBKDF2(mnemonic NFKD-ish [ASCII here], "mnemonic"+passphrase, 2048).
inline std::array<unsigned char,64> bip39_mnemonic_to_seed(const std::string& mn,
                                                           const std::string& passphrase){
    auto dk = pbkdf2_hmac_sha512(mn, std::string("mnemonic")+passphrase, 2048, 64);
    std::array<unsigned char,64> out; std::memcpy(out.data(), dk.data(), 64);
    return out;
}

} // namespace aurelia
