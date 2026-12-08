// Ed25519 (RFC 8032) — portable C++ (C++11), no external dependencies.
// Field arithmetic: 5 limbs x 51 bits in uint64_t (ref10 "51-bit" layout),
// multiplication via unsigned __int128. This layout holds 255-bit values exactly.
// NOT constant-time. Lab use.
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <array>
#include "sha256.h"
#include "sha512.h"

namespace aurelia {
namespace ed {

typedef int64_t fe[5]; // 5 x 51-bit limbs in signed 64 (values kept bounded by carries)

inline void fe_zero(fe h){ for(int i=0;i<5;i++) h[i]=0; }
inline void fe_one(fe h){ h[0]=1; h[1]=h[2]=h[3]=h[4]=0; }
inline void fe_copy(fe h, const fe f){ for(int i=0;i<5;i++) h[i]=f[i]; }
inline void fe_add(fe h, const fe f, const fe g){ for(int i=0;i<5;i++) h[i]=f[i]+g[i]; }
inline void fe_sub(fe h, const fe f, const fe g){ for(int i=0;i<5;i++) h[i]=f[i]-g[i]; }
inline void fe_neg(fe h, const fe f){ for(int i=0;i<5;i++) h[i]=-f[i]; }

inline void fe_reduce(fe h);
inline void fe_carry(fe h);
inline void fe_mul(fe h, const fe f, const fe g){
    // d_i = sum_j f_j * g_{(i-j) mod 5} * 19^{[(i-j) exceeds?]} — ref10 pattern:
    // weights: factor 19 for wrapped terms.
    __int128 d0=(__int128)f[0]*g[0]+(__int128)f[1]*19*g[4]+(__int128)f[2]*19*g[3]+(__int128)f[3]*19*g[2]+(__int128)f[4]*19*g[1];
    __int128 d1=(__int128)f[0]*g[1]+(__int128)f[1]*g[0]+(__int128)f[2]*19*g[4]+(__int128)f[3]*19*g[3]+(__int128)f[4]*19*g[2];
    __int128 d2=(__int128)f[0]*g[2]+(__int128)f[1]*g[1]+(__int128)f[2]*g[0]+(__int128)f[3]*19*g[4]+(__int128)f[4]*19*g[3];
    __int128 d3=(__int128)f[0]*g[3]+(__int128)f[1]*g[2]+(__int128)f[2]*g[1]+(__int128)f[3]*g[0]+(__int128)f[4]*19*g[4];
    __int128 d4=(__int128)f[0]*g[4]+(__int128)f[1]*g[3]+(__int128)f[2]*g[2]+(__int128)f[3]*g[1]+(__int128)f[4]*g[0];
    int64_t c;
    c=(int64_t)(d0>>51); h[0]=(int64_t)d0&(( (int64_t)1<<51)-1); d1+=c;
    c=(int64_t)(d1>>51); h[1]=(int64_t)d1&(( (int64_t)1<<51)-1); d2+=c;
    c=(int64_t)(d2>>51); h[2]=(int64_t)d2&(( (int64_t)1<<51)-1); d3+=c;
    c=(int64_t)(d3>>51); h[3]=(int64_t)d3&(( (int64_t)1<<51)-1); d4+=c;
    c=(int64_t)(d4>>51); h[4]=(int64_t)d4&(( (int64_t)1<<51)-1); h[0]+=(int64_t)((__int128)c*19);
    { __int128 t=h[0]; c=(int64_t)(t>>51); h[0]=(int64_t)(t&(((int64_t)1<<51)-1)); h[1]+=c; }
    fe_carry(h);
}
inline void fe_sq(fe h, const fe f){ fe_mul(h,f,f); }
inline void fe_carry(fe h){
    const int64_t MASK = ((int64_t)1<<51)-1;
    for(int iter=0; iter<8; iter++){
        int64_t c;
        c=h[0]>>51; h[0]&=MASK; h[1]+=c;
        c=h[1]>>51; h[1]&=MASK; h[2]+=c;
        c=h[2]>>51; h[2]&=MASK; h[3]+=c;
        c=h[3]>>51; h[3]&=MASK; h[4]+=c;
        c=h[4]>>51; h[4]&=MASK; h[0]+=c*19;
        c=h[0]>>51; h[0]&=MASK; h[1]+=c;
        bool ok=true;
        for(int i=0;i<5;i++) if(h[i]<0 || h[i]>MASK) ok=false;
        if(ok) break;
    }
}
inline void fe_reduce(fe h);
inline void fe_invert(fe h, const fe f){
    // f^(p-2) by square-and-multiply over the exponent bits of p-2
    // (p-2 = 2^255-21, little-endian bytes below). Simple and verifiable.
    static const unsigned char EXP[32] = {
        0xeb,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f};
    fe result; fe_one(result);
    fe base; fe_copy(base, f);
    for(int i=0;i<255;i++){
        if((EXP[i>>3] >> (i&7)) & 1){ fe t; fe_mul(t, result, base); fe_copy(result, t); }
        fe t; fe_sq(t, base); fe_copy(base, t);
    }
    fe_copy(h, result);
}


// Reduce to [0,p): normalize limbs to [0,2^51), subtract p while >= p.
// p in 51-bit limbs: p = 2^255-19 = [2^51-19, 2^51-1, 2^51-1, 2^51-1, 2^51-1] with top folded:
// value limbs (51-bit): limbs0..3 full, limb4 holds bits 204..254 (51 bits). p limbs:
// [2^51-19, 2^51-1, 2^51-1, 2^51-1, 2^51-1] but 2^255 term: 2^255 = 2^51^5 -> limb5 wraps as 19*.
// So canonical p limbs: {2^51-19? } Let's compute: 2^255-19 in base 2^51:
// 2^255 = (2^51)^5 -> digit5=1 rest 0. minus 19 -> borrow: digits = [2^51-19, 2^51-1,...] with digit5=0 after borrow chain.
// Precisely: 2^255-19 = (2^51-19) + (2^51-1)*2^51 + (2^51-1)*2^102 + (2^51-1)*2^153 + (2^51-1)*2^204.
inline void fe_reduce(fe h){
    const int64_t MASK = ((int64_t)1<<51)-1;
    for(int iter=0; iter<64; iter++){
        for(int i=0;i<4;i++){
            int64_t q = h[i] / (int64_t(1)<<51);
            if(h[i] < 0 && (h[i] % (int64_t(1)<<51)) != 0) q -= 1;
            h[i] -= q * (int64_t(1)<<51);
            h[i+1] += q;
        }
        { int64_t q = h[4] / (int64_t(1)<<51);
          if(q){ h[4] -= q*(int64_t(1)<<51); h[0] += q*19; } }
        bool ok=true;
        for(int i=0;i<5;i++) if(h[i] < 0 || h[i] > MASK) ok=false;
        if(ok) break;
    }
}

inline void fe_tobytes(unsigned char s[32], const fe f){
    fe h; fe_copy(h,f); fe_reduce(h);
    // pack 5x51 bits = 255 bits little-endian
    unsigned char out[32]={0};
    uint64_t acc=0; int bits=0, pos=0;
    for(int i=0;i<5;i++){
        acc |= (uint64_t)(h[i])<<bits; bits += 51;
        while(bits >= 8 && pos < 32){ out[pos++]=(unsigned char)(acc&0xff); acc>>=8; bits-=8; }
    }
    if(pos<32) out[pos]=(unsigned char)acc;
    std::memcpy(s,out,32);
}
inline void fe_frombytes(fe h, const unsigned char st[32]){
    for(int i=0;i<5;i++) h[i]=0;
    uint64_t acc=0; int bits=0, limb=0;
    for(int i=0;i<32;i++){
        acc |= (uint64_t)st[i]<<bits; bits += 8;
        while(bits >= 51 && limb < 5){ h[limb++] = (int64_t)(acc & (((uint64_t)1<<51)-1)); acc >>= 51; bits -= 51; }
    }
    if(limb < 5 && bits > 0) h[limb] = (int64_t)acc;
}
inline int fe_isnegative(const fe f){ unsigned char s[32]; fe_tobytes(s,f); return s[0]&1; }

inline void fe_d(fe d){
    static const unsigned char db[32] = {
        0xa3,0x78,0x59,0x13,0xca,0x4d,0xeb,0x75,0xab,0xd8,0x41,0x41,0x4d,0x0a,0x70,0x00,
        0x98,0xe8,0x79,0x77,0x79,0x40,0xc7,0x8c,0x73,0xfe,0x6f,0x2b,0xee,0x6c,0x03,0x52};
    fe_frombytes(d, db);
}
inline void fe_sqrtm1(fe i){
    static const unsigned char good[32] = {
        0xb0,0xa0,0x0e,0x4a,0x27,0x1b,0xee,0xc4,0x78,0xe4,0x2f,0xad,0x06,0x18,0x43,0x2f,
        0xa7,0xd7,0xfb,0x3d,0x99,0x00,0x4d,0x2b,0x0b,0xdf,0xc1,0x4f,0x80,0x24,0x83,0x2b};
    fe_frombytes(i, good);
}

struct Point { fe x,y,z,t; };
inline void pt_identity(Point &p){ fe_zero(p.x); fe_one(p.y); fe_one(p.z); fe_zero(p.t); }

inline void pt_add(Point &r, const Point &p, const Point &q){
    // Hisil extended addition, a=-1 (ref10 ge_p3_to_cached style unified):
    // A=(Y1-X1)(Y2-X2) B=(Y1+X1)(Y2+X2) C=k*T1*T2 D=2*Z1*Z2 E=B-A F=D-C G=D+C H=B+A
    // k = 2*d. X3=E*F Y3=G*H T3=E*H Z3=F*G.
    fe A,B,C,D,E,F,G,H,t1,t2,tt,u;
    fe_sub(t1,p.y,p.x); fe_sub(t2,q.y,q.x); fe_mul(A,t1,t2);
    fe_add(t1,p.y,p.x); fe_add(t2,q.y,q.x); fe_mul(B,t1,t2);
    fe_mul(tt,p.t,q.t);            // T1*T2
    fe_d(u); fe_mul(tt,tt,u);      // d*T1*T2
    fe_add(C,tt,tt);               // C = 2*d*T1*T2
    fe_mul(tt,p.z,q.z); fe_add(D,tt,tt);
    fe_sub(E,B,A); fe_sub(F,D,C); fe_add(G,D,C); fe_add(H,B,A);
    fe_mul(r.x,E,F); fe_mul(r.y,G,H); fe_mul(r.t,E,H); fe_mul(r.z,F,G);
}
inline void pt_double(Point &r, const Point &p){
    // Doubling = addition of point with itself (unified formulas, a=-1, k=2d).
    pt_add(r, p, p);
}
inline void pt_scalarmult(Point &r, const Point &p, const unsigned char scalar[32]){
    Point q; pt_identity(q);
    for(int i=255;i>=0;i--){
        Point t; pt_double(t,q); q=t;
        if((scalar[i>>3] >> (i&7)) & 1){ Point t2; pt_add(t2,q,p); q=t2; }
    }
    r=q;
}
inline void pt_encode(unsigned char out[32], const Point &p){
    fe inv, x, y;
    fe_invert(inv,p.z);
    fe_mul(x,p.x,inv); fe_mul(y,p.y,inv);
    fe_tobytes(out,y);
    if(fe_isnegative(x)) out[31] |= 0x80;
}
inline bool pt_decode(Point &p, const unsigned char st[32]){
    fe y; unsigned char yb[32]; std::memcpy(yb,st,32); yb[31] &= 0x7f;
    fe_frombytes(y,yb);
    fe d; fe_d(d);
    fe y2;
    fe_sq(y2,y);
    fe one; fe_one(one);
    fe num; fe_sub(num,y2,one);
    fe den; fe_mul(den,y2,d); fe_add(den,den,one);
    fe deninv; fe_invert(deninv,den);
    fe x2; fe_mul(x2,num,deninv);
    static const unsigned char expb[32] = {
        0xfe,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x0f};
    fe x; fe_one(x);
    fe base; fe_copy(base,x2);
    for(int i=0;i<253;i++){
        if((expb[i>>3] >> (i&7)) & 1){ fe t; fe_mul(t,x,base); fe_copy(x,t); }
        fe t; fe_sq(t,base); fe_copy(base,t);
    }
    fe xchk; fe_sq(xchk,x);
    fe diff; fe_sub(diff,xchk,x2);
    unsigned char db[32]; fe_tobytes(db,diff);
    bool zero=true; for(int i=0;i<32;i++) if(db[i]) zero=false;
    if(!zero){
        fe I; fe_sqrtm1(I); fe_mul(x,x,I);
        fe_sq(xchk,x); fe_sub(diff,xchk,x2); fe_tobytes(db,diff);
        zero=true; for(int i=0;i<32;i++) if(db[i]) zero=false;
        if(!zero) return false;
    }
    if(fe_isnegative(x) != ((st[31]>>7)&1)) fe_neg(x,x);
    // NOTE: do NOT fe_reduce here — carry-only normalization preserves value,
    // but the previous full-reduce (subtract-p) miscounted parity for negated limbs.
    fe_copy(p.x,x); fe_copy(p.y,y); fe_one(p.z);
    fe_mul(p.t,p.x,p.y);
    fe_reduce(p.t);
    return true;
}
inline void base_point(Point &p){
    unsigned char st[32];
    st[0] = 0x58;
    for(int i=1;i<32;i++) st[i] = 0x66;
    pt_decode(p, st);
}

inline void sc_reduce(unsigned char out[32], const unsigned char in[64]){
    // Bit-wise: r = (2r + bit) mod L for bits 511..0. No overflow (r < 2L always).
    static const unsigned char L[32] = {
        0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10};
    unsigned char r[32]={0};
    for(int bit=511; bit>=0; bit--){
        // r <<= 1
        unsigned int carry=0;
        for(int j=0;j<32;j++){ unsigned int v=((unsigned int)r[j]<<1)|carry; r[j]=(unsigned char)(v&0xff); carry=v>>8; }
        if((in[bit>>3] >> (bit&7)) & 1){ unsigned int c2=1; for(int j=0;j<32;j++){ unsigned int v=(unsigned int)r[j]+c2; r[j]=(unsigned char)(v&0xff); c2=v>>8; } }
        // if r >= L: r -= L (at most once since r < 2L before subtract... after add r<2L+1, still once)
        int cmp=0;
        for(int j=31;j>=0;j--){ if(r[j]!=L[j]){ cmp = r[j]>L[j]?1:-1; break; } }
        if(cmp>=0){
            int borrow=0;
            for(int j=0;j<32;j++){ int v=(int)r[j]-L[j]-borrow; if(v<0){ v+=256; borrow=1; } else borrow=0; r[j]=(unsigned char)v; }
        }
    }
    std::memcpy(out,r,32);
}
inline void sc_muladd(unsigned char out[32], const unsigned char a[32], const unsigned char b[32],
                      const unsigned char c[32]){
    static const unsigned char L[32] = {
        0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10};
    unsigned char acc[32]={0};
    unsigned char cur[32]; std::memcpy(cur,a,32);
    for(int bit=0; bit<256; bit++){
        if((b[bit>>3] >> (bit&7)) & 1){
            unsigned int carry=0;
            for(int j=0;j<32;j++){ unsigned int v=(unsigned int)acc[j]+cur[j]+carry; acc[j]=(unsigned char)(v&0xff); carry=v>>8; }
            int cmp=0;
            for(int j=31;j>=0;j--){ if(acc[j]!=L[j]){ cmp = acc[j]>L[j]?1:-1; break; } }
            if(cmp>=0){ int borrow=0; for(int j=0;j<32;j++){ int v=(int)acc[j]-L[j]-borrow; if(v<0){ v+=256; borrow=1; } else borrow=0; acc[j]=(unsigned char)v; } }
        }
        { unsigned int carry=0; for(int j=0;j<32;j++){ unsigned int v=((unsigned int)cur[j]<<1)|carry; cur[j]=(unsigned char)(v&0xff); carry=v>>8; } }
        { int cmp=0; for(int j=31;j>=0;j--){ if(cur[j]!=L[j]){ cmp = cur[j]>L[j]?1:-1; break; } }
          if(cmp>=0){ int borrow=0; for(int j=0;j<32;j++){ int v=(int)cur[j]-L[j]-borrow; if(v<0){ v+=256; borrow=1; } else borrow=0; cur[j]=(unsigned char)v; } } }
    }
    { unsigned int carry=0; for(int j=0;j<32;j++){ unsigned int v=(unsigned int)acc[j]+c[j]+carry; acc[j]=(unsigned char)(v&0xff); carry=v>>8; } }
    { int cmp=0; for(int j=31;j>=0;j--){ if(acc[j]!=L[j]){ cmp = acc[j]>L[j]?1:-1; break; } }
      if(cmp>=0){ int borrow=0; for(int j=0;j<32;j++){ int v=(int)acc[j]-L[j]-borrow; if(v<0){ v+=256; borrow=1; } else borrow=0; acc[j]=(unsigned char)v; } } }
    std::memcpy(out,acc,32);
}
inline void clamp(unsigned char a[32]){ a[0]&=248; a[31]&=63; a[31]|=64; }

inline void keypair_from_seed(unsigned char pk[32], unsigned char sk[64], const unsigned char seed[32]){
    std::array<unsigned char,64> h = sha512(seed, 32);
    unsigned char az[32]; std::memcpy(az,h.data(),32); clamp(az);
    Point A; base_point(A);
    Point pub; pt_scalarmult(pub,A,az);
    pt_encode(pk,pub);
    std::memcpy(sk,seed,32); std::memcpy(sk+32,pk,32);
}
inline void sign(unsigned char sig[64], const unsigned char* m, size_t mlen, const unsigned char sk[64]){
    std::array<unsigned char,64> h = sha512(sk,32);
    unsigned char az[32]; std::memcpy(az,h.data(),32); clamp(az);
    Sha512 s1; s1.update(h.data()+32,32); s1.update(m,mlen);
    std::array<unsigned char,64> rh = s1.final();
    unsigned char r[32]; sc_reduce(r, rh.data());
    Point B; base_point(B);
    Point Rp; pt_scalarmult(Rp,B,r);
    unsigned char Renc[32]; pt_encode(Renc,Rp);
    Sha512 s2; s2.update(Renc,32); s2.update(sk+32,32); s2.update(m,mlen);
    std::array<unsigned char,64> kh = s2.final();
    unsigned char k[32]; sc_reduce(k, kh.data());
    unsigned char S[32]; sc_muladd(S,k,az,r);
    std::memcpy(sig,Renc,32); std::memcpy(sig+32,S,32);
}
inline bool verify_sig(const unsigned char sig[64], const unsigned char* m, size_t mlen, const unsigned char pk[32]){
    unsigned char Renc[32]; std::memcpy(Renc,sig,32);
    Sha512 s2; s2.update(Renc,32); s2.update(pk,32); s2.update(m,mlen);
    std::array<unsigned char,64> kh = s2.final();
    unsigned char k[32]; sc_reduce(k, kh.data());
    Point A,R;
    if(!pt_decode(A,pk)) return false;
    if(!pt_decode(R,Renc)) return false;
    Point B; base_point(B);
    Point SB; pt_scalarmult(SB,B,sig+32);
    Point kA; pt_scalarmult(kA,A,k);
    Point Rk; pt_add(Rk,R,kA);
    unsigned char e1[32],e2[32]; pt_encode(e1,SB); pt_encode(e2,Rk);
    return std::memcmp(e1,e2,32)==0;
}

} // namespace ed
} // namespace aurelia
