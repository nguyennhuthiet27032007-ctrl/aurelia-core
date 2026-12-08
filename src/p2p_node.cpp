// AURELIA P2P node (Winsock2, C++). Each node: listen on its port, dial peers,
// exchange HELLO/BLOCK frames, validate every block before appending.
// Usage: p2p_node <port> <peer_host:port,peer2...> <node_id> <blocks_to_mine>
// Example node A: p2p_node 27180 127.0.0.1:27181 A 300
// Example node B: p2p_node 27181 127.0.0.1:27180 B 300
// Both mine locally, sync tips, verify each other's chains independently.
#define _WIN32_WINNT 0x0600
#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <random>
#include <thread>
#include <mutex>
#include <chrono>
#include <winsock2.h>
#include <ws2tcpip.h>
#include "consensus.h"
#include "sha256.h"
#include "ed25519_sodium.h"
#include "wallet.h"
#include "bip39.h"
#include "p2p.h"
#include "chain_store.h"
#include <fstream>
#include <sstream>
#include <ctime>
#include <cstdio>
#include <cmath>
#include <algorithm>
#include <set>

#pragma comment(lib, "ws2_32.lib")

using namespace aurelia;

struct Block {
    int64_t height=0; std::string prev_hash, hash, miner; uint64_t nonce=0;
    std::vector<int64_t> shares; std::vector<std::string> share_names;
    double difficulty=1.0, delta_seconds=0.0, hashrate_hs=0.0; int64_t reward_micro=0;
    int64_t timestamp=0; std::string txs_csv; // p2p carries txs opaquely; main node defines semantics
};
static std::string block_preimage(const std::string& prev,int64_t h,const std::string& miner,uint64_t nonce,const std::vector<int64_t>& shares,int64_t ts,const std::string& txs){
    std::string s=prev+"|"+std::to_string(h)+"|"+miner+"|"+std::to_string(nonce)+"|";
    for(size_t i=0;i<shares.size();i++){ if(i) s+=","; s+=std::to_string(shares[i]); }
    s+="|"+std::to_string(ts)+"|"+txs;
    return s;
}
static std::string block_hash_of(const Block& b){ return sha256_hex(block_preimage(b.prev_hash,b.height,b.miner,b.nonce,b.shares,b.timestamp,b.txs_csv)); }
// Same PoW target rule as the main node (hash <= target for claimed difficulty).
static bool meets_difficulty_p2p(const std::string& hexhash, double difficulty){
    if(difficulty<=1.0) return true;
    double bits_needed=std::log2(std::max(difficulty,1.0));
    int full_bytes=int(bits_needed)/8; int rem_bits=int(bits_needed)%8;
    for(int i=0;i<full_bytes;i++) if(!(hexhash[size_t(2*i)]=='0'&&hexhash[size_t(2*i+1)]=='0')) return false;
    if(rem_bits>0){
        char c=hexhash[size_t(full_bytes*2)];
        int nib=(c>='0'&&c<='9')?c-'0':(c-'a'+10);
        if(nib>((1<<(4-rem_bits))-1)) return false;
    }
    return true;
}
// Difficulty schedule recomputed from history (mirrors main node expected_difficulty_at).
static double expected_difficulty_p2p(const std::vector<Block>& bs, size_t idx){
    if(idx<=1) return bs[1].difficulty;
    size_t epoch_start=(idx/size_t(RETARGET_BLOCKS))*size_t(RETARGET_BLOCKS);
    if(epoch_start==0) return bs[1].difficulty;
    double span = (epoch_start>=2)
        ? double(bs[epoch_start-1].timestamp - bs[epoch_start-1-RETARGET_BLOCKS].timestamp)
        : double(bs[epoch_start-1].timestamp - bs[0].timestamp);
    if(!(span>0)) span = 1.0;
    return bootstrap_retarget(bs[epoch_start-1].difficulty, span);
}
// --- signed txs over P2P (same canonical v2 form as main node) ---
struct P2PTx { std::string from,pk_hex,to,sig_hex; int64_t amount=0,fee=0; uint64_t nonce=0; };
static std::string p2p_tx_canonical(const P2PTx& t){
    return t.from+"~"+t.pk_hex+"~"+t.to+"~"+std::to_string(t.amount)+"~"+std::to_string(t.fee)+"~"+std::to_string(t.nonce)+"~"+t.sig_hex;
}
static bool p2p_parse_tx(const std::string& s, P2PTx& t){
    std::vector<std::string> f; size_t pos=0;
    while(true){ size_t bar=s.find('~',pos); if(bar==std::string::npos){ f.push_back(s.substr(pos)); break; } f.push_back(s.substr(pos,bar-pos)); pos=bar+1; }
    if(f.size()!=7) return false;
    t.from=f[0]; t.pk_hex=f[1]; t.to=f[2];
    if(!parse_i64_strict(f[3],t.amount)||!parse_i64_strict(f[4],t.fee)||!parse_u64_strict(f[5],t.nonce)) return false;
    t.sig_hex=f[6];
    return true;
}

struct Node {
    std::string id;
    std::vector<Block> blocks;
    std::map<std::string,int64_t> balances;
    std::map<std::string,uint64_t> tx_nonces;
    std::vector<P2PTx> mempool;
    double difficulty=100000.0; // real grind start for P2P sync demo (main node minehere uses 1e8)
    int64_t issued=0;
    std::map<int64_t,std::string> checkpoints;
    std::mt19937_64 rng;
    std::string payout_address; // if set, mine_local pays this BIP39 wallet address (share slot 0)
    Node(const std::string& nid, uint64_t seed): id(nid), rng(seed){
        Block g; g.height=0; g.prev_hash=std::string(64,'0'); g.miner="genesis"; g.reward_micro=0; g.timestamp=0;
        g.hash=block_hash_of(g); blocks.push_back(g); checkpoints[0]=g.hash;
    }
    static int64_t now_unix(){ return (int64_t)std::time(nullptr); }
    // Persist P2P chain (same 13-field line format as the main node; txs carried opaquely).
    // Atomic: write <path>.tmp fully, flush+close, then rename over. A crash
    // mid-write can never tear the store (direct overwrite could).
    bool save_chain(const std::string& path) const {
        std::string tmp = path + ".tmp";
        std::ofstream out(tmp); if(!out) return false;
        for(size_t i=0;i<blocks.size();i++){
            const Block& b=blocks[i];
            std::string names_csv; for(size_t k=0;k<b.share_names.size();k++){ if(k) names_csv+=","; names_csv+=b.share_names[k]; }
            out << b.height << "|" << b.prev_hash << "|" << b.hash << "|" << b.miner << "|"
                << b.nonce << "|" << shares_to_csv(b.shares) << "|" << fmt_double(b.difficulty) << "|"
                << fmt_double(b.delta_seconds) << "|" << fmt_double(b.hashrate_hs) << "|" << b.reward_micro
                << "|" << names_csv << "|" << b.timestamp << "|" << b.txs_csv << "\n";
        }
        out.flush(); bool okw = out.good(); out.close();
        if(!okw){ std::remove(tmp.c_str()); return false; }
        std::remove(path.c_str()); // Windows rename will not overwrite an existing file
        if(std::rename(tmp.c_str(), path.c_str()) != 0){ std::remove(tmp.c_str()); return false; }
        return true;
    }
    bool load_chain(const std::string& path, std::string& why){
        std::ifstream in(path); if(!in){ why="no store file"; return false; }
        std::vector<Block> nb; std::string line;
        while(std::getline(in,line)){
            if(line.empty()) continue;
            std::vector<std::string> f=split_pipe(line);
            if(f.size()!=13){ why="bad field count"; return false; }
            Block b; bool ok=true;
            ok=ok&&parse_i64_strict(f[0],b.height);
            b.prev_hash=f[1]; b.hash=f[2]; b.miner=f[3];
            ok=ok&&parse_u64_strict(f[4],b.nonce);
            bool sok=true; b.shares=parse_shares_csv(f[5],sok); ok=ok&&sok;
            ok=ok&&parse_double_strict(f[6],b.difficulty);
            ok=ok&&parse_double_strict(f[7],b.delta_seconds);
            ok=ok&&parse_double_strict(f[8],b.hashrate_hs);
            ok=ok&&parse_i64_strict(f[9],b.reward_micro);
            ok=ok&&parse_i64_strict(f[11],b.timestamp);
            b.txs_csv=f[12];
            if(b.height>0 && f[10].empty()){ why="missing share_names"; return false; }
            if(!f[10].empty()){ size_t p=0; while(p<=f[10].size()){ size_t c=f[10].find(',',p); if(c==std::string::npos){ b.share_names.push_back(f[10].substr(p)); break; } b.share_names.push_back(f[10].substr(p,c-p)); p=c+1; } }
            if(b.share_names.size()!=b.shares.size()){ why="share_names mismatch"; return false; }
            if(!ok){ why="unparsable line"; return false; }
            if(b.height!=(int64_t)nb.size()){ why="height gap"; return false; }
            if(b.height==0){ if(b.prev_hash!=std::string(64,'0')||b.reward_micro!=0){ why="bad genesis"; return false; } }
            else{
                if(b.prev_hash!=nb.back().hash){ why="prev mismatch"; return false; }
                if(b.reward_micro!=reward_micro_at_height(b.height)){ why="reward mismatch"; return false; }
            }
            if(b.hash!=block_hash_of(b)){ why="hash mismatch at "+f[0]; return false; }
            nb.push_back(b);
        }
        if(nb.empty()){ why="empty store"; return false; }
        blocks=nb; balances.clear(); issued=0; checkpoints.clear(); checkpoints[0]=blocks[0].hash;
        for(size_t i=1;i<blocks.size();i++){
            const Block& b=blocks[i];
            int64_t mp=0,tr=0; split_reward(b.reward_micro,mp,tr);
            std::vector<int64_t> payouts;
            try{ payouts=split_by_shares(mp,b.shares); }catch(...){ why="bad shares"; return false; }
            if(payouts.size()!=b.share_names.size()){ why="payout mismatch"; return false; }
            for(size_t k=0;k<payouts.size();k++) balances[b.share_names[k]]+=payouts[k];
            balances["__treasury__"]+=tr; issued+=b.reward_micro;
            if(b.height%1000==0) checkpoints[b.height]=b.hash;
        }
        difficulty=blocks.back().difficulty;
        return true;
    }
    // Validate + apply one tx against given replay state (same rules as main node).
    static bool validate_p2p_tx(const P2PTx& t, const std::map<std::string,int64_t>& bal,
                                const std::map<std::string,uint64_t>& non, std::string& why){
        if(t.amount<=0){ why="tx amount<=0"; return false; }
        if(t.fee<0){ why="tx fee<0"; return false; }
        uint64_t expect=0; auto itn=non.find(t.from); if(itn!=non.end()) expect=itn->second;
        if(t.nonce!=expect){ why="tx nonce mismatch (replay/gap)"; return false; }
        // decode pk/sig hex
        auto hv=[](char c)->int{ if(c>='0'&&c<='9') return c-'0'; if(c>='a'&&c<='f') return c-'a'+10; if(c>='A'&&c<='F') return c-'A'+10; return -1; };
        if(t.pk_hex.size()!=64||t.sig_hex.size()!=128){ why="tx bad hex length"; return false; }
        unsigned char pk[32], sig[64];
        for(int i=0;i<32;i++){ int a=hv(t.pk_hex[size_t(2*i)]),b=hv(t.pk_hex[size_t(2*i+1)]); if(a<0||b<0){ why="tx bad pk hex"; return false; } pk[i]=(unsigned char)((a<<4)|b); }
        for(int i=0;i<64;i++){ int a=hv(t.sig_hex[size_t(2*i)]),b=hv(t.sig_hex[size_t(2*i+1)]); if(a<0||b<0){ why="tx bad sig hex"; return false; } sig[i]=(unsigned char)((a<<4)|b); }
        if(!Wallet::verify_transfer(t.from, pk, t.to, t.amount, t.fee, t.nonce, sig)){ why="tx bad signature"; return false; }
        int64_t have=0; auto itb=bal.find(t.from); if(itb!=bal.end()) have=itb->second;
        if(have < t.amount + t.fee){ why="tx insufficient funds (amount+fee)"; return false; }
        return true;
    }
    static void apply_p2p_tx(const P2PTx& t, std::map<std::string,int64_t>& bal, std::map<std::string,uint64_t>& non, const std::string& fee_payee){
        bal[t.from]-=(t.amount+t.fee); bal[t.to]+=t.amount;
        if(t.fee>0) bal[fee_payee]+=t.fee;
        non[t.from]=t.nonce+1;
    }
    bool submit_tx(const P2PTx& t, std::string& why){
        std::map<std::string,uint64_t> non=tx_nonces;
        for(auto& p: mempool) if(p.from==t.from) non[t.from]=p.nonce+1;
        std::map<std::string,int64_t> bal=balances;
        for(auto& p: mempool){ if(bal.count(p.from)) bal[p.from]-=(p.amount+p.fee); bal[p.to]+=p.amount; }
        if(!validate_p2p_tx(t, bal, non, why)) return false;
        mempool.push_back(t);
        return true;
    }
    // Cumulative work of a branch (sum of difficulties; genesis excluded).
    static double branch_work_of(const std::vector<Block>& bs){
        double w=0; for(size_t i=1;i<bs.size();i++) w+=bs[i].difficulty;
        return w;
    }
    // Fully validate a candidate branch (genesis..tip) from scratch.
    static bool validate_branch(const std::vector<Block>& cand, std::string& why,
                                std::map<std::string,int64_t>* out_bal=nullptr,
                                std::map<std::string,uint64_t>* out_non=nullptr){
        if(cand.empty()){ why="empty branch"; return false; }
        if(cand[0].height!=0||cand[0].prev_hash!=std::string(64,'0')||cand[0].reward_micro!=0){ why="bad genesis"; return false; }
        if(cand[0].hash!=block_hash_of(cand[0])){ why="genesis hash mismatch"; return false; }
        std::map<std::string,int64_t> bal; std::map<std::string,uint64_t> non;
        for(size_t i=1;i<cand.size();i++){
            const Block& b=cand[i];
            if(b.height!=(int64_t)i){ why="height gap"; return false; }
            if(b.prev_hash!=cand[i-1].hash){ why="prev mismatch"; return false; }
            if(b.hash!=block_hash_of(b)){ why="hash mismatch at "+std::to_string(b.height); return false; }
            if(b.reward_micro!=reward_micro_at_height(b.height)){ why="reward mismatch at "+std::to_string(b.height); return false; }
            if(b.timestamp<cand[i-1].timestamp){ why="timestamp backwards"; return false; }
            if(!meets_difficulty_p2p(b.hash,b.difficulty)){ why="PoW target not met at "+std::to_string(b.height); return false; }
            if(i>=2){
                double want=expected_difficulty_p2p(cand,i);
                double tol=want*1e-9+1e-12;
                if(std::fabs(b.difficulty-want)>tol){ why="difficulty schedule mismatch at "+std::to_string(b.height); return false; }
            }
            if(b.share_names.size()!=b.shares.size()||b.shares.empty()){ why="payee mismatch"; return false; }
            int64_t mp=0,tr=0; split_reward(b.reward_micro,mp,tr);
            std::vector<int64_t> payouts;
            try{ payouts=split_by_shares(mp,b.shares); }catch(...){ why="bad shares"; return false; }
            if(payouts.size()!=b.share_names.size()){ why="payout mismatch"; return false; }
            for(size_t k=0;k<payouts.size();k++) bal[b.share_names[k]]+=payouts[k];
            bal["__treasury__"]+=tr;
            // embedded txs (opaque csv in p2p blocks; validate if present)
            if(!b.txs_csv.empty()){
                size_t p=0;
                while(p<=b.txs_csv.size()){
                    size_t semi=b.txs_csv.find(';',p);
                    std::string one=(semi==std::string::npos)?b.txs_csv.substr(p):b.txs_csv.substr(p,semi-p);
                    P2PTx t;
                    if(!p2p_parse_tx(one,t)){ why="bad embedded tx"; return false; }
                    std::string tw;
                    if(!validate_p2p_tx(t,bal,non,tw)){ why="invalid embedded tx: "+tw; return false; }
                    apply_p2p_tx(t,bal,non,b.miner);
                    if(semi==std::string::npos) break;
                    p=semi+1;
                }
            }
        }
        if(out_bal) *out_bal=bal;
        if(out_non) *out_non=non;
        return true;
    }
    void adopt_branch(const std::vector<Block>& cand){
        std::map<std::string,int64_t> bal; std::map<std::string,uint64_t> non;
        std::string why;
        if(!validate_branch(cand, why, &bal, &non)) return; // caller checked; never adopt unverified
        blocks=cand; balances=bal; tx_nonces=non;
        issued=0; for(size_t i=1;i<blocks.size();i++) issued+=blocks[i].reward_micro;
        checkpoints.clear(); checkpoints[0]=blocks[0].hash;
        for(size_t i=1;i<blocks.size();i++) if(blocks[i].height%1000==0) checkpoints[blocks[i].height]=blocks[i].hash;
        difficulty=blocks.back().difficulty;
        // mempool: drop txs already included in the adopted chain
        std::vector<P2PTx> keep;
        for(auto& t: mempool){
            uint64_t expect=0; auto it=tx_nonces.find(t.from); if(it!=tx_nonces.end()) expect=it->second;
            bool still_valid = (t.nonce>=expect);
            // stricter: re-validate against adopted state sequentially below via submit order
            if(still_valid) keep.push_back(t);
        }
        mempool.clear();
        for(auto& t: keep){ std::string w2; submit_tx(t,w2); }
    }
    // Accept one received block. Fast path: extends local tip. Fork path: the block's
    // prev_hash matches an ancestor; we buffer nothing -- the sender re-sends the whole
    // branch (sync protocol below), and receive_branch() decides by cumulative work.
    bool accept_block(const Block& b, std::string& why){
        if(b.height != (int64_t)blocks.size()){ why="height gap (use receive_branch for forks)"; return false; }
        if(b.prev_hash != blocks.back().hash){ why="prev mismatch (fork)"; return false; }
        if(b.hash != block_hash_of(b)){ why="hash mismatch"; return false; }
        if(b.reward_micro != reward_micro_at_height(b.height)){ why="reward mismatch"; return false; }
        if(!meets_difficulty_p2p(b.hash,b.difficulty)){ why="PoW target not met"; return false; }
        if(blocks.size()>=2){
            std::vector<Block> cand=blocks; cand.push_back(b);
            double want=expected_difficulty_p2p(cand,cand.size()-1);
            double tol=want*1e-9+1e-12;
            if(std::fabs(b.difficulty-want)>tol){ why="difficulty schedule mismatch"; return false; }
        }
        int64_t mp=0,tr=0; split_reward(b.reward_micro,mp,tr);
        std::vector<int64_t> payouts;
        try{ payouts = split_by_shares(mp, b.shares); }catch(...){ why="bad shares"; return false; }
        if(b.share_names.size()!=b.shares.size() || payouts.size()!=b.share_names.size()){ why="payee mismatch"; return false; }
        if(b.timestamp < blocks.back().timestamp){ why="timestamp backwards"; return false; }
        // embedded txs must validate against the post-reward state
        {
            std::map<std::string,int64_t> bal=balances; std::map<std::string,uint64_t> non=tx_nonces;
            for(size_t k=0;k<payouts.size();k++) bal[b.share_names[k]] += payouts[k];
            bal["__treasury__"] += tr;
            std::vector<P2PTx> txs;
            if(!b.txs_csv.empty()){
                size_t p=0;
                while(p<=b.txs_csv.size()){
                    size_t semi=b.txs_csv.find(';',p);
                    std::string one=(semi==std::string::npos)?b.txs_csv.substr(p):b.txs_csv.substr(p,semi-p);
                    P2PTx t; if(!p2p_parse_tx(one,t)){ why="bad embedded tx"; return false; }
                    std::string tw; if(!validate_p2p_tx(t,bal,non,tw)){ why="invalid embedded tx: "+tw; return false; }
                    txs.push_back(t);
                    apply_p2p_tx(t,bal,non,b.miner);
                    if(semi==std::string::npos) break;
                    p=semi+1;
                }
            }
            balances=bal; tx_nonces=non;
        }
        blocks.push_back(b);
        issued += b.reward_micro;
        if(b.height%1000==0) checkpoints[b.height]=b.hash;
        // drop included txs from mempool
        // (simple: keep only txs whose nonce is still >= expected after application)
        {
            std::vector<P2PTx> keep;
            for(auto& t: mempool){
                uint64_t expect=0; auto it=tx_nonces.find(t.from); if(it!=tx_nonces.end()) expect=it->second;
                if(t.nonce>=expect){
                    // also ensure not an exact duplicate of an included tx (same from+nonce+sig)
                    bool dup=false;
                    if(!b.txs_csv.empty()){
                        size_t p=0;
                        while(p<=b.txs_csv.size()){
                            size_t semi=b.txs_csv.find(';',p);
                            std::string one=(semi==std::string::npos)?b.txs_csv.substr(p):b.txs_csv.substr(p,semi-p);
                            P2PTx itx; if(p2p_parse_tx(one,itx) && itx.from==t.from && itx.nonce==t.nonce && itx.sig_hex==t.sig_hex) dup=true;
                            if(semi==std::string::npos) break;
                            p=semi+1;
                        }
                    }
                    if(!dup) keep.push_back(t);
                }
            }
            mempool=keep;
        }
        return true;
    }
    // Fork choice entry point: candidate is a full branch from genesis.
    // Adopt iff (a) it fully validates, (b) it agrees with every local checkpoint,
    // (c) reorg depth <=100, (d) strictly greater cumulative work than local chain.
    bool receive_branch(const std::vector<Block>& cand, std::string& why){
        std::map<std::string,int64_t> bal; std::map<std::string,uint64_t> non;
        if(!validate_branch(cand, why, &bal, &non)) return false;
        if(cand[0].hash!=blocks[0].hash){ why="different genesis"; return false; }
        // checkpoint guard: candidate must match every checkpoint at heights it covers over our fork
        // find fork height = last index where hashes agree
        int64_t fork_h=-1;
        size_t lim=std::min(cand.size(), blocks.size());
        for(size_t i=0;i<lim;i++){ if(cand[i].hash==blocks[i].hash) fork_h=(int64_t)i; else break; }
        for(auto& kv: checkpoints){
            int64_t h=kv.first;
            if(h<=fork_h && h<(int64_t)cand.size()){
                if(cand[size_t(h)].hash!=kv.second){ why="checkpoint rewritten"; return false; }
            }
        }
        int64_t depth = (int64_t)blocks.size()-1-fork_h;
        if(depth>100){ why="reorg too deep for instant adopt (need manual resync)"; return false; }
        double wlocal=branch_work_of(blocks), wcand=branch_work_of(cand);
        if(!(wcand>wlocal)){ why="insufficient work"; return false; }
        adopt_branch(cand);
        return true;
    }
    std::vector<std::string> validate() const {
        std::vector<std::string> e;
        std::map<std::string,int64_t> bal; std::map<std::string,uint64_t> non;
        std::string why;
        if(!validate_branch(blocks, why, &bal, &non)) e.push_back(why);
        else {
            if(bal!=balances) e.push_back("balance mismatch on replay");
            if(non!=tx_nonces) e.push_back("nonce mismatch on replay");
        }
        for(auto& kv: checkpoints){
            int64_t h=kv.first;
            if(h>=0 && h<(int64_t)blocks.size() && blocks[size_t(h)].hash!=kv.second) e.push_back("checkpoint rewritten");
        }
        return e;
    }
    // persist_path empty (default) = no per-unit save (test harnesses). Production
    // startup sets it so every mined unit hits disk atomically before the next grind.
    std::string persist_path;
    void mine_local(int n, const std::string& miner_name){
        std::vector<int64_t> shares = {100};
        // Single share slot (100%) to the configured BIP39 payout address when
        // set (real wallet), otherwise the miner name. No fictional peer split:
        // a solo node earns the full 95 AER miner pool per unit it mines.
        std::vector<std::string> share_names = { (!payout_address.empty()?payout_address:miner_name) };
        std::uniform_real_distribution<double> U(0.0,1.0);
        for(int i=0;i<n;i++){
            int64_t height=(int64_t)blocks.size();
            Block b; b.height=height; b.prev_hash=blocks.back().hash; b.miner=miner_name;
            b.shares=shares; b.share_names=share_names; b.difficulty=difficulty;
            b.reward_micro=reward_micro_at_height(height);
            b.timestamp=now_unix();
            // include mempool txs (canonical csv; block hash binds them)
            {
                std::string csv;
                for(size_t k=0;k<mempool.size();k++){ if(k) csv+=";"; csv+=p2p_tx_canonical(mempool[k]); }
                b.txs_csv=csv;
            }
            // REAL grind: hash with increasing nonce until difficulty target met; measure wall time.
            b.nonce=0;
            {
                auto t0 = std::chrono::steady_clock::now();
                uint64_t tries = 0;
                while(true){
                    b.hash = block_hash_of(b);
                    tries++;
                    double bits_needed = std::log2(std::max(difficulty,1.0));
                    int full_bytes = int(bits_needed)/8;
                    int rem_bits = int(bits_needed) % 8;
                    bool ok=true;
                    for(int i=0;i<full_bytes;i++) if(!(b.hash[2*i]=='0'&&b.hash[2*i+1]=='0')) ok=false;
                    if(ok && rem_bits>0){
                        char c = b.hash[full_bytes*2];
                        int nib = (c>='0'&&c<='9') ? c-'0' : (c-'a'+10);
                        if(nib > ((1 << (4 - rem_bits)) - 1)) ok=false;
                    }
                    if(ok) break;
                    b.nonce++;
                }
                auto t1 = std::chrono::steady_clock::now();
                double secs = std::chrono::duration<double>(t1-t0).count();
                b.delta_seconds = secs>0?secs:0.001;
                b.hashrate_hs = secs>0 ? double(tries)/secs : 0.0;
            }
            int64_t mp=0,tr=0; split_reward(b.reward_micro,mp,tr);
            auto payouts=split_by_shares(mp,shares);
            for(size_t k=0;k<share_names.size();k++) balances[share_names[k]]+=payouts[k];
            balances["__treasury__"]+=tr;
            issued+=b.reward_micro;
            // apply included txs (fees pay winning miner = miner_name label / payout slot0 payee)
            for(auto& t: mempool) apply_p2p_tx(t, balances, tx_nonces, share_names[0]);
            mempool.clear();
            blocks.push_back(b);
            if(height%1000==0) checkpoints[height]=b.hash;
            if((int64_t)blocks.size()%2016==0){
                size_t e=blocks.size();
                double span=double(blocks[e-1].timestamp - blocks[e-1-RETARGET_BLOCKS].timestamp);
                if(!(span>0)) span=1.0;
                difficulty=bootstrap_retarget(difficulty,span);
            }
            // Durable before the next grind: kill/crash loses at most the unit
            // currently being ground, never units already mined.
            if(!persist_path.empty()) save_chain(persist_path);
        }
    }
    std::string tip_hash() const { return blocks.back().hash; }
    int64_t tip_height() const { return blocks.back().height; }
};

static bool send_line(SOCKET s, const std::string& line){
    std::string framed = line + "\n";
    int sent=0; const char* p=framed.data(); int left=(int)framed.size();
    while(left>0){ int n=send(s,p,left,0); if(n<=0) return false; sent+=n; p+=n; left-=n; }
    return true;
}
static bool recv_line(SOCKET s, std::string& out){
    out.clear(); char c;
    while(true){ int n=recv(s,&c,1,0); if(n<=0) return false; if(c=='\n') break; out+=c; if(out.size()>65536) return false; }
    return true;
}

// Parse one BLOCK frame body into a Block (shared by serve loop + dial sync).
static bool parse_block_frame(const std::string& bl, Block& nb){
    int64_t hh=0,rew=0,ts=0; std::string pv,hv,mn,txs; uint64_t nn=0; std::vector<int64_t> sh; std::vector<std::string> sn; double df=0,de=0;
    if(!p2p::parse_block_msg(bl,hh,pv,hv,mn,nn,sh,df,de,rew,sn,ts,txs)) return false;
    nb.height=hh; nb.prev_hash=pv; nb.hash=hv; nb.miner=mn; nb.nonce=nn; nb.shares=sh; nb.share_names=sn;
    nb.difficulty=df; nb.delta_seconds=de; nb.reward_micro=rew; nb.timestamp=ts; nb.txs_csv=txs;
    return true;
}
// ---- node identity (signed handshake) ----
// Each node owns an Ed25519 identity keypair in node_key_<id>.txt (64 hex chars
// of seed; SECRET -- never printed, never sent). Inbound peers prove possession
// of the private key by signing a fresh random challenge; we verify against the
// public key claimed in their first frame. Dial-out uses the same proof.
// Anonymous/foreign peers may still sync blocks (blocks are self-validating),
// but management frames never happen without a valid identity proof. The
// identity is bound to the node id + listening port so a stolen key file is
// visible immediately (same key on two ids would show in HELLO logs).
struct NodeIdentity {
    unsigned char seed[32] = {0};
    unsigned char pk[32] = {0};
    unsigned char sk[64] = {0};
    std::string id;
    std::string path;
    bool loaded = false;
    bool load_or_create(const std::string& nid){
        id = nid; path = "node_key_"+nid+".txt";
        std::ifstream in(path);
        if(in){
            std::string hex; std::getline(in, hex);
            while(!hex.empty() && (hex.back()=='\n'||hex.back()=='\r'||hex.back()==' ')) hex.pop_back();
            if(hex.size()==64){
                auto hv=[](char c)->int{ if(c>='0'&&c<='9') return c-'0'; if(c>='a'&&c<='f') return c-'a'+10; if(c>='A'&&c<='F') return c-'A'+10; return -1; };
                bool ok=true;
                for(int i=0;i<32;i++){ int a=hv(hex[2*i]), b=hv(hex[2*i+1]); if(a<0||b<0){ ok=false; break; } seed[i]=(unsigned char)((a<<4)|b); }
                if(ok){ ed::keypair_from_seed(pk, sk, seed); loaded=true; return true; }
            }
            std::cout << "[" << nid << "] WARNING: node key file malformed -- regenerating identity (old id lost)" << std::endl;
        }
        ed::secure_random_bytes(seed, 32);
        ed::keypair_from_seed(pk, sk, seed);
        std::ofstream out(path);
        const char* hx="0123456789abcdef";
        for(int i=0;i<32;i++){ out << hx[seed[i]>>4] << hx[seed[i]&15]; }
        out << std::endl; out.close();
        loaded = true;
        std::cout << "[" << nid << "] new node identity created in " << path << " (KEEP SECRET -- this is the node's key)" << std::endl;
        return true;
    }
    std::string pk_hex() const {
        const char* hx="0123456789abcdef"; std::string s; s.reserve(64);
        for(int i=0;i<32;i++){ s.push_back(hx[pk[i]>>4]); s.push_back(hx[pk[i]&15]); }
        return s;
    }
};
static NodeIdentity g_identity;
static bool decode_hex_any(const std::string& h, unsigned char* out, size_t n){
    if(h.size()!=2*n) return false;
    auto hv=[](char c)->int{ if(c>='0'&&c<='9') return c-'0'; if(c>='a'&&c<='f') return c-'a'+10; if(c>='A'&&c<='F') return c-'A'+10; return -1; };
    for(size_t i=0;i<n;i++){ int a=hv(h[2*i]), b=hv(h[2*i+1]); if(a<0||b<0) return false; out[i]=(unsigned char)((a<<4)|b); }
    return true;
}
static std::string to_hex_str(const unsigned char* p, size_t n){
    const char* hx="0123456789abcdef"; std::string s; s.reserve(2*n);
    for(size_t i=0;i<n;i++){ s.push_back(hx[p[i]>>4]); s.push_back(hx[p[i]&15]); }
    return s;
}
// Handshake (both directions on every connection):
//   server -> "HELLO <id> <h> <hash> <pkhex>"
//   client -> "AUTH <id> <pkhex> <sig128>"  signs "AER-AUTH1|<serverpk>|<clientpk>|<serverid>|<serverport>"
//   server verifies; bad/missing AUTH -> log + close BEFORE any BLOCK/BRANCH.
//   server -> "AUTHOK <sig128>"             signs "AER-AUTH1-OK|<clientpk>|<serverpk>|<clientid>|<serverport>"
//   client verifies before trusting sync data from this connection.
// Bound into both signatures: both public keys + ids + port, so a captured
// AUTH cannot be replayed to a different server or re-targeted by a MITM.
static std::string g_listen_port;
static std::vector<std::string> split_spaces(const std::string& line){
    std::vector<std::string> f; size_t p=0;
    while(p<=line.size()){ size_t sp=line.find(' ',p); if(sp==std::string::npos){ f.push_back(line.substr(p)); break; } f.push_back(line.substr(p,sp-p)); p=sp+1; }
    return f;
}
static bool auth_verify_client(const std::string& line, std::string& peer_id, std::string& peer_pkhex){
    std::vector<std::string> f = split_spaces(line);
    if(f.size()!=4 || f[0]!="AUTH") return false;
    peer_id=f[1]; peer_pkhex=f[2];
    unsigned char pk[32], sig[64];
    if(!decode_hex_any(peer_pkhex, pk, 32) || !decode_hex_any(f[3], sig, 64)) return false;
    std::string msg = "AER-AUTH1|" + g_identity.pk_hex() + "|" + peer_pkhex + "|" + g_identity.id + "|" + g_listen_port;
    return ed::verify_sig(sig, (const unsigned char*)msg.data(), msg.size(), pk);
}
static std::string auth_make_client_frame(const std::string& server_pkhex, const std::string& server_id, const std::string& server_port){
    if(!g_identity.loaded) return std::string();
    std::string msg = "AER-AUTH1|" + server_pkhex + "|" + g_identity.pk_hex() + "|" + server_id + "|" + server_port;
    unsigned char sig[64];
    ed::sign(sig, (const unsigned char*)msg.data(), msg.size(), g_identity.sk);
    return "AUTH " + g_identity.id + " " + g_identity.pk_hex() + " " + to_hex_str(sig,64);
}
static std::string auth_make_server_reply(const std::string& client_pkhex){
    if(!g_identity.loaded) return std::string();
    // must match auth_verify_server_reply exactly: OK|<clientpk>|<serverpk>|<clientid>|<serverport>
    // client id is not known here, so bind OUR id instead and verify checks that.
    std::string msg = "AER-AUTH1-OK|" + client_pkhex + "|" + g_identity.pk_hex() + "|" + g_identity.id + "|" + g_listen_port;
    unsigned char sig[64];
    ed::sign(sig, (const unsigned char*)msg.data(), msg.size(), g_identity.sk);
    return "AUTHOK " + to_hex_str(sig,64);
}
static bool auth_verify_server_reply(const std::string& line, const std::string& server_pkhex, const std::string& server_id, const std::string& server_port){
    std::vector<std::string> f = split_spaces(line);
    if(f.size()!=2 || f[0]!="AUTHOK") return false;
    unsigned char pk[32], sig[64];
    if(!decode_hex_any(server_pkhex, pk, 32) || !decode_hex_any(f[1], sig, 64)) return false;
    if(!g_identity.loaded) return false;
    // server signs: OK|<clientpk>|<serverpk>|<serverid>|<serverport> (its own id)
    std::string msg = "AER-AUTH1-OK|" + g_identity.pk_hex() + "|" + server_pkhex + "|" + server_id + "|" + server_port;
    return ed::verify_sig(sig, (const unsigned char*)msg.data(), msg.size(), pk);
}
static std::string block_frame_of(const Block& b){
    return "BLOCK " + p2p::serialize_block(b.height,b.prev_hash,b.hash,b.miner,b.nonce,b.shares,b.difficulty,b.delta_seconds,b.reward_micro,b.share_names,b.timestamp,b.txs_csv);
}
// server thread: accept peers, reply HELLO, ingest BLOCK*/BRANCH/TX frames.
//   BLOCK  : tip extension (validated, then appended)
//   BRANCH <n> followed by n BLOCK frames (genesis..tip): fork-choice via receive_branch
//   TX <canonical>: mempool gossip (validated against local state)
// On connect we also push our mempool txs so peers learn pending transfers.
struct ServeArgs { SOCKET ls; Node* node; std::vector<SOCKET>* peers; std::mutex* mtx; };
// Anti-exhaustion bounds for inbound peers: max concurrent connections served
// inline (extra attempts are accepted+closed politely), per-connection frame
// budget and a hard receive timeout so a silent/slow peer cannot wedge the node.
static const size_t MAX_INBOUND = 16;
static const int MAX_FRAMES_PER_CONN = 200000;
struct ConnArgs { SOCKET c; Node* node; std::mutex* mtx; std::vector<SOCKET>* peers; };
static void serve_conn(ConnArgs* ca){
        { std::lock_guard<std::mutex> lk(*ca->mtx);
          std::cout << "[" << ca->node->id << "] inbound peer connected, requesting AUTH" << std::endl; }
        std::string hello = "HELLO " + ca->node->id + " " + std::to_string(ca->node->tip_height()) + " " + ca->node->tip_hash() + " " + g_identity.pk_hex();
        send_line(ca->c, hello);
        DWORD tv=8000; setsockopt(ca->c,SOL_SOCKET,SO_RCVTIMEO,(char*)&tv,sizeof(tv));
        // Mandatory signed handshake BEFORE any BLOCK/BRANCH/TX is accepted.
        // First frame from the dialer must be a valid AUTH; anything else
        // (including a legacy no-auth peer that starts pushing blocks) is
        // logged and the connection closed immediately.
        {
            std::string first;
            if(!recv_line(ca->c, first)){
                { std::lock_guard<std::mutex> lk(*ca->mtx); if(ca->peers){ for(size_t k=0;k<ca->peers->size();k++){ if((*ca->peers)[k]==ca->c){ ca->peers->erase(ca->peers->begin()+(long)k); break; } } } }
                closesocket(ca->c); delete ca; return;
            }
            std::string peer_id, peer_pkhex;
            if(!auth_verify_client(first, peer_id, peer_pkhex)){
                { std::lock_guard<std::mutex> lk(*ca->mtx); std::cout << "[" << ca->node->id << "] REJECTED unauthenticated peer (bad/no AUTH) -- closing" << std::endl; }
                { std::lock_guard<std::mutex> lk(*ca->mtx); if(ca->peers){ for(size_t k=0;k<ca->peers->size();k++){ if((*ca->peers)[k]==ca->c){ ca->peers->erase(ca->peers->begin()+(long)k); break; } } } }
                closesocket(ca->c); delete ca; return;
            }
            { std::lock_guard<std::mutex> lk(*ca->mtx); std::cout << "[" << ca->node->id << "] peer AUTH OK: " << peer_id << " pk=" << peer_pkhex.substr(0,12) << "..." << std::endl; }
            send_line(ca->c, auth_make_server_reply(peer_pkhex));
        }
        int got=0; int frames=0;
        while(true){
            if(++frames>MAX_FRAMES_PER_CONN){ std::cout << "[" << ca->node->id << "] peer exceeded frame budget -- closing" << std::endl; break; }
            std::string bl;
            if(!recv_line(ca->c,bl)) break;
            if(bl.rfind("BLOCK ",0)==0){
                Block nb;
                if(!parse_block_frame(bl,nb)) continue;
                std::string why; bool ok=false;
                { std::lock_guard<std::mutex> lk(*ca->mtx); ok = ca->node->accept_block(nb,why); }
                if(ok) got++;
                else if(why.find("fork")!=std::string::npos || why.find("height gap")!=std::string::npos){
                    // peer is on a different branch: ask for its full branch
                    send_line(ca->c, "BRANCH-REQ");
                }
            } else if(bl.rfind("BRANCH ",0)==0){
                int n=0; try{ n=std::stoi(bl.substr(7)); }catch(...){ n=0; }
                std::vector<Block> cand;
                bool complete=true;
                for(int i=0;i<n;i++){
                    std::string fl;
                    if(!recv_line(ca->c,fl)){ complete=false; break; }
                    Block nb;
                    if(!parse_block_frame(fl,nb)){ complete=false; break; }
                    cand.push_back(nb);
                }
                if(complete && !cand.empty()){
                    std::string why; bool ok=false;
                    { std::lock_guard<std::mutex> lk(*ca->mtx); ok = ca->node->receive_branch(cand,why); }
                    std::cout << "[" << ca->node->id << "] branch received (" << cand.size() << " blocks): "
                              << (ok?"ADOPTED (more work)":"kept local") << " -- " << why << std::endl;
                    if(ok) got += (int)cand.size();
                }
            } else if(bl=="BRANCH-REQ"){
                // send our full branch (genesis..tip) as a BRANCH frame
                std::lock_guard<std::mutex> lk(*ca->mtx);
                send_line(ca->c, "BRANCH " + std::to_string(ca->node->blocks.size()));
                for(auto& b: ca->node->blocks) send_line(ca->c, block_frame_of(b));
            } else if(bl.rfind("TX ",0)==0){
                P2PTx t;
                if(p2p_parse_tx(bl.substr(3), t)){
                    std::string why; bool ok=false;
                    { std::lock_guard<std::mutex> lk(*ca->mtx); ok = ca->node->submit_tx(t,why); }
                    if(ok) std::cout << "[" << ca->node->id << "] mempool +tx from peer (nonce " << t.nonce << ")" << std::endl;
                }
            }
        }
        std::cout << "[" << ca->node->id << "] sync-in: accepted " << got << " blocks, tip=" << ca->node->tip_height() << std::endl;
        { std::lock_guard<std::mutex> lk(*ca->mtx);
          if(ca->peers){ for(size_t k=0;k<ca->peers->size();k++){ if((*ca->peers)[k]==ca->c){ ca->peers->erase(ca->peers->begin()+(long)k); break; } } } }
        closesocket(ca->c);
        delete ca;
}
static void serve_loop(ServeArgs* a){
    while(true){
        SOCKET c = accept(a->ls,nullptr,nullptr);
        if(c==INVALID_SOCKET) break;
        // bound concurrent inbound handlers
        size_t cur=0; { std::lock_guard<std::mutex> lk(*a->mtx); cur=a->peers->size(); }
        if(cur>=MAX_INBOUND){
            std::string hello = "HELLO FULL";
            send_line(c, hello);
            closesocket(c);
            continue;
        }
        {
            std::lock_guard<std::mutex> lk(*a->mtx);
            a->peers->push_back(c);
        }
        ConnArgs* ca = new ConnArgs(); ca->c=c; ca->node=a->node; ca->mtx=a->mtx; ca->peers=a->peers;
        std::thread(serve_conn, ca).detach();
    }
}

int main(int argc, char** argv){
    std::string myport = argc>1?argv[1]:"27180";
    std::string peers_str = argc>2?argv[2]:"";
    std::string nid = argc>3?argv[3]:"A";
    int mine_n = argc>4?std::atoi(argv[4]):200;
    int serve_seconds = argc>5?std::atoi(argv[5]):0; // 0 = serve forever until killed (Ctrl+C); >0 = auto-exit after N sec (test harness)

    WSADATA wsa; if(WSAStartup(MAKEWORD(2,2),&wsa)!=0){ std::cout<<"WSA fail\n"; return 1; }

    g_listen_port = myport;
    g_identity.load_or_create(nid);
    std::cout << "[" << nid << "] node identity pk=" << g_identity.pk_hex().substr(0,16) << "... (key file " << g_identity.path << ")" << std::endl;

    Node node(nid, nid=="A"?42:1337);
    // BIP39 payout wallet: if miner_mnemonic.txt exists, mined rewards pay that real
    // address (share slot 0). No file -> the node id label (node-A/node-B).
    {
        std::ifstream in("miner_mnemonic.txt");
        if(in){
            std::ostringstream ss; ss << in.rdbuf(); std::string mn=ss.str();
            while(!mn.empty()&&(mn.back()=='\n'||mn.back()=='\r'||mn.back()==' ')) mn.pop_back();
            unsigned char ent[32];
            if(bip39_mnemonic_to_entropy(mn, ent)){
                auto seed64=bip39_mnemonic_to_seed(mn,"");
                Wallet wp=Wallet::from_seed(seed64.data());
                node.payout_address=wp.address;
                std::cout << "[" << nid << "] BIP39 payout wallet: " << wp.address << std::endl;
            } else {
                std::cout << "[" << nid << "] WARNING: miner_mnemonic.txt invalid -- mining to lab names" << std::endl;
            }
        }
    }
    // Reload persisted chain on startup if present (previous sessions continue).
    {
        std::string why;
        std::string store = "aurelia_chain_p2p_"+nid+".txt";
        if(node.load_chain(store, why)){
            std::cout << "[" << nid << "] loaded persisted chain height=" << node.tip_height() << " tip=" << node.tip_hash().substr(0,12) << std::endl;
        } else {
            std::cout << "[" << nid << "] no valid persisted chain (" << why << ") -- genesis start" << std::endl;
        }
    }

    // listen
    SOCKET ls = socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    sockaddr_in addr{}; addr.sin_family=AF_INET; addr.sin_addr.s_addr=htonl(INADDR_ANY);
    addr.sin_port=htons((u_short)std::atoi(myport.c_str()));
    if(bind(ls,(sockaddr*)&addr,sizeof(addr))!=0){ std::cout<<"bind fail port "<<myport<<"\n"; return 1; }
    listen(ls,16);
    std::vector<SOCKET> peers; std::mutex mtx;
    ServeArgs sargs; sargs.ls=ls; sargs.node=&node; sargs.peers=&peers; sargs.mtx=&mtx;
    std::thread srv(serve_loop, &sargs);
    srv.detach();
    node.persist_path = "aurelia_chain_p2p_"+nid+".txt"; // per-unit durable save while mining
    node.mine_local(mine_n, node.payout_address.empty() ? (nid=="A"?"node-A":"node-B") : node.payout_address);
    std::cout << "[" << nid << "] listening :" << myport << " tip=" << node.tip_height() << " hash=" << node.tip_hash().substr(0,12) << std::endl;

    // dial peers, exchange. Reconnect with backoff: a peer that is not up yet
    // (started later, or temporarily down) is retried until it answers or we give
    // up after ~30s. Bounded so test harnesses still terminate; set serve_seconds=0
    // nodes keep re-dialing via the serve loop accept path regardless.
    std::vector<std::string> peer_list;
    { size_t p=0; while(p<peers_str.size()){ size_t c=peers_str.find(',',p); if(c==std::string::npos){ peer_list.push_back(peers_str.substr(p)); break; } peer_list.push_back(peers_str.substr(p,c-p)); p=c+1; } }
    for(auto& ps: peer_list){
        if(ps.empty()) continue;
        size_t colon=ps.find(':'); std::string host=ps.substr(0,colon); std::string port=ps.substr(colon+1);
        SOCKET s=INVALID_SOCKET;
        for(int attempt=0; attempt<10; attempt++){
            s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
            sockaddr_in pa{}; pa.sin_family=AF_INET; pa.sin_port=htons((u_short)std::atoi(port.c_str()));
            inet_pton(AF_INET,host.c_str(),&pa.sin_addr);
            if(connect(s,(sockaddr*)&pa,sizeof(pa))==0) break;
            closesocket(s); s=INVALID_SOCKET;
            if(attempt==0) std::cout<<"["<<nid<<"] dial "<<ps<<" pending (peer not up yet, retrying...)\n";
            std::this_thread::sleep_for(std::chrono::milliseconds(500*(attempt+1)));
        }
        if(s==INVALID_SOCKET){ std::cout<<"["<<nid<<"] dial "<<ps<<" fail after retries\n"; continue; }
        std::string line;
        if(recv_line(s,line)) std::cout << "[" << nid << "] peer hello: " << line << std::endl;
        // Mutual signed handshake BEFORE sending any blocks/txs on this socket.
        {
            std::vector<std::string> hf = split_spaces(line);
            // HELLO <id> <height> <tiphash> <pkhex> -> pk is field 4 (index 4)
            std::string spk = hf.size()>=5 ? hf[4] : std::string();
            std::string sid = hf.size()>=2 ? hf[1] : std::string();
            std::string sport = port;
            bool aok = false;
            if(!spk.empty()){
                std::string af = auth_make_client_frame(spk, sid, sport);
                if(!af.empty() && send_line(s, af)){
                    std::string reply;
                    if(recv_line(s, reply)) aok = auth_verify_server_reply(reply, spk, sid, sport);
                }
            }
            if(!aok){
                std::cout << "[" << nid << "] handshake FAILED with " << ps << " -- refusing to sync on this connection" << std::endl;
                closesocket(s);
                continue;
            }
            std::cout << "[" << nid << "] mutual AUTH OK with " << ps << " (" << sid << ")" << std::endl;
        }
        // Parse peer height from HELLO first: if peer is BEHIND us, it needs our branch;
        // if peer is AHEAD, request its branch immediately instead of pushing blocks
        // it will reject as forks. Either way the receiver validates everything.
        int64_t peer_h=-1;
        { std::vector<std::string> hp; size_t pp=0; while(pp<=line.size()){ size_t sp=line.find(' ',pp); if(sp==std::string::npos){ hp.push_back(line.substr(pp)); break; } hp.push_back(line.substr(pp,sp-pp)); pp=sp+1; } if(hp.size()>=3){ try{ peer_h=std::stoll(hp[2]); }catch(...){} } }
        if(peer_h >= 0 && peer_h < node.tip_height()){
            // peer is BEHIND us: push our full branch so it can fork-choice adopt it
            std::cout << "[" << nid << "] peer behind (h=" << peer_h << " < ours " << node.tip_height() << ") -- pushing branch" << std::endl;
            send_line(s, "BRANCH " + std::to_string(node.blocks.size()));
            for(auto& b: node.blocks) send_line(s, block_frame_of(b));
        } else if(peer_h >= 0 && peer_h > node.tip_height()){
            // peer is AHEAD of us: request its branch (we will validate + fork-choice)
            std::cout << "[" << nid << "] peer ahead (h=" << peer_h << ") -- requesting branch" << std::endl;
            send_line(s, "BRANCH-REQ");
        } else {
            // equal height or unknown: push tip extension blocks as before
            for(size_t i=1;i<node.blocks.size();i++) send_line(s, block_frame_of(node.blocks[i]));
        }
        // gossip pending mempool txs
        for(auto& t: node.mempool) send_line(s, "TX " + p2p_tx_canonical(t));
        // receive peer frames: BLOCK extensions, BRANCH (full fork candidate), TX gossip.
        // Peer answers our BLOCK pushes on ITS serve socket; here the peer, as dialer in
        // its own right, pushes on a connection it opens to us -- so on THIS socket we
        // mainly drain anything queued and handle BRANCH replies to our BRANCH-REQ below.
        DWORD tv=3000; setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,(char*)&tv,sizeof(tv));
        int accepted=0;
        while(true){
            std::string bl;
            if(!recv_line(s,bl)) break;
            if(bl.rfind("BLOCK ",0)==0){
                Block nb;
                if(parse_block_frame(bl,nb)){
                    std::string why;
                    if(node.accept_block(nb,why)) accepted++;
                    else if(why.find("fork")!=std::string::npos||why.find("height gap")!=std::string::npos) send_line(s,"BRANCH-REQ");
                }
            } else if(bl.rfind("BRANCH ",0)==0){
                int n=0; try{ n=std::stoi(bl.substr(7)); }catch(...){ n=0; }
                std::vector<Block> cand; bool complete=true;
                for(int i=0;i<n;i++){
                    std::string fl; if(!recv_line(s,fl)){ complete=false; break; }
                    Block nb; if(!parse_block_frame(fl,nb)){ complete=false; break; }
                    cand.push_back(nb);
                }
                if(complete && !cand.empty()){
                    std::string why;
                    if(node.receive_branch(cand,why)){ accepted+=(int)cand.size(); std::cout << "[" << nid << "] adopted peer branch (" << cand.size() << " blocks)" << std::endl; }
                }
            } else if(bl.rfind("TX ",0)==0){
                P2PTx t;
                if(p2p_parse_tx(bl.substr(3),t)){ std::string why; node.submit_tx(t,why); }
            }
        }
        // If peer is ahead (its HELLO tip height > ours), request its branch explicitly.
        // (HELLO parse: "HELLO <id> <height> <hash>")
        {
            std::vector<std::string> hp; size_t pp=0;
            while(pp<=line.size()){ size_t sp=line.find(' ',pp); if(sp==std::string::npos){ hp.push_back(line.substr(pp)); break; } hp.push_back(line.substr(pp,sp-pp)); pp=sp+1; }
            int64_t peer_h=0;
            if(hp.size()>=3){ try{ peer_h=std::stoll(hp[2]); }catch(...){ peer_h=0; } }
            if(peer_h > node.tip_height()){
                std::cout << "[" << nid << "] peer ahead (h=" << peer_h << ") -- requesting branch" << std::endl;
                // NOTE: peer serves BRANCH-REQ on the accept socket it holds for us;
                // the full branch arrives via our serve_loop when peer dials back.
                // To also cover same-socket replies, send the request here too:
                send_line(s, "BRANCH-REQ");
                DWORD tv2=8000; setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,(char*)&tv2,sizeof(tv2));
                while(true){
                    std::string bl; if(!recv_line(s,bl)) break;
                    if(bl.rfind("BRANCH ",0)==0){
                        int n=0; try{ n=std::stoi(bl.substr(7)); }catch(...){ n=0; }
                        std::vector<Block> cand; bool complete=true;
                        for(int i=0;i<n;i++){
                            std::string fl; if(!recv_line(s,fl)){ complete=false; break; }
                            Block nb; if(!parse_block_frame(fl,nb)){ complete=false; break; }
                            cand.push_back(nb);
                        }
                        if(complete && !cand.empty()){
                            std::string why;
                            if(node.receive_branch(cand,why)){ accepted+=(int)cand.size(); std::cout << "[" << nid << "] adopted requested branch (" << cand.size() << " blocks)" << std::endl; }
                        }
                        break;
                    }
                }
            }
        }
        std::cout << "[" << nid << "] sync with " << ps << ": accepted " << accepted << " blocks, tip=" << node.tip_height() << std::endl;
        closesocket(s);
    }
    // Stay alive serving peers. serve_seconds==0: forever, until the process is killed
    // (a real node never self-exits). serve_seconds>0: bounded window for the test harness,
    // then fall through to the FINAL report and exit.
    if(serve_seconds<=0){
        // Long-lived node: persist every 5s and re-sync with peers every 20s
        // (short dial: HELLO + our tip extension + branch request if peer is ahead).
        int tick=0;
        while(true){
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            tick++;
            if(tick%10==0) node.save_chain("aurelia_chain_p2p_"+nid+".txt");
            if(tick%40==0){
                for(auto& ps: peer_list){
                    if(ps.empty()) continue;
                    size_t colon=ps.find(':'); std::string host=ps.substr(0,colon); std::string port=ps.substr(colon+1);
                    SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
                    sockaddr_in pa{}; pa.sin_family=AF_INET; pa.sin_port=htons((u_short)std::atoi(port.c_str()));
                    inet_pton(AF_INET,host.c_str(),&pa.sin_addr);
                    if(connect(s,(sockaddr*)&pa,sizeof(pa))!=0){ closesocket(s); continue; }
                    std::string hl; recv_line(s,hl);
                    // mutual signed handshake before any frames on this socket
                    {
                        std::vector<std::string> hf = split_spaces(hl);
                        std::string spk = hf.size()>=5 ? hf[4] : std::string(); // HELLO id h hash pk
                        std::string sid = hf.size()>=2 ? hf[1] : std::string();
                        bool aok=false;
                        if(!spk.empty()){
                            std::string af = auth_make_client_frame(spk, sid, port);
                            if(!af.empty() && send_line(s, af)){
                                std::string reply; if(recv_line(s, reply)) aok = auth_verify_server_reply(reply, spk, sid, port);
                            }
                        }
                        if(!aok){ closesocket(s); continue; }
                    }
                    // parse peer height
                    int64_t peer_h=0; { std::vector<std::string> hp; size_t pp=0; while(pp<=hl.size()){ size_t sp=hl.find(' ',pp); if(sp==std::string::npos){ hp.push_back(hl.substr(pp)); break; } hp.push_back(hl.substr(pp,sp-pp)); pp=sp+1; } if(hp.size()>=3){ try{ peer_h=std::stoll(hp[2]); }catch(...){} } }
                    if(peer_h > node.tip_height()) send_line(s,"BRANCH-REQ");
                    else {
                        for(size_t i=1;i<node.blocks.size();i++) send_line(s, block_frame_of(node.blocks[i]));
                    }
                    for(auto& t: node.mempool) send_line(s, "TX " + p2p_tx_canonical(t));
                    DWORD tv=3000; setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,(char*)&tv,sizeof(tv));
                    while(true){
                        std::string bl; if(!recv_line(s,bl)) break;
                        if(bl.rfind("BLOCK ",0)==0){
                            Block nb; if(parse_block_frame(bl,nb)){ std::string wy; node.accept_block(nb,wy); }
                        } else if(bl.rfind("BRANCH ",0)==0){
                            int n=0; try{ n=std::stoi(bl.substr(7)); }catch(...){ n=0; }
                            std::vector<Block> cand; bool complete=true;
                            for(int i=0;i<n;i++){ std::string fl; if(!recv_line(s,fl)){ complete=false; break; } Block nb; if(!parse_block_frame(fl,nb)){ complete=false; break; } cand.push_back(nb); }
                            if(complete && !cand.empty()){ std::string wy; node.receive_branch(cand,wy); }
                            break;
                        } else if(bl.rfind("TX ",0)==0){
                            P2PTx t; if(p2p_parse_tx(bl.substr(3),t)){ std::string wy; node.submit_tx(t,wy); }
                        }
                    }
                    closesocket(s);
                }
                node.save_chain("aurelia_chain_p2p_"+nid+".txt");
            }
        }
    }
    for(int i=0;i<serve_seconds*2;i++) std::this_thread::sleep_for(std::chrono::milliseconds(500));
    node.save_chain("aurelia_chain_p2p_"+nid+".txt");
    auto errs = node.validate();
    std::cout << "[" << nid << "] FINAL height=" << node.tip_height()
              << " issued=" << node.issued/double(MICRO_PER_COIN)
              << " treasury=" << node.balances["__treasury__"]/double(MICRO_PER_COIN)
              << " validate_errors=" << errs.size()
              << " tip=" << node.tip_hash().substr(0,16) << "\n";
    closesocket(ls);
    WSACleanup();
    return errs.empty()?0:2;
}
