// AURELIA (AER) — independent chain node (lab build, C++).
// Stands alone: own genesis, own hash rules, own emission/difficulty.
// Depends on NO other network (no Ethereum, no Solana).
//   aurelia_node demo [n]        grind n real PoW units locally (AER-denominated report)
//   aurelia_node test            built-in assertions (nonzero exit on failure)
//   aurelia_node info            print public parameters
//   aurelia_node minehere [n]    real-grind mine n units paying YOUR BIP39 wallet:
//                                mnemonic in miner_mnemonic.txt (KEEP SECRET), chain in aurelia_chain.txt
//   aurelia_node nonce [addr]    next valid tx nonce for an address (needed by the web wallet)
//   aurelia_node sendraw <canon> submit an externally signed tx (web wallet) and mine it in
#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <random>
#include <cassert>
#include <cmath>
#include <cstdlib>
#include "consensus.h"
#include "sha256.h"
#include "wallet.h"
#include "bip39.h"
#include "hd_wallet.h"
#include "chain_store.h"
#include <chrono>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <sstream>

using namespace aurelia;

// Signed transfer embedded in a block (account model, like Ethereum):
// sender signs "AER-TX|from|to|amount|nonce" with Ed25519; pk hex is carried so
// any validator can verify without external state. Nonce = sender tx count.
struct Tx {
    std::string from;     // AER address
    std::string pk_hex;   // sender Ed25519 public key (64 hex)
    std::string to;       // AER address
    int64_t amount = 0;   // micro-AER (value delivered to recipient)
    int64_t fee = 0;      // micro-AER paid to the block miner (part of amount signed; deducted from sender on top)
    uint64_t nonce = 0;
    std::string sig_hex;  // 128 hex (64 bytes)
};

struct Block {
    int64_t height = 0;
    std::string prev_hash;
    std::string hash;
    std::string miner; // winning miner name (share slot index wi)
    uint64_t nonce = 0;
    std::vector<int64_t> shares;
    std::vector<std::string> share_names; // payee per share slot (persisted; needed to replay payouts exactly)
    double difficulty = 1.0;
    double delta_seconds = 0.0;
    double hashrate_hs = 0.0; // measured tries/sec for this block
    int64_t reward_micro = 0;
    int64_t timestamp = 0;    // unix seconds (genesis = 0, fixed)
    std::vector<Tx> txs;      // signed transfers included in this block
};

static std::string block_preimage(const std::string& prev, int64_t h, const std::string& miner,
                                  uint64_t nonce, const std::vector<int64_t>& shares) {
    std::string s = prev + "|" + std::to_string(h) + "|" + miner + "|" + std::to_string(nonce) + "|";
    for (size_t i = 0; i < shares.size(); ++i) { if (i) s += ","; s += std::to_string(shares[i]); }
    return s;
}
static std::string tx_canonical(const Tx& t){
    // '~' separator: fields can never contain '|' (addresses/hex are alnum), and the
    // store line itself is '|'-delimited, so tx fields must not use '|'.
    // v2 canonical form includes fee (signed bytes must cover the fee or it can be raised).
    return t.from+"~"+t.pk_hex+"~"+t.to+"~"+std::to_string(t.amount)+"~"+std::to_string(t.fee)+"~"+std::to_string(t.nonce)+"~"+t.sig_hex;
}
static std::vector<std::string> split_tx_fields(const std::string& s){
    std::vector<std::string> f; size_t pos=0;
    while(true){ size_t bar=s.find('~',pos); if(bar==std::string::npos){ f.push_back(s.substr(pos)); break; } f.push_back(s.substr(pos,bar-pos)); pos=bar+1; }
    return f;
}
static std::string block_hash_of(const Block& b) {
    std::string s = block_preimage(b.prev_hash, b.height, b.miner, b.nonce, b.shares) + "|" + std::to_string(b.timestamp) + "|";
    for(size_t i=0;i<b.txs.size();i++){ if(i) s+=";"; s+=tx_canonical(b.txs[i]); }
    return sha256_hex(s);
}
static bool decode_hex32(const std::string& h, unsigned char out[32]){
    if(h.size()!=64) return false;
    auto hv=[](char c)->int{ if(c>='0'&&c<='9') return c-'0'; if(c>='a'&&c<='f') return c-'a'+10; if(c>='A'&&c<='F') return c-'A'+10; return -1; };
    for(int i=0;i<32;i++){ int a=hv(h[size_t(2*i)]), b=hv(h[size_t(2*i+1)]); if(a<0||b<0) return false; out[i]=(unsigned char)((a<<4)|b); }
    return true;
}
static bool decode_hex64(const std::string& h, unsigned char out[64]){
    if(h.size()!=128) return false;
    auto hv=[](char c)->int{ if(c>='0'&&c<='9') return c-'0'; if(c>='a'&&c<='f') return c-'a'+10; if(c>='A'&&c<='F') return c-'A'+10; return -1; };
    for(int i=0;i<64;i++){ int a=hv(h[size_t(2*i)]), b=hv(h[size_t(2*i+1)]); if(a<0||b<0) return false; out[i]=(unsigned char)((a<<4)|b); }
    return true;
}
// Validate one embedded tx against a replay ledger (balances + nonces).
// Fee is signed, deducted from the sender on top of amount, paid to the miner.
static bool validate_tx(const Tx& t, const std::map<std::string,int64_t>& bal,
                        const std::map<std::string,uint64_t>& non, std::string& why){
    if(t.amount<=0){ why="tx amount<=0"; return false; }
    if(t.fee<0){ why="tx fee<0"; return false; }
    uint64_t expect=0; auto itn=non.find(t.from); if(itn!=non.end()) expect=itn->second;
    if(t.nonce!=expect){ why="tx nonce mismatch (replay/gap)"; return false; }
    unsigned char pk[32], sig[64];
    if(!decode_hex32(t.pk_hex,pk)||!decode_hex64(t.sig_hex,sig)){ why="tx bad hex"; return false; }
    if(!Wallet::verify_transfer(t.from, pk, t.to, t.amount, t.fee, t.nonce, sig)){ why="tx bad signature"; return false; }
    int64_t have=0; auto itb=bal.find(t.from); if(itb!=bal.end()) have=itb->second;
    if(have < t.amount + t.fee){ why="tx insufficient funds (amount+fee)"; return false; }
    return true;
}
static void apply_tx(const Tx& t, std::map<std::string,int64_t>& bal, std::map<std::string,uint64_t>& non, const std::string& fee_payee){
    bal[t.from] -= (t.amount + t.fee);
    bal[t.to]   += t.amount;
    if(t.fee>0) bal[fee_payee] += t.fee;
    non[t.from]=t.nonce+1;
}
// REAL PoW target check: hash (as 256-bit integer) must be <= target.
// difficulty 1.0 <=> target = 2^256-1 (any hash passes, genesis/bootstrap floor).
// difficulty D doubles the work: expected hashes per block ~ D.
static bool meets_difficulty(const std::string& hexhash, double difficulty) {
    if (difficulty <= 1.0) return true;
    // required leading zero BITS = log2(difficulty)
    double bits_needed = std::log2(difficulty);
    int full_bytes = int(bits_needed) / 8;
    int rem_bits = int(bits_needed) % 8;
    for (int i = 0; i < full_bytes; ++i) {
        if (!(hexhash[2*i]=='0' && hexhash[2*i+1]=='0')) return false;
    }
    if (rem_bits > 0) {
        int idx = full_bytes * 2;
        char c = hexhash[idx];
        int nib = (c>='0'&&c<='9') ? c-'0' : (c-'a'+10);
        int allowed_max = (1 << (4 - rem_bits)) - 1; // nibble must be < 2^(4-rem)
        if (nib > allowed_max) return false;
    }
    return true;
}
// Expected hashes per block at difficulty D is ~D. At D=1 any nonce works.
// Real mining = grind nonce (bumping extra-nonce in preimage via shares field is
// unnecessary here; nonce itself is hashed) until meets_difficulty passes.

struct Chain {
    std::vector<Block> blocks;
    std::map<std::string,int64_t> balances;
    double difficulty = 1.0;
    int64_t issued_micro = 0;
    std::map<int64_t,std::string> checkpoints;
    std::mt19937_64 rng;
    std::map<std::string,uint64_t> tx_nonces; // per-address next expected tx nonce (replay guard)
    std::vector<Tx> pending_txs;              // mempool (validated on arrival, applied on mine)
    // Canonical genesis: pinned hash. Any deviation (different miner string,
    // timestamp, shares) changes the hash and is rejected everywhere -- this is
    // what "our own genesis" means operationally: one genesis, verifiable by all.
    static const char* GENESIS_HASH;
    Chain(uint64_t seed=42): rng(seed) {
        Block g; g.height=0; g.prev_hash=std::string(64,'0'); g.miner="genesis"; g.nonce=0; g.reward_micro=0; g.timestamp=0;
        g.hash = block_hash_of(g);
        if(blocks.empty()){ /* genesis hash pinned below via GENESIS_HASH check in loaders */ }
        blocks.push_back(g);
        checkpoints[0]=g.hash;
    }
    static int64_t now_unix(){ return (int64_t)std::time(nullptr); }
    // Accept a signed tx into the mempool iff it validates against current state.
    bool submit_tx(const Tx& t, std::string& why){
        // nonce must account for already-pending txs from this sender
        std::map<std::string,uint64_t> non = tx_nonces;
        for(auto& p: pending_txs) if(p.from==t.from) non[t.from]=p.nonce+1;
        std::map<std::string,int64_t> bal = balances;
        for(auto& p: pending_txs){ if(bal.count(p.from)) bal[p.from]-=(p.amount+p.fee); bal[p.to]+=p.amount; }
        if(!validate_tx(t, bal, non, why)) return false;
        pending_txs.push_back(t);
        return true;
    }
    void mine(int n, const std::vector<std::pair<std::string,int64_t>>& miners, double hashrate_total=1.0){
        std::vector<std::string> names; std::vector<int64_t> shares;
        for (auto& m: miners){ names.push_back(m.first); shares.push_back(m.second); }
        int64_t tot=0; for(auto s: shares) tot+=s;
        std::uniform_real_distribution<double> U(0.0,1.0);
        for (int i=0;i<n;++i){
            int64_t height = int64_t(blocks.size());
            double r = U(rng)*double(tot); int64_t acc=0; size_t wi=0;
            for (size_t k=0;k<shares.size();++k){ acc+=shares[k]; if(r<acc){ wi=k; break; } }
            Block b; b.height=height; b.prev_hash=blocks.back().hash; b.miner=names[wi];
            b.shares=shares; b.share_names=names; b.difficulty=difficulty;
            b.reward_micro = reward_micro_at_height(height);
            b.timestamp = now_unix();
            b.nonce=0;
            // include all pending mempool txs (re-validate: state may have moved is impossible
            // within a single mine() call, they were validated on submit against live state)
            b.txs = pending_txs;
            {
                auto t0 = std::chrono::steady_clock::now();
                uint64_t tries = 0;
                while (true){
                    std::string h = block_hash_of(b);
                    tries++;
                    if (meets_difficulty(h, difficulty)) { b.hash=h; break; }
                    b.nonce++;
                }
                auto t1 = std::chrono::steady_clock::now();
                double secs = std::chrono::duration<double>(t1-t0).count();
                b.delta_seconds = secs > 0 ? secs : 0.001;
                b.hashrate_hs = secs > 0 ? double(tries)/secs : 0.0;
            }
            int64_t miner_pool=0, treasury=0;
            split_reward(b.reward_micro, miner_pool, treasury);
            auto payouts = split_by_shares(miner_pool, shares);
            for (size_t k=0;k<names.size();++k) balances[names[k]] += payouts[k];
            balances["__treasury__"] += treasury;
            issued_micro += b.reward_micro;
            // apply included txs (each was mempool-validated; fees pay the winning miner)
            for(auto& t: b.txs) apply_tx(t, balances, tx_nonces, b.miner);
            pending_txs.clear();
            blocks.push_back(b);
            if (height % 1000 == 0) checkpoints[height]=b.hash;
            if (int64_t(blocks.size()) % RETARGET_BLOCKS == 0){
                size_t e = blocks.size();
                double span = double(blocks[e-1].timestamp - blocks[e-1-RETARGET_BLOCKS].timestamp);
                if(!(span>0)) span = 1.0;
                difficulty = bootstrap_retarget(difficulty, span);
            }
        }
    }
    // Expected difficulty at a height, recomputed from history alone (the schedule
    // any validator can enforce): genesis epoch uses the chain's starting difficulty;
    // every RETARGET_BLOCKS a bootstrap_retarget applies over the previous epoch's
    // TIMESTAMP span (hash-committed, not miner-reported delta_seconds).
    static double expected_difficulty_at(const std::vector<Block>& bs, size_t idx){
        if(idx<=1) return bs[1].difficulty; // start of epoch 0 (block1 itself carries it)
        size_t epoch_start = (idx / size_t(RETARGET_BLOCKS)) * size_t(RETARGET_BLOCKS);
        if(epoch_start==0) return bs[1].difficulty;
        double span = (epoch_start>=2)
            ? double(bs[epoch_start-1].timestamp - bs[epoch_start-1-RETARGET_BLOCKS].timestamp)
            : double(bs[epoch_start-1].timestamp - bs[0].timestamp);
        if(!(span>0)) span = 1.0; // non-positive spans are rejected by monotonicity upstream
        return bootstrap_retarget(bs[epoch_start-1].difficulty, span);
    }
    std::vector<std::string> validate() const {
        std::vector<std::string> errs;
        for (size_t i=1;i<blocks.size();++i){
            if (blocks[i].prev_hash != blocks[i-1].hash) errs.push_back("prev_hash mismatch at "+std::to_string(blocks[i].height));
            if (blocks[i].hash != block_hash_of(blocks[i])) errs.push_back("hash mismatch at "+std::to_string(blocks[i].height));
            if (blocks[i].timestamp < blocks[i-1].timestamp) errs.push_back("timestamp goes backwards at "+std::to_string(blocks[i].height));
            // PoW: the stored hash must actually meet the block's claimed difficulty.
            // (Recomputing the hash above already binds nonce->hash; this binds hash->work.)
            if (!meets_difficulty(blocks[i].hash, blocks[i].difficulty))
                errs.push_back("PoW target not met at "+std::to_string(blocks[i].height));
            // Difficulty schedule: claimed difficulty must equal the retarget rule's output.
            if (i>=2){
                double want = expected_difficulty_at(blocks, i);
                double got = blocks[i].difficulty;
                double tol = want*1e-9 + 1e-12;
                if (std::fabs(got-want) > tol)
                    errs.push_back("difficulty schedule mismatch at "+std::to_string(blocks[i].height)+" (want "+fmt_double(want)+", got "+fmt_double(got)+")");
            }
        }
        // full economic replay: rewards + every embedded tx must validate in order
        {
            std::map<std::string,int64_t> bal; std::map<std::string,uint64_t> non;
            int64_t issued=0;
            for(size_t i=1;i<blocks.size();i++){
                const Block& b=blocks[i];
                if(b.reward_micro != reward_micro_at_height(b.height)) { errs.push_back("reward schedule mismatch at "+std::to_string(b.height)); continue; }
                int64_t mp=0,tr=0; split_reward(b.reward_micro, mp, tr);
                try{
                    auto payouts = split_by_shares(mp, b.shares);
                    if(payouts.size()!=b.share_names.size()){ errs.push_back("payee count mismatch at "+std::to_string(b.height)); continue; }
                    for(size_t k=0;k<payouts.size();k++) bal[b.share_names[k]] += payouts[k];
                }catch(...){ errs.push_back("bad shares at "+std::to_string(b.height)); continue; }
                bal["__treasury__"] += tr; issued += b.reward_micro;
                for(auto& t: b.txs){
                    std::string why;
                    if(!validate_tx(t, bal, non, why)){ errs.push_back("invalid tx at height "+std::to_string(b.height)+": "+why); }
                    else apply_tx(t, bal, non, b.miner);
                }
            }
            if(issued != issued_micro) errs.push_back("issued mismatch on replay");
            // replayed balances must equal live balances exactly
            if(bal.size()!=balances.size()) errs.push_back("balance key count mismatch on replay");
            else for(auto& kv: bal){ auto it=balances.find(kv.first); if(it==balances.end()||it->second!=kv.second){ errs.push_back("balance mismatch for "+kv.first); break; } }
        }
        for (auto& kv : checkpoints){
            int64_t h=kv.first;
            if (h>=0 && h<int64_t(blocks.size()) && blocks[size_t(h)].hash!=kv.second)
                errs.push_back("checkpoint rewritten at "+std::to_string(h));
        }
        return errs;
    }
    bool try_reorg(int64_t from_height) const {
        int64_t depth = int64_t(blocks.size())-1-from_height;
        return depth <= 100;
    }
    // --- persistence (chain_store.h line format, 13 fields) ---
    // Field 11 (share_names) makes reward replay exact; field 12 = block timestamp;
    // field 13 = embedded txs (";"-joined canonical txs, empty for reward-only blocks).
    bool save_chain(const std::string& path) const {
        // Atomic replace: crash/power loss mid-write must never leave a torn
        // chain file. Write <path>.tmp fully, flush+close, then rename over.
        std::string tmp = path + ".tmp";
        std::ofstream out(tmp);
        if(!out) return false;
        for(size_t i=0;i<blocks.size();i++){
            const Block& b = blocks[i];
            std::string names_csv;
            for(size_t k=0;k<b.share_names.size();k++){ if(k) names_csv+=","; names_csv+=b.share_names[k]; }
            std::string txs_csv;
            for(size_t k=0;k<b.txs.size();k++){ if(k) txs_csv+=";"; txs_csv+=tx_canonical(b.txs[k]); }
            out << b.height << "|" << b.prev_hash << "|" << b.hash << "|" << b.miner << "|"
                << b.nonce << "|" << shares_to_csv(b.shares) << "|" << fmt_double(b.difficulty) << "|"
                << fmt_double(b.delta_seconds) << "|" << fmt_double(b.hashrate_hs) << "|" << b.reward_micro
                << "|" << names_csv << "|" << b.timestamp << "|" << txs_csv << "\n";
        }
        out.flush();
        bool okw = out.good();
        out.close();
        if(!okw){ std::remove(tmp.c_str()); return false; }
        // Windows std::rename will not overwrite an existing destination; remove
        // it first (the fully-written .tmp is already complete at this point).
        std::remove(path.c_str());
        if(std::rename(tmp.c_str(), path.c_str()) != 0){ std::remove(tmp.c_str()); return false; }
        return true;
    }
    // Load + fully re-validate. Returns true only if every line validates and the
    // replayed balances match the stored payout rules. On any bad line: stop, false.
    bool load_chain(const std::string& path, std::string& why){
        std::ifstream in(path);
        if(!in){ why="no store file"; return false; }
        std::vector<Block> nb;
        std::string line;
        while(std::getline(in,line)){
            if(line.empty()) continue;
            std::vector<std::string> f = split_pipe(line);
            if(f.size()!=13){ why="bad field count"; return false; }
            Block b; bool ok=true;
            ok = ok && parse_i64_strict(f[0], b.height);
            b.prev_hash=f[1]; b.hash=f[2]; b.miner=f[3];
            ok = ok && parse_u64_strict(f[4], b.nonce);
            bool sok=true; b.shares = parse_shares_csv(f[5], sok); ok = ok && sok;
            ok = ok && parse_double_strict(f[6], b.difficulty);
            ok = ok && parse_double_strict(f[7], b.delta_seconds);
            ok = ok && parse_double_strict(f[8], b.hashrate_hs);
            ok = ok && parse_i64_strict(f[9], b.reward_micro);
            ok = ok && parse_i64_strict(f[11], b.timestamp);
            // field 13: embedded txs v2 ("from~pk~to~amount~fee~nonce~sig" joined by ';')
            if(!f[12].empty()){
                size_t p=0;
                while(p<=f[12].size()){
                    size_t semi=f[12].find(';',p);
                    std::string one = (semi==std::string::npos)? f[12].substr(p) : f[12].substr(p,semi-p);
                    std::vector<std::string> tf=split_tx_fields(one);
                    if(tf.size()!=7){ why="bad tx field count at "+f[0]; return false; }
                    Tx t; t.from=tf[0]; t.pk_hex=tf[1]; t.to=tf[2];
                    ok = ok && parse_i64_strict(tf[3], t.amount);
                    ok = ok && parse_i64_strict(tf[4], t.fee);
                    ok = ok && parse_u64_strict(tf[5], t.nonce);
                    t.sig_hex=tf[6];
                    b.txs.push_back(t);
                    if(semi==std::string::npos) break;
                    p=semi+1;
                }
            }
            // field 11: share payee names. Genesis (height 0, reward 0) legitimately has
            // empty shares/payees; every reward-bearing block must have them, length-matched.
            if(b.height>0 && f[10].empty()){ why="missing share_names at "+f[0]; return false; }
            if(!f[10].empty()){ size_t p=0; while(p<=f[10].size()){ size_t c=f[10].find(',',p); if(c==std::string::npos){ b.share_names.push_back(f[10].substr(p)); break; } b.share_names.push_back(f[10].substr(p,c-p)); p=c+1; } }
            if(b.share_names.size()!=b.shares.size()){ why="share_names/shares length mismatch at "+f[0]; return false; }
            if(b.height>0 && b.shares.empty()){ why="reward block with no shares at "+f[0]; return false; }
            if(!ok){ why="unparsable line"; return false; }
            if(b.height != (int64_t)nb.size()){ why="height gap at "+f[0]; return false; }
            if(b.height==0){
                if(b.prev_hash != std::string(64,'0') || b.reward_micro!=0){ why="bad genesis"; return false; }
            } else {
                if(b.prev_hash != nb.back().hash){ why="prev mismatch at "+f[0]; return false; }
                if(b.reward_micro != reward_micro_at_height(b.height)){ why="reward mismatch at "+f[0]; return false; }
                if(b.timestamp < nb.back().timestamp){ why="timestamp backwards at "+f[0]; return false; }
            }
            if(b.height==0){
                // Canonical genesis pin: exact record, not just internal consistency.
                if(b.miner!="genesis" || b.nonce!=0 || b.timestamp!=0 || !b.shares.empty() || !b.share_names.empty() || !b.txs.empty())
                { why="non-canonical genesis record"; return false; }
            }
            if(b.hash != block_hash_of(b)){ why="hash mismatch at "+f[0]; return false; }
            // PoW + difficulty schedule enforcement on load (same rules as validate())
            if(b.height>=1 && !meets_difficulty(b.hash, b.difficulty)){ why="PoW target not met at "+f[0]; return false; }
            if(b.height>=2){
                double want = expected_difficulty_at(nb, nb.size());
                double tol = want*1e-9 + 1e-12;
                if(std::fabs(b.difficulty-want) > tol){ why="difficulty schedule mismatch at "+f[0]; return false; }
            }
            nb.push_back(b);
        }
        if(nb.empty()){ why="empty store"; return false; }
        blocks = nb;
        // Replay economics EXACTLY as mine() did: rewards by shares to persisted payees,
        // then every embedded tx validated + applied in order. Any failure = refuse load.
        balances.clear(); tx_nonces.clear(); pending_txs.clear();
        issued_micro=0; checkpoints.clear(); checkpoints[0]=blocks[0].hash;
        for(size_t i=1;i<blocks.size();i++){
            const Block& b = blocks[i];
            int64_t mp=0,tr=0; split_reward(b.reward_micro, mp, tr);
            std::vector<int64_t> payouts;
            try{ payouts = split_by_shares(mp, b.shares); }
            catch(...){ why="bad shares at "+std::to_string(b.height); return false; }
            if(payouts.size()!=b.share_names.size()){ why="payout/name count mismatch at "+std::to_string(b.height); return false; }
            for(size_t k=0;k<payouts.size();k++) balances[b.share_names[k]] += payouts[k];
            balances["__treasury__"] += tr;
            issued_micro += b.reward_micro;
            for(const Tx& t: b.txs){
                std::string tw;
                if(!validate_tx(t, balances, tx_nonces, tw)){ why="invalid tx at height "+std::to_string(b.height)+": "+tw; return false; }
                Tx tc = t; apply_tx(tc, balances, tx_nonces, b.miner);
            }
            if(b.height % 1000 == 0) checkpoints[b.height]=b.hash;
        }
        difficulty = blocks.back().difficulty;
        return true;
    }
};

static void cmd_info(){
    std::cout << "AURELIA (AER) independent chain - public parameters\n"
              << "  cap_coins        = " << CAP_COIN << "\n"
              << "  premine          = 0 (genesis reward 0)\n"
              << "  initial_reward   = 100 AER/don-vi (miner 95% / treasury 5%)\n"
              << "  emission_epoch   = " << EMISSION_EPOCH_BLOCKS << " don-vi-phat-hanh (~951 nam)\n"
              << "  target_block     = " << TARGET_SECONDS << "s, retarget every " << RETARGET_BLOCKS << " don-vi\n"
              << "  min_difficulty   = " << MIN_DIFFICULTY << " (lab normalized)\n"
              << "  network_deps     = NONE (own genesis, own rules)\n";
}

static int cmd_test(){
    assert(sha256_hex("")=="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert(sha256_hex("abc")=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert(reward_micro_at_height(0)==0);
    assert(reward_micro_at_height(1)==INITIAL_REWARD_MICRO);
    assert(reward_micro_at_height(EMISSION_EPOCH_BLOCKS)==INITIAL_REWARD_MICRO/2);
    for (int64_t amt : {int64_t(0),int64_t(1),int64_t(3),int64_t(100),INITIAL_REWARD_MICRO}){
        int64_t m=0,t=0; split_reward(amt,m,t); assert(m+t==amt);
    }
    {
        auto out = split_by_shares(500000000LL, {10,10,10,10,10,10,10,10,10,10});
        int64_t s=0; for(auto v:out) s+=v; assert(s==500000000LL);
    }
    assert(std::fabs(bootstrap_retarget(100.0, double(RETARGET_BLOCKS*TARGET_SECONDS))-100.0)<1e-9);
    assert(bootstrap_retarget(100.0, double(RETARGET_BLOCKS*TARGET_SECONDS*10))<100.0);
    assert(bootstrap_retarget(MIN_DIFFICULTY, double(RETARGET_BLOCKS*TARGET_SECONDS*1000))>=MIN_DIFFICULTY);
    Chain c(42);
    c.mine(600, {{"alice",50},{"bob",30},{"carol",20}}, 1.0);
    assert(c.validate().empty());
    int64_t bal_sum=0; for(auto& kv:c.balances) bal_sum+=kv.second;
    assert(bal_sum==c.issued_micro);
    assert(c.try_reorg(50)==false);
    // persistence round-trip: save multi-miner chain, reload, balances must match EXACTLY
    {
        Chain d(7);
        d.mine(25, {{"alice",50},{"bob",30},{"carol",20}}, 1.0);
        assert(d.save_chain("test_chain_store.txt"));
        Chain e(99); std::string why;
        assert(e.load_chain("test_chain_store.txt", why));
        assert(e.blocks.size()==d.blocks.size());
        assert(e.blocks.back().hash==d.blocks.back().hash);
        assert(e.issued_micro==d.issued_micro);
        int64_t esum=0; for(auto& kv:e.balances) esum+=kv.second;
        assert(esum==e.issued_micro);
        for(auto& kv:d.balances){ auto it=e.balances.find(kv.first); assert(it!=e.balances.end() && it->second==kv.second); }
        assert(e.balances.size()==d.balances.size());
        // tamper: flip one hash char -> load must refuse
        {
            std::ifstream t("test_chain_store.txt"); std::vector<std::string> lines; std::string l;
            while(std::getline(t,l)) lines.push_back(l);
            if(!lines.empty() && lines.size()>2){ lines[2][10] = (lines[2][10]=='a'?'b':'a'); }
            std::ofstream o("test_chain_bad.txt"); for(auto& x:lines) o<<x<<"\n";
        }
        Chain f(5); std::string why2;
        assert(!f.load_chain("test_chain_bad.txt", why2));
        std::remove("test_chain_store.txt"); std::remove("test_chain_bad.txt");
    }
    // signed transfers end-to-end: fund via mining, sign, mempool, mined block applies them
    {
        unsigned char sa[32], sb[32];
        for(int i=0;i<32;i++){ sa[i]=(unsigned char)(i+1); sb[i]=(unsigned char)(200-i); }
        Wallet wa = Wallet::from_seed(sa);
        Wallet wb = Wallet::from_seed(sb);
        Chain t(3);
        t.difficulty = 1.0; // instant blocks for the test (grind path is covered elsewhere)
        t.mine(3, {{wa.address,100}}, 1.0);
        int64_t funds = t.balances[wa.address];
        assert(funds >= 100LL*MICRO_PER_COIN);
        // valid transfer of 10 AER with a 0.5 AER fee paid to the miner (signed, v2)
        unsigned char sig[64]; wa.sign_transfer(sig, wb.address, 10LL*MICRO_PER_COIN, MICRO_PER_COIN/2, 0);
        Tx good; good.from=wa.address; good.pk_hex=tohex_str(wa.pk,32); good.to=wb.address;
        good.amount=10LL*MICRO_PER_COIN; good.fee=MICRO_PER_COIN/2; good.nonce=0; good.sig_hex=tohex_str(sig,64);
        std::string why;
        assert(t.submit_tx(good, why));
        // replay of the same signed tx must be rejected while pending (nonce already used)
        assert(!t.submit_tx(good, why));
        // forged signature must be rejected
        Tx forged = good; forged.nonce=1; forged.sig_hex[0]=(forged.sig_hex[0]=='0'?'1':'0');
        assert(!t.submit_tx(forged, why));
        // fee tampering (raise fee without re-signing) must be rejected
        Tx tampered = good; tampered.fee = good.fee + MICRO_PER_COIN;
        assert(!t.submit_tx(tampered, why));
        // mine it into a block: balances must move exactly 10 AER, nonce advances
        t.mine(1, {{wa.address,100}}, 1.0);
        assert(t.balances[wb.address] >= 10LL*MICRO_PER_COIN);
        assert(t.tx_nonces[wa.address]==1);
        assert(t.validate().empty());
        int64_t tsum=0; for(auto& kv:t.balances) tsum+=kv.second;
        assert(tsum==t.issued_micro); // conservation: txs move value, never create it
        // replay AFTER inclusion must also fail
        assert(!t.submit_tx(good, why));
        // persistence with txs: reload must replay identically
        assert(t.save_chain("test_chain_tx.txt"));
        Chain u(8); std::string why3;
        assert(u.load_chain("test_chain_tx.txt", why3));
        assert(u.blocks.back().hash==t.blocks.back().hash);
        assert(u.balances[wb.address]==t.balances[wb.address]);
        assert(u.tx_nonces[wa.address]==1);
        assert(u.validate().empty());
        std::remove("test_chain_tx.txt");
    }
    // ATTACK TESTS: forged difficulty + fake PoW must be rejected by validate() and load_chain()
    {
        // Honest chain at difficulty 16 (real grind, ~16 hashes/block).
        Chain atk(11);
        atk.difficulty = 16.0;
        atk.mine(5, {{"alice",100}}, 1.0);
        assert(atk.validate().empty());
        // Attack 1: claim difficulty 1.0 for block 3 (easier lie).
        // Re-hash block 3 AND re-link blocks 4,5 so the ONLY defect is the schedule lie.
        Chain c1 = atk;
        c1.blocks[3].difficulty = 1.0;
        c1.blocks[3].hash = block_hash_of(c1.blocks[3]);
        for(size_t i=4;i<c1.blocks.size();i++){ c1.blocks[i].prev_hash = c1.blocks[i-1].hash; c1.blocks[i].hash = block_hash_of(c1.blocks[i]); }
        auto e1 = c1.validate();
        bool saw_sched=false; for(auto& e:e1) if(e.find("difficulty schedule mismatch")!=std::string::npos) saw_sched=true;
        assert(saw_sched);
        // Attack 2: keep claimed difficulty 16 but use a nonce whose hash does NOT meet target.
        // Re-link the tail so the only defect is the broken PoW.
        Chain c2 = atk;
        c2.blocks[2].nonce += 1;
        c2.blocks[2].hash = block_hash_of(c2.blocks[2]);
        int guard=0;
        while(meets_difficulty(c2.blocks[2].hash, 16.0) && guard<10000){ c2.blocks[2].nonce++; c2.blocks[2].hash = block_hash_of(c2.blocks[2]); guard++; }
        assert(guard<10000 && !meets_difficulty(c2.blocks[2].hash, 16.0));
        for(size_t i=3;i<c2.blocks.size();i++){ c2.blocks[i].prev_hash = c2.blocks[i-1].hash; c2.blocks[i].hash = block_hash_of(c2.blocks[i]); }
        auto e2 = c2.validate();
        bool saw_pow=false; for(auto& e:e2) if(e.find("PoW target not met")!=std::string::npos) saw_pow=true;
        assert(saw_pow);
        // Attack 3: persist the schedule-lying chain; load_chain must refuse it.
        assert(c1.save_chain("test_chain_atk.txt"));
        Chain c3(1); std::string why4;
        assert(!c3.load_chain("test_chain_atk.txt", why4));
        std::remove("test_chain_atk.txt");
        // Attack 4: honest difficulty-1 hashes but claim difficulty 1e6 upward.
        Chain c4(21);
        c4.difficulty = 1.0;
        c4.mine(4, {{"mallory",100}}, 1.0);
        for(size_t i=2;i<c4.blocks.size();i++) c4.blocks[i].difficulty = 1000000.0;
        auto e4 = c4.validate();
        bool saw_either=false; for(auto& e:e4) if(e.find("PoW target not met")!=std::string::npos || e.find("difficulty schedule mismatch")!=std::string::npos) saw_either=true;
        assert(saw_either);
        // Attack 5 (retarget): miner lies in delta_seconds to force difficulty DOWN.
        // Schedule uses committed timestamps now, so lying about delta must NOT
        // change the expected difficulty: a relinked chain whose ONLY lie is delta
        // must still validate ONLY if its claimed difficulty matches timestamps.
        {
            Chain c5(31);
            c5.difficulty = 16.0;
            c5.mine(4, {{"alice",100}}, 1.0);
            assert(c5.validate().empty());
            // lie: pretend blocks took 1000x longer (delta huge) -> old rule would drop difficulty
            Chain c5b = c5;
            for(size_t i=1;i<c5b.blocks.size();i++) c5b.blocks[i].delta_seconds = 1e9;
            // delta is NOT hash-bound (diagnostic only): chain must STILL validate,
            // and expected difficulty must be unchanged (timestamps unchanged).
            assert(c5b.validate().empty());
            double w1 = Chain::expected_difficulty_at(c5.blocks, 2);
            double w2 = Chain::expected_difficulty_at(c5b.blocks, 2);
            assert(std::fabs(w1-w2) < 1e-12);
        }
        // Attack 6 (genesis swap): relinked chain with a different genesis miner string.
        {
            Chain c6 = atk; // atk is the D=16 honest chain from above
            c6.blocks[0].miner = "attacker-genesis";
            c6.blocks[0].hash = block_hash_of(c6.blocks[0]);
            for(size_t i=1;i<c6.blocks.size();i++){ c6.blocks[i].prev_hash = c6.blocks[i-1].hash; c6.blocks[i].hash = block_hash_of(c6.blocks[i]); }
            // validate() alone cannot know canonical genesis; load_chain is the gate.
            assert(c6.save_chain("test_chain_gen.txt"));
            Chain c7(3); std::string why6;
            assert(!c7.load_chain("test_chain_gen.txt", why6));
            std::remove("test_chain_gen.txt");
        }
    }
    std::cout << "ALL TESTS PASS (tong AER da phat hanh=" << c.issued_micro/double(MICRO_PER_COIN) << " AER)" << std::endl;
    return 0;
}

static int cmd_demo(int n){
    Chain c(42);
    c.mine(n, {{"alice",50},{"bob",30},{"carol",20}}, 1.0);
    std::cout << "tong_AER_da_phat_hanh=" << c.issued_micro/double(MICRO_PER_COIN) << " AER" << std::endl;
    std::cout << "treasury_AER=" << c.balances["__treasury__"]/double(MICRO_PER_COIN) << std::endl;
    std::cout << "difficulty=" << c.difficulty << std::endl;
    std::cout << "validate_errors=" << c.validate().size() << std::endl;
    std::cout << "tip=" << c.blocks.back().hash.substr(0,16) << "..." << std::endl;
    return 0;
}

// Real miner flow (BIP39): mnemonic in miner_mnemonic.txt is the ONLY recovery secret.
//   - First run: generate 256-bit entropy (OS RNG) -> 24-word BIP39 mnemonic -> seed
//     via PBKDF2-HMAC-SHA512 (2048 rounds, standard) -> Ed25519 wallet. The 24 words
//     are written to miner_mnemonic.txt and printed once. Anyone with those words
//     owns the wallet -- same rule as every BIP39 wallet.
//   - Later runs: read the 24 words, re-derive the same wallet. (Legacy miner_wallet.txt
//     hex-seed wallets are still readable as a fallback if no mnemonic file exists.)
// Chain persists to aurelia_chain.txt: reopening the node reloads + re-validates it.
static int cmd_minehere(int nblocks){
    const char* mn_path = "miner_mnemonic.txt";
    const char* legacy_path = "miner_wallet.txt";
    Wallet w;
    {
        std::ifstream in(mn_path);
        std::string mn;
        if(in){
            std::ostringstream ss; ss << in.rdbuf(); mn = ss.str();
            // trim trailing newline/space
            while(!mn.empty() && (mn.back()=='\n'||mn.back()=='\r'||mn.back()==' ')) mn.pop_back();
            unsigned char ent[32];
            if(bip39_mnemonic_to_entropy(mn, ent)){
                auto seed64 = bip39_mnemonic_to_seed(mn, "");
                w = Wallet::from_seed(seed64.data());
                std::cout << "Loaded BIP39 wallet: " << w.address << std::endl;
            } else {
                std::cout << "ERROR: miner_mnemonic.txt is not a valid 24-word BIP39 phrase. Refusing to mine." << std::endl;
                return 3;
            }
        } else {
            // legacy hex seed fallback (pre-BIP39 wallets keep working)
            std::ifstream lin(legacy_path);
            std::string seedhex;
            if(lin) std::getline(lin, seedhex);
            auto hv = [](char c)->int{ if(c>='0'&&c<='9') return c-'0'; if(c>='a'&&c<='f') return c-'a'+10; return c-'A'+10; };
            if(seedhex.size()==64){
                unsigned char seed[32];
                for(int i=0;i<32;i++) seed[i]=(unsigned char)((hv(seedhex[2*i])<<4)|hv(seedhex[2*i+1]));
                w = Wallet::from_seed(seed);
                std::cout << "Loaded legacy hex-seed wallet: " << w.address << std::endl;
                std::cout << "(Tip: delete miner_wallet.txt and rerun to migrate to a 24-word BIP39 phrase.)" << std::endl;
            } else {
                unsigned char ent[32];
                ed::secure_random_bytes(ent,32); // OS CSPRNG (see ed25519_sodium.h)
                std::string mn2 = bip39_entropy_to_mnemonic(ent);
                auto seed64 = bip39_mnemonic_to_seed(mn2, "");
                w = Wallet::from_seed(seed64.data());
                std::ofstream out(mn_path);
                out << mn2 << std::endl;
                out.close();
                std::cout << "NEW BIP39 wallet created: " << w.address << std::endl;
                std::cout << "YOUR 24-WORD RECOVERY PHRASE (write it down, keep secret -- this phrase IS the wallet):" << std::endl;
                std::cout << mn2 << std::endl;
                std::cout << "Saved to miner_mnemonic.txt (KEEP SECRET). Delete that file and the wallet is gone unless you saved the words." << std::endl;
            }
        }
    }
    Chain c(12345);
    // Reload persisted chain if present (previous mining sessions continue seamlessly).
    {
        std::string why;
        if(c.load_chain("aurelia_chain.txt", why)){
            std::cout << "Loaded persisted chain: height=" << (c.blocks.size()-1)
                      << " issued=" << c.issued_micro/double(MICRO_PER_COIN) << " AER validate_errors=" << c.validate().size() << std::endl;
        } else {
            std::cout << "No valid persisted chain (" << why << ") -- starting from genesis." << std::endl;
            c = Chain(12345);
        }
    }
    if(c.blocks.size()<=1) c.difficulty = 100000000.0; // REAL grind start (~600s/block pace on large miners)
    // Mine one unit at a time and persist after EVERY unit (atomic save).
    // A crash/kill/power loss mid-session then loses at most the single unit
    // currently being ground -- never the whole session's earnings.
    auto mine_t0 = std::chrono::steady_clock::now();
    int mined_this_session = 0;
    for(int i=0;i<nblocks;i++){
        c.mine(1, {{w.address, 100}}, 1.0);
        mined_this_session++;
        if(!c.save_chain("aurelia_chain.txt")){
            std::cout << "ERROR: could not save chain at height " << (c.blocks.size()-1) << " -- stopping" << std::endl;
            break;
        }
        std::cout << "Da dao don-vi thu " << (c.blocks.size()-1) << " (saved)" << std::endl;
    }
    auto mine_t1 = std::chrono::steady_clock::now();
    double mine_secs = std::chrono::duration<double>(mine_t1-mine_t0).count();
    double bal_aer = c.balances[w.address] / double(MICRO_PER_COIN);
    std::cout << "Thoi gian dao AER: " << mine_secs << " giay" << std::endl;
    std::cout << "Da dao them phien nay: " << mined_this_session << " don-vi phat hanh" << std::endl;
    std::cout << "Wallet " << w.address << " balance: " << bal_aer << " AER" << std::endl;
    double treas_aer = c.balances["__treasury__"] / double(MICRO_PER_COIN);
    std::cout << "Treasury (5%): " << treas_aer << " AER" << std::endl;
    std::cout << "Issued total: " << c.issued_micro/double(MICRO_PER_COIN) << " AER, validate_errors=" << c.validate().size() << std::endl;
    // (No demo/self transfers fired here: minehere ONLY mines. Real transfers
    // go through `send` / web-wallet `sendraw`, signed by the owner.)
    {
        std::ofstream st("miner_state.txt");
        st << "wallet=" << w.address << std::endl;
        st << "height=" << (c.blocks.size()-1) << std::endl;
        st << "balance_micro=" << c.balances[w.address] << std::endl;
        st << "treasury_micro=" << c.balances["__treasury__"] << std::endl;
        st << "issued_micro=" << c.issued_micro << std::endl;
        st << "tip=" << c.blocks.back().hash << std::endl;
    }
    // Persist the full chain, then prove it reloads cleanly (round-trip check).
    bool saved = c.save_chain("aurelia_chain.txt");
    std::cout << "State saved to miner_state.txt; chain " << (saved?"saved to":"FAILED to save to") << " aurelia_chain.txt" << std::endl;
    if(saved){
        Chain verify(999);
        std::string why;
        bool ok = verify.load_chain("aurelia_chain.txt", why);
        bool tipmatch = ok && verify.blocks.back().hash == c.blocks.back().hash;
        std::cout << "Chain reload check: " << (ok&&tipmatch?"OK (tip matches, balances replayed)":"FAIL "+why) << std::endl;
        if(!(ok&&tipmatch)) return 4;
    }
    return c.validate().empty()?0:2;
}

// Shared BIP39 wallet load/create used by wallet/balance/send/minehere.
// Returns false only on a corrupt mnemonic file (refuses to guess).
static bool load_or_create_wallet(Wallet& w, bool create_if_missing){
    const char* mn_path = "miner_mnemonic.txt";
    std::ifstream in(mn_path);
    if(in){
        std::ostringstream ss; ss << in.rdbuf(); std::string mn = ss.str();
        while(!mn.empty() && (mn.back()=='\n'||mn.back()=='\r'||mn.back()==' ')) mn.pop_back();
        unsigned char ent[32];
        if(!bip39_mnemonic_to_entropy(mn, ent)){
            std::cout << "ERROR: miner_mnemonic.txt is not a valid 24-word BIP39 phrase. Refusing." << std::endl;
            return false;
        }
        auto seed64 = bip39_mnemonic_to_seed(mn, "");
        w = Wallet::from_seed(seed64.data());
        return true;
    }
    if(!create_if_missing) return false;
    unsigned char ent[32];
    ed::secure_random_bytes(ent,32); // OS CSPRNG (see ed25519_sodium.h)
    std::string mn2 = bip39_entropy_to_mnemonic(ent);
    auto seed64 = bip39_mnemonic_to_seed(mn2, "");
    w = Wallet::from_seed(seed64.data());
    std::ofstream out(mn_path); out << mn2 << std::endl; out.close();
    std::cout << "NEW BIP39 wallet created: " << w.address << std::endl;
    std::cout << "YOUR 24-WORD RECOVERY PHRASE (keep secret -- this phrase IS the wallet):" << std::endl;
    std::cout << mn2 << std::endl;
    std::cout << "Saved to miner_mnemonic.txt (KEEP SECRET)." << std::endl;
    return true;
}
static bool open_chain(Chain& c){
    std::string why;
    if(c.load_chain("aurelia_chain.txt", why)) return true;
    c = Chain(12345);
    return false;
}
static int64_t parse_aer_amount(const std::string& s, bool& ok){
    ok=false; if(s.empty()) return 0;
    // decimal AER -> micro, exact (max 8 decimal places)
    size_t dot = s.find('.');
    std::string ip = dot==std::string::npos ? s : s.substr(0,dot);
    std::string fp = dot==std::string::npos ? "" : s.substr(dot+1);
    if(fp.size()>8) return 0;
    if(ip.empty()) ip="0";
    for(char ch: ip) if(ch<'0'||ch>'9') return 0;
    for(char ch: fp) if(ch<'0'||ch>'9') return 0;
    while(fp.size()<8) fp+="0";
    try{
        int64_t v = std::stoll(ip)*MICRO_PER_COIN + (fp.empty()?0:std::stoll(fp));
        ok=true; return v;
    }catch(...){ return 0; }
}

static int cmd_wallet(){
    Wallet w;
    if(!load_or_create_wallet(w, true)) return 3;
    Chain c(12345); bool had = open_chain(c);
    int64_t bal=0; auto it=c.balances.find(w.address); if(it!=c.balances.end()) bal=it->second;
    std::cout << "address: " << w.address << std::endl;
    std::cout << "balance: " << bal/double(MICRO_PER_COIN) << " AER" << std::endl;
    std::cout << "chain: " << (had?"loaded height=":"fresh genesis, height=0 (no aurelia_chain.txt yet)") << std::endl;
    if(had) std::cout << (c.blocks.size()-1) << " tip=" << c.blocks.back().hash.substr(0,16) << "..." << std::endl;
    std::cout << "recovery: 24 words in miner_mnemonic.txt (KEEP SECRET)" << std::endl;
    return 0;
}
static int cmd_balance(const std::string& addr_arg){
    Chain c(12345); bool had = open_chain(c);
    std::string addr = addr_arg;
    if(addr.empty()){
        Wallet w; if(!load_or_create_wallet(w,false)){ std::cout<<"no wallet found (run: wallet)"<<std::endl; return 3; }
        addr = w.address;
    }
    int64_t bal=0; auto it=c.balances.find(addr); if(it!=c.balances.end()) bal=it->second;
    std::cout << "address: " << addr << std::endl;
    std::cout << "balance: " << bal/double(MICRO_PER_COIN) << " AER (" << bal << " micro)" << std::endl;
    std::cout << "chain_height: " << (c.blocks.size()-1) << (had?"":" (genesis only -- no chain file)") << std::endl;
    return 0;
}
static int cmd_send(const std::string& to, const std::string& amt_s, const std::string& fee_s){
    if(to.empty()||amt_s.empty()){ std::cout<<"usage: send <to_address> <amount_AER> [fee_AER]"<<std::endl; return 3; }
    bool ok1=false, ok2=true;
    int64_t amount = parse_aer_amount(amt_s, ok1);
    int64_t fee = fee_s.empty() ? (MICRO_PER_COIN/100) : parse_aer_amount(fee_s, ok2);
    if(!ok1||!ok2||amount<=0||fee<0){ std::cout<<"bad amount/fee"<<std::endl; return 3; }
    Wallet w; if(!load_or_create_wallet(w,false)){ std::cout<<"no wallet (run: wallet first)"<<std::endl; return 3; }
    Chain c(12345); open_chain(c);
    if(c.blocks.size()<=1) c.difficulty = 100000000.0;
    uint64_t nonce = c.tx_nonces[w.address];
    unsigned char sig[64];
    w.sign_transfer(sig, to, amount, fee, nonce);
    Tx t; t.from=w.address; t.pk_hex=tohex_str(w.pk,32); t.to=to; t.amount=amount; t.fee=fee; t.nonce=nonce; t.sig_hex=tohex_str(sig,64);
    std::string why;
    if(!c.submit_tx(t, why)){ std::cout<<"send rejected: "<<why<<std::endl; return 2; }
    std::cout << "signed tx queued (nonce " << nonce << ", amount " << amount/double(MICRO_PER_COIN)
              << " AER, fee " << fee/double(MICRO_PER_COIN) << " AER); mining 1 block to include it..." << std::endl;
    c.mine(1, {{w.address,100}}, 1.0);
    if(!c.save_chain("aurelia_chain.txt")){ std::cout<<"ERROR: could not save chain"<<std::endl; return 4; }
    auto errs = c.validate();
    std::cout << "included at height " << (c.blocks.size()-1) << " validate_errors=" << errs.size() << std::endl;
    for(auto& e: errs) std::cout << "  - " << e << std::endl;
    std::cout << "sender balance: " << c.balances[w.address]/double(MICRO_PER_COIN) << " AER" << std::endl;
    {
        auto it=c.balances.find(to);
        std::cout << "recipient balance: " << (it==c.balances.end()?0:it->second)/double(MICRO_PER_COIN) << " AER" << std::endl;
    }
    return errs.empty()?0:2;
}
// Next valid tx nonce for an address (0 for a fresh address). The browser web
// wallet signs offline, so the user reads this from their node and signs with
// it; the node re-checks it on submission (replay/gap still rejected).
static int cmd_nonce(const std::string& addr_arg){
    Chain c(12345); open_chain(c);
    std::string addr = addr_arg;
    if(addr.empty()){
        Wallet w; if(!load_or_create_wallet(w,false)){ std::cout<<"no wallet found (run: wallet)"<<std::endl; return 3; }
        addr = w.address;
    }
    uint64_t n=0; auto it=c.tx_nonces.find(addr); if(it!=c.tx_nonces.end()) n=it->second;
    std::cout << "address: " << addr << std::endl;
    std::cout << "nonce: " << n << std::endl;
    return 0;
}
// Submit an externally-signed transfer (canonical form from the web wallet:
// from~pk~to~amount~fee~nonce~sig) WITHOUT holding the sender's keys here.
// Everything is re-validated exactly like a local send (address<->pk binding,
// Ed25519 signature, nonce, balance); then 1 block is mined to include it and
// the chain is saved atomically and reloaded as proof.
static int cmd_sendraw(const std::string& canon_arg){
    std::string canon = canon_arg;
    // trim surrounding whitespace/quotes/newlines a copy-paste may add
    while(!canon.empty()){ char ch=canon.front(); if(ch==' '||ch=='\t'||ch=='\r'||ch=='\n'||ch=='"'||ch=='\'') canon.erase(canon.begin()); else break; }
    while(!canon.empty()){ char ch=canon.back(); if(ch==' '||ch=='\t'||ch=='\r'||ch=='\n'||ch=='"'||ch=='\'') canon.pop_back(); else break; }
    if(canon.empty()){ std::cout<<"usage: sendraw <from~pk~to~amount~fee~nonce~sig> (paste the signed string from the web wallet)"<<std::endl; return 3; }
    if(canon.find('~')==std::string::npos){ std::cout<<"sendraw rejected: not in canonical from~pk~to~amount~fee~nonce~sig form"<<std::endl; return 3; }
    std::vector<std::string> tf = split_tx_fields(canon);
    if(tf.size()!=7){ std::cout<<"sendraw rejected: expected 7 '~'-separated fields, got "<<tf.size()<<std::endl; return 3; }
    Tx t; t.from=tf[0]; t.pk_hex=tf[1]; t.to=tf[2]; t.sig_hex=tf[6];
    if(!parse_i64_strict(tf[3], t.amount) || !parse_i64_strict(tf[4], t.fee) || !parse_u64_strict(tf[5], t.nonce)){
        std::cout<<"sendraw rejected: unparsable amount/fee/nonce"<<std::endl; return 3;
    }
    Chain c(12345); bool had = open_chain(c);
    if(c.blocks.size()<=1){
        // No store file yet: keep the lab start difficulty so the mined block is
        // real PoW work, same rule as cmd_send.
        c.difficulty = 100000000.0;
    }
    std::string why;
    if(!c.submit_tx(t, why)){ std::cout<<"sendraw rejected: "<<why<<std::endl; return 2; }
    // Include it by mining 1 block paying the local wallet (fee goes to it).
    Wallet w; std::string payee = t.from;
    if(load_or_create_wallet(w,false)) payee = w.address;
    c.mine(1, {{payee,100}}, 1.0);
    if(!c.save_chain("aurelia_chain.txt")){ std::cout<<"ERROR: could not save chain"<<std::endl; return 4; }
    // Reload from disk: proves the atomic save round-trips and the tx validates
    // from the persisted form.
    Chain v(12345); std::string why2;
    if(!v.load_chain("aurelia_chain.txt", why2)){ std::cout<<"ERROR: saved chain failed to reload: "<<why2<<std::endl; return 4; }
    auto errs = v.validate();
    std::cout << "accepted externally-signed tx (nonce " << t.nonce << ", amount " << t.amount/double(MICRO_PER_COIN)
              << " AER, fee " << t.fee/double(MICRO_PER_COIN) << " AER); included at height " << (v.blocks.size()-1)
              << " validate_errors=" << errs.size() << std::endl;
    std::cout << "chain had store file=" << (had?1:0) << " sender balance now: "
              << v.balances[t.from]/double(MICRO_PER_COIN) << " AER, recipient: "
              << v.balances[t.to]/double(MICRO_PER_COIN) << " AER" << std::endl;
    for(auto& e: errs) std::cout << "  - " << e << std::endl;
    return errs.empty()?0:2;
}
static int cmd_audit(){
    Chain c(12345); bool had = open_chain(c);
    if(!had && c.blocks.size()<=1){ std::cout<<"no chain file yet (genesis only). audit: trivially consistent."<<std::endl; return 0; }
    auto errs = c.validate();
    int64_t supply = c.issued_micro;
    int64_t treasury=0; auto it=c.balances.find("__treasury__"); if(it!=c.balances.end()) treasury=it->second;
    int64_t bal_sum=0; for(auto& kv:c.balances) bal_sum+=kv.second;
    std::cout << "height=" << (c.blocks.size()-1) << " tip=" << c.blocks.back().hash << std::endl;
    std::cout << "issued=" << supply/double(MICRO_PER_COIN) << " AER treasury=" << treasury/double(MICRO_PER_COIN)
              << " AER accounts=" << c.balances.size() << std::endl;
    std::cout << "conservation: sum(balances)==issued -> " << (bal_sum==supply?"OK":"FAIL") << std::endl;
    std::cout << "cap check: issued<=10B -> " << (supply<=CAP_MICRO?"OK":"FAIL") << std::endl;
    std::cout << "validate_errors=" << errs.size() << (errs.empty()?" -- CHAIN VALID":"") << std::endl;
    for(auto& e: errs) std::cout << "  - " << e << std::endl;
    return errs.empty()?0:2;
}
static int cmd_explorer(int64_t n){
    Chain c(12345); bool had = open_chain(c);
    (void)had;
    int64_t tip = c.blocks.size()-1;
    int64_t from = n>0 ? std::max<int64_t>(0, tip-n+1) : 0;
    if(n<=0) from = std::max<int64_t>(0, tip-9);
    for(int64_t h=from; h<=tip; h++){
        const Block& b = c.blocks[size_t(h)];
        std::cout << "block " << h << " hash=" << b.hash.substr(0,16) << "... miner=" << b.miner
                  << " reward=" << b.reward_micro/double(MICRO_PER_COIN) << " AER txs=" << b.txs.size()
                  << " diff=" << b.difficulty << " ts=" << b.timestamp << std::endl;
        for(auto& t: b.txs){
            std::cout << "   tx: " << t.amount/double(MICRO_PER_COIN) << " AER (fee " << t.fee/double(MICRO_PER_COIN)
                      << ") " << t.from.substr(0,12) << "... -> " << t.to.substr(0,12) << "... nonce=" << t.nonce << std::endl;
        }
    }
    std::cout << "tip height=" << tip << " issued_total=" << c.issued_micro/double(MICRO_PER_COIN) << " AER" << std::endl;
    return 0;
}

static int cmd_hd(int64_t account, int64_t index){
    // Load BIP39 wallet seed (existing file only; never creates silently here)
    std::ifstream in("miner_mnemonic.txt");
    if(!in){ std::cout<<"no miner_mnemonic.txt (run: wallet first)"<<std::endl; return 3; }
    std::ostringstream ss; ss<<in.rdbuf(); std::string mn=ss.str();
    while(!mn.empty()&&(mn.back()=='\n'||mn.back()=='\r'||mn.back()==' ')) mn.pop_back();
    unsigned char ent[32];
    if(!bip39_mnemonic_to_entropy(mn, ent)){ std::cout<<"invalid mnemonic file"<<std::endl; return 3; }
    auto seed64 = bip39_mnemonic_to_seed(mn, "");
    Chain c(12345); open_chain(c);
    Wallet legacy = Wallet::from_seed(seed64.data());
    int64_t lb=0; auto it=c.balances.find(legacy.address); if(it!=c.balances.end()) lb=it->second;
    std::cout << "legacy account (seed[0..32]): " << legacy.address << " balance=" << lb/double(MICRO_PER_COIN) << " AER" << std::endl;
    std::cout << "HD derivation m/44'/0xA0E1'/account'/0'/index':" << std::endl;
    for(int64_t a=0;a<=account;a++){
        for(int64_t i=0;i<=index;i++){
            Wallet w = hd_wallet_from_bip39_seed(seed64.data(), (uint32_t)a, (uint32_t)i);
            int64_t b=0; auto jt=c.balances.find(w.address); if(jt!=c.balances.end()) b=jt->second;
            std::cout << "  account " << a << " index " << i << ": " << w.address << " balance=" << b/double(MICRO_PER_COIN) << " AER" << std::endl;
        }
    }
    return 0;
}
static std::string json_escape(const std::string& s){
    std::string o; for(char ch: s){ if(ch=='"'||ch=='\\') o+='\\'; o+=ch; } return o;
}

// Extract params[0] as a string from a JSON-RPC request.
// Handles: {"params":["AER..."]} {"params":[2]} {"params":"AER..."} {"params":2}
static std::string rpc_param0(const std::string& req){
    size_t pp = req.find("\"params\"");
    if(pp==std::string::npos) return "";
    size_t colon = req.find(':', pp);
    if(colon==std::string::npos) return "";
    size_t v = req.find_first_not_of(" 	", colon+1);
    if(v==std::string::npos) return "";
    if(req[v]=='['){
        size_t s = req.find_first_not_of(" 	[", v);
        if(s==std::string::npos) return "";
        if(req[s]=='"'){ size_t e=req.find('"', s+1); return e==std::string::npos?"":req.substr(s+1,e-s-1); }
        size_t e=req.find_first_of(",}] 	", s); return req.substr(s, e==std::string::npos?std::string::npos:e-s);
    }
    if(req[v]=='"'){ size_t e=req.find('"', v+1); return e==std::string::npos?"":req.substr(v+1,e-v-1); }
    size_t e=req.find_first_of(",}] 	", v); return req.substr(v, e==std::string::npos?std::string::npos:e-v);
}

static int cmd_rpc(const std::string& req){
    // One-shot JSON-RPC-style queries over stdin-file request string via argv:
    //   rpc {"method":"getbalance","params":["<addr>"]}
    //   rpc {"method":"getblockcount"} / getblock <h> / getinfo
    Chain c(12345); bool had=open_chain(c); (void)had;
    auto field=[&](const std::string& key)->std::string{
        std::string pat="\""+key+"\"";
        size_t p=req.find(pat); if(p==std::string::npos) return "";
        size_t q=req.find(':',p+pat.size()); if(q==std::string::npos) return "";
        size_t s=req.find_first_not_of(" \t",q+1); if(s==std::string::npos) return "";
        if(req[s]=='"'){ size_t e=req.find('"',s+1); return e==std::string::npos?"":req.substr(s+1,e-s-1); }
        size_t e=req.find_first_of(",}] \t",s); return req.substr(s,e==std::string::npos?std::string::npos:e-s);
    };
    std::string method=field("method");
    if(method=="getblockcount"){
        std::cout << "{\"result\":" << (c.blocks.size()-1) << "}" << std::endl; return 0;
    }
    if(method=="getinfo"){
        int64_t tr=0; auto it=c.balances.find(TREASURY_ACCOUNT); if(it!=c.balances.end()) tr=it->second;
        std::cout << "{\"result\":{\"height\":" << (c.blocks.size()-1)
                  << ",\"tip\":\"" << c.blocks.back().hash << "\""
                  << ",\"issued_micro\":" << c.issued_micro
                  << ",\"treasury_micro\":" << tr
                  << ",\"cap_micro\":" << CAP_MICRO
                  << ",\"premine\":0}}" << std::endl;
        return 0;
    }
    if(method=="getbalance"){
        // params array form: take the params value itself (string or first array element).
        // BUGFIX: previously find('"') from "params" hit the opening quote of "params"
        // itself, yielding "[" as the address.
        std::string addr=rpc_param0(req);
        if(addr.empty()){ std::cout << "{\"error\":\"missing address\"}" << std::endl; return 2; }
        int64_t b=0; auto it=c.balances.find(addr); if(it!=c.balances.end()) b=it->second;
        uint64_t non=0; auto nt=c.tx_nonces.find(addr); if(nt!=c.tx_nonces.end()) non=nt->second;
        std::cout << "{\"result\":{\"address\":\"" << json_escape(addr) << "\",\"balance_micro\":" << b << ",\"nonce\":" << non << "}}" << std::endl;
        return 0;
    }
    if(method=="getblock"){
        std::string hs=rpc_param0(req);
        int64_t h=0; try{ h=std::stoll(hs); }catch(...){ std::cout<<"{\"error\":\"bad height\"}"<<std::endl; return 2; }
        if(h<0||h>=(int64_t)c.blocks.size()){ std::cout<<"{\"error\":\"height out of range\"}"<<std::endl; return 2; }
        const Block& b=c.blocks[size_t(h)];
        std::cout << "{\"result\":{\"height\":" << b.height << ",\"hash\":\"" << b.hash << "\""
                  << ",\"prev_hash\":\"" << b.prev_hash << "\",\"miner\":\"" << json_escape(b.miner) << "\""
                  << ",\"reward_micro\":" << b.reward_micro << ",\"timestamp\":" << b.timestamp
                  << ",\"difficulty\":" << fmt_double(b.difficulty)
                  << ",\"txs\":" << b.txs.size() << "}}" << std::endl;
        return 0;
    }
    std::cout << "{\"error\":\"unknown method: " << json_escape(method) << "\"}" << std::endl;
    return 2;
}

int main(int argc, char** argv){
    std::string cmd = argc>1 ? argv[1] : "info";
    if (cmd=="test") return cmd_test();
    if (cmd=="demo"){ int n = argc>2 ? std::atoi(argv[2]) : 300; return cmd_demo(n); }
    if (cmd=="minehere"){ int n = argc>2 ? std::atoi(argv[2]) : 500; return cmd_minehere(n); }
    if (cmd=="wallet") return cmd_wallet();
    if (cmd=="balance"){ return cmd_balance(argc>2?argv[2]:""); }
    if (cmd=="send"){ return cmd_send(argc>2?argv[2]:"", argc>3?argv[3]:"", argc>4?argv[4]:""); }
    if (cmd=="sendraw"){ return cmd_sendraw(argc>2?argv[2]:""); }
    if (cmd=="nonce"){ return cmd_nonce(argc>2?argv[2]:""); }
    if (cmd=="audit") return cmd_audit();
    if (cmd=="explorer"){ return cmd_explorer(argc>2?std::atoll(argv[2]):10); }
    if (cmd=="hd"){ return cmd_hd(argc>2?std::atoll(argv[2]):0, argc>3?std::atoll(argv[3]):3); }
    if (cmd=="rpc"){ std::string req; for(int i=2;i<argc;i++){ if(i>2) req+=" "; req+=argv[i]; } return cmd_rpc(req); }
    cmd_info();
    return 0;
}
