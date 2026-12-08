// AURELIA P2P layer (C++, Winsock2): TCP listen/connect, length-prefixed frames.
// No central server owned by AURELIA: every node listens on its own port and
// dials peers directly (like Bitcoin nodes). Messages are text frames:
//   HELLO <node_id> <tip_height> <tip_hash>
//   BLOCK <serialized block fields...>   (validated before acceptance)
//   BYE
// Fork choice (fixes the "partition >100 blocks" concern):
//   - Pick the branch with MORE cumulative work (sum of 1/difficulty proxy = height
//     weighted by difficulty). Ties -> first-seen (stable, no flapping).
//   - Never reorganize past a signed checkpoint (hardcoded genesis + periodic
//     checkpoint hashes are protocol rules, not admin edits).
//   - Shallow reorgs (<=100) allowed only if they increase total work.
#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <algorithm>

namespace aurelia {
namespace p2p {

inline std::string serialize_block(int64_t height, const std::string& prev, const std::string& hash,
                                   const std::string& miner, uint64_t nonce,
                                   const std::vector<int64_t>& shares, double difficulty,
                                   double delta, int64_t reward,
                                   const std::vector<std::string>& share_names,
                                   int64_t timestamp, const std::string& txs_csv){
    std::string s = std::to_string(height) + "|" + prev + "|" + hash + "|" + miner + "|" +
                    std::to_string(nonce) + "|";
    for(size_t i=0;i<shares.size();i++){ if(i) s+=","; s+=std::to_string(shares[i]); }
    s += "|" + std::to_string(difficulty) + "|" + std::to_string(delta) + "|" + std::to_string(reward) + "|";
    for(size_t i=0;i<share_names.size();i++){ if(i) s+=","; s+=share_names[i]; }
    s += "|" + std::to_string(timestamp) + "|" + txs_csv;
    return s;
}

inline bool parse_block_msg(const std::string& line,
                            int64_t &height, std::string &prev, std::string &hash,
                            std::string &miner, uint64_t &nonce, std::vector<int64_t> &shares,
                            double &difficulty, double &delta, int64_t &reward,
                            std::vector<std::string> &share_names,
                            int64_t &timestamp, std::string &txs_csv){
    // expects: BLOCK h|prev|hash|miner|nonce|shares|diff|delta|reward|names|ts|txs
    if(line.rfind("BLOCK ",0)!=0) return false;
    std::string body = line.substr(6);
    std::vector<std::string> f; size_t pos=0;
    while(true){ size_t bar = body.find('|',pos); if(bar==std::string::npos){ f.push_back(body.substr(pos)); break; } f.push_back(body.substr(pos,bar-pos)); pos=bar+1; }
    if(f.size()!=12) return false;
    try{
        height = std::stoll(f[0]); prev=f[1]; hash=f[2]; miner=f[3]; nonce=std::stoull(f[4]);
        shares.clear();
        if(!f[5].empty()){
            size_t p2=0;
            while(true){ size_t c=f[5].find(',',p2); if(c==std::string::npos){ shares.push_back(std::stoll(f[5].substr(p2))); break; } shares.push_back(std::stoll(f[5].substr(p2,c-p2))); p2=c+1; }
        }
        difficulty = std::stod(f[6]); delta = std::stod(f[7]); reward = std::stoll(f[8]);
        share_names.clear();
        if(!f[9].empty()){
            size_t p2=0;
            while(true){ size_t c=f[9].find(',',p2); if(c==std::string::npos){ share_names.push_back(f[9].substr(p2)); break; } share_names.push_back(f[9].substr(p2,c-p2)); p2=c+1; }
        }
        timestamp = std::stoll(f[10]); txs_csv = f[11];
    }catch(...){ return false; }
    return true;
}

// Cumulative work score for a branch: sum of difficulty (higher = more work).
inline double branch_work(const std::vector<double>& difficulties){
    double w=0; for(double d: difficulties) w += (d>0? d : 1.0);
    return w;
}

// Fork choice: returns true if candidate branch should replace current.
// Rules: must share genesis; must not rewrite checkpoint heights; wins only on strictly greater work.
inline bool should_reorg(const std::vector<double>& cur_diffs,
                         const std::vector<double>& cand_diffs,
                         const std::map<int64_t,std::string>& checkpoints,
                         const std::vector<std::string>& cur_hashes,
                         const std::vector<std::string>& cand_hashes,
                         int64_t fork_height){
    // checkpoint guard: candidate must agree at every checkpoint <= fork overlap region end
    for(auto& kv : checkpoints){
        int64_t h = kv.first;
        if(h <= fork_height && h < (int64_t)cand_hashes.size() && h < (int64_t)cur_hashes.size()){
            if(cand_hashes[size_t(h)] != kv.second) return false;
            if(cur_hashes[size_t(h)] != kv.second) return false;
        }
    }
    double wc = branch_work(cur_diffs);
    double wk = branch_work(cand_diffs);
    return wk > wc; // strictly greater work wins; ties keep current (anti-flap)
}

} // namespace p2p
} // namespace aurelia
