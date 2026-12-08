// AURELIA chain persistence (C++): append-only text store, one line per block.
// Line format: height|prev_hash|hash|miner|nonce|shares(csv)|difficulty|delta|hashrate|reward
// Load re-validates EVERY line (hash chain + recomputed hash + reward schedule)
// before trusting it; the first bad line stops the load (fail-safe: a torn or
// tampered tail is never silently accepted). Save rewrites the whole file
// (lab-scale chains are small; this keeps the on-disk format trivially auditable).
#pragma once
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include "consensus.h"

namespace aurelia {

inline std::string fmt_double(double v){
    std::ostringstream os; os.precision(17); os << v; return os.str();
}
inline bool parse_double_strict(const std::string& s, double& out){
    if(s.empty()) return false;
    char* end=nullptr; out = std::strtod(s.c_str(), &end);
    return end && *end=='\0';
}
inline bool parse_i64_strict(const std::string& s, int64_t& out){
    if(s.empty()) return false;
    char* end=nullptr; long long v = std::strtoll(s.c_str(), &end, 10);
    if(!end || *end!='\0') return false;
    out = (int64_t)v; return true;
}
inline bool parse_u64_strict(const std::string& s, uint64_t& out){
    if(s.empty() || s[0]=='-') return false;
    char* end=nullptr; unsigned long long v = std::strtoull(s.c_str(), &end, 10);
    if(!end || *end!='\0') return false;
    out = (uint64_t)v; return true;
}
inline std::vector<std::string> split_pipe(const std::string& s){
    std::vector<std::string> f; size_t pos=0;
    while(true){ size_t bar=s.find('|',pos); if(bar==std::string::npos){ f.push_back(s.substr(pos)); break; } f.push_back(s.substr(pos,bar-pos)); pos=bar+1; }
    return f;
}
inline std::vector<int64_t> parse_shares_csv(const std::string& s, bool& ok){
    ok=true; std::vector<int64_t> out;
    if(s.empty()) return out;
    size_t pos=0;
    while(true){
        size_t c=s.find(',',pos);
        std::string tok = (c==std::string::npos)? s.substr(pos) : s.substr(pos,c-pos);
        int64_t v; if(!parse_i64_strict(tok,v)){ ok=false; return out; }
        out.push_back(v);
        if(c==std::string::npos) break;
        pos=c+1;
    }
    return out;
}
inline std::string shares_to_csv(const std::vector<int64_t>& sh){
    std::string s; for(size_t i=0;i<sh.size();i++){ if(i) s+=","; s+=std::to_string(sh[i]); } return s;
}

} // namespace aurelia
