// AURELIA (AER) — independent chain consensus core (C++). No dependency on any other network.
// Style note: written in broadly portable C++ (enums + inline functions) so it builds
// both on legacy MinGW (Dev-C++ g++ 4.9) and modern toolchains (-std=c++17).
#pragma once
#include <cstdint>
#include <cmath>
#include <stdexcept>
#include <vector>
#include <algorithm>

namespace aurelia {

enum {
    MICRO_PER_COIN_I = 100000000,
    CAP_COIN_I = 10000000000LL,
    EMISSION_EPOCH_BLOCKS_I = 50000000LL,
    RETARGET_BLOCKS_I = 2016,
    TARGET_SECONDS_I = 600
};
static const int64_t MICRO_PER_COIN = 100000000LL;                 // 10^-8
static const int64_t CAP_COIN = 10000000000LL;                     // 10 billion AER
static const int64_t CAP_MICRO = CAP_COIN * MICRO_PER_COIN;
static const int64_t EMISSION_EPOCH_BLOCKS = 50000000LL;          // ~951 years at 600s
static const int64_t INITIAL_REWARD_MICRO = 100LL * MICRO_PER_COIN; // 100 AER / block (epoch 0)
static const int64_t RETARGET_BLOCKS = 2016;
static const int64_t TARGET_SECONDS = 600;
static const double MIN_DIFFICULTY = 0.001;                        // lab-normalized floor

// Block reward in micro-units at a height. Halves every EMISSION_EPOCH_BLOCKS.
// Genesis (height 0) pays 0 by spec (premine = 0).
inline int64_t reward_micro_at_height(int64_t height) {
    if (height < 0) throw std::invalid_argument("height < 0");
    if (height == 0) return 0;
    int64_t epoch = height / EMISSION_EPOCH_BLOCKS;
    if (epoch >= 62) return 0;
    return INITIAL_REWARD_MICRO >> epoch;
}

// Split reward: treasury 5% (floor), remainder to miner pool.
inline void split_reward(int64_t reward_micro, int64_t &miner_micro, int64_t &treasury_micro) {
    if (reward_micro < 0) throw std::invalid_argument("reward < 0");
    treasury_micro = reward_micro * 500 / 10000;
    miner_micro = reward_micro - treasury_micro;
}

// Bootstrap retarget: fast-down (revive starving chain), gentle-up.
// `timespan_seconds` MUST be derived from block timestamps already committed
// into block hashes (end-start of the window), never from a miner-reported
// local grind duration: a self-reported delta is a free variable an attacker
// sets to force difficulty to the floor. This is the exact rule validators
// recompute; miners and validators share it by construction.
inline double bootstrap_retarget(double old_diff, double timespan_seconds,
                                 int64_t blocks = RETARGET_BLOCKS) {
    if (!(old_diff > 0) || !(timespan_seconds > 0) || blocks <= 0)
        throw std::invalid_argument("bad retarget input");
    double expected = double(blocks) * double(TARGET_SECONDS);
    double factor = std::sqrt(expected / timespan_seconds);
    if (factor >= 1.0) factor = std::min(factor, 2.0);          // rise at most 2x raw
    else               factor = std::max(factor, 1.0 / 8.0);    // fall at most 8x raw
    double target = old_diff * factor;
    double smoothed = std::sqrt(old_diff * target);             // 50% geometric smoothing
    return std::max(smoothed, MIN_DIFFICULTY);
}

// Canonical treasury account. Credits here are spendable ONLY via a future
// multisig rule (see docs/security-gaps.md); the name itself can receive but
// has no private key in the node, so validate paths must never let a signed
// tx debit it without the multisig predicate (enforced in main.cpp).
static const char* const TREASURY_ACCOUNT = "__treasury__";

// Pro-rata split by shares with largest-remainder; sum(output) == total exactly.
inline std::vector<int64_t> split_by_shares(int64_t total_micro,
                                            const std::vector<int64_t> &shares) {
    if (total_micro < 0) throw std::invalid_argument("total < 0");
    if (shares.empty()) throw std::invalid_argument("shares empty");
    int64_t tot = 0;
    for (size_t si = 0; si < shares.size(); ++si) {
        if (shares[si] < 0) throw std::invalid_argument("negative share");
        tot += shares[si];
    }
    if (tot == 0) {
        if (total_micro == 0) return std::vector<int64_t>(shares.size(), 0);
        throw std::invalid_argument("all shares zero but total > 0");
    }
    size_t n = shares.size();
    std::vector<int64_t> out(n, 0);
    std::vector<double> rem(n, 0.0);
    int64_t assigned = 0;
    for (size_t i = 0; i < n; ++i) {
        double exact = double(total_micro) * double(shares[i]) / double(tot);
        out[i] = int64_t(std::floor(exact));
        rem[i] = exact - double(out[i]);
        assigned += out[i];
    }
    int64_t leftover = total_micro - assigned;
    std::vector<size_t> order(n);
    for (size_t i = 0; i < n; ++i) order[i] = i;
    // simple selection sort on remainder (n small in lab; avoids lambda-sort quirks on old g++)
    for (size_t i = 0; i < n; ++i) {
        size_t best = i;
        for (size_t j = i + 1; j < n; ++j) if (rem[order[j]] > rem[order[best]]) best = j;
        size_t tmp = order[i]; order[i] = order[best]; order[best] = tmp;
    }
    for (int64_t k = 0; k < leftover; ++k) out[order[size_t(k)]] += 1;
    return out;
}

// Exact lifetime issued (micro) over heights 1..max_height, O(epochs).
inline int64_t total_issued_micro(int64_t max_height) {
    if (max_height < 1) return 0;
    long double total = 0; // portable accumulation (values < 2^63 but sum path is exact in long double 64-bit mantissa on x86)
    int64_t h = 1;
    while (h <= max_height) {
        int64_t epoch_end = (h / EMISSION_EPOCH_BLOCKS + 1) * EMISSION_EPOCH_BLOCKS - 1;
        if (epoch_end > max_height) epoch_end = max_height;
        total += (long double)(epoch_end - h + 1) * (long double)reward_micro_at_height(h);
        h = epoch_end + 1;
    }
    return int64_t(total);
}

} // namespace aurelia
