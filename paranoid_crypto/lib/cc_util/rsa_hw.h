// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef PARANOID_CRYPTO_LIB_CC_UTIL_RSA_HW_H_
#define PARANOID_CRYPTO_LIB_CC_UTIL_RSA_HW_H_

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace paranoid_crypto::lib::cc_util {

// Candidate most-significant-bit prefix extracted by SearchMsbHammingWeight.
struct MsbCandidate {
  // Number of unknown least-significant bits remaining in p (psize - known).
  int bit_remaining = 0;
  // Combined Hamming weight (or interior zero-bit weight when high_hw is set).
  int weight = 0;
  // Unsigned big-endian representation of the candidate MSB prefix p0.
  // When high_hamming_weight is false, p0 is a floor prefix (p >> bit);
  // when true, p0 is a ceiling prefix ((p >> bit) + 1).
  std::string p0_be;
  // Unsigned big-endian representation of the paired MSB prefix q0.
  std::string q0_be;
};

// Configuration options for SearchMsbHammingWeight.
struct MsbSearchOptions {
  // Searches for high-Hamming-weight factors (few 0-bits) when true, or
  // low-Hamming-weight factors (few 1-bits) when false.
  bool high_hamming_weight = false;
  // Early-abandon step check for normal keys (0 disables early cutoff).
  int64_t cutoff_steps = 25000;
  // Maximum outer Dial pops before stopping the search.
  int64_t max_steps = 5000000;
  // Heuristic linear combination `rem_scale * rem_bits + weight_scale * w`.
  // Default (1, 5) corresponds to W = 5 (<10% per-prime density); (2, 9)
  // corresponds to W = 4.5 (<11.1% density near the Shannon limit).
  int rem_scale = 1;
  int weight_scale = 5;
};

// Outcome of SearchMsbHammingWeight.
struct MsbSearchResult {
  // True when factors were found or when the W = 5 heuristic dropped below the
  // statistical weakness threshold.
  bool potentially_weak = false;
  // Sorted pair of non-trivial big-endian factors [p, q] when n is factored, or
  // empty otherwise.
  std::vector<std::string> factors_be;
  // Minimum unscaled W = 5-equivalent heuristic observed (`rem_bits + 5 * w` at
  // best node).
  int min_heuristic = 0;
  // Up to two candidate MSB prefixes (best prefix score and deepest low-score
  // prefix) for downstream Coppersmith root finding.
  std::vector<MsbCandidate> candidates;
};

// Candidate least-significant-bit suffix pair extracted by
// SearchLsbHammingWeight.
struct LsbCandidate {
  // Number of matched least-significant bits (`m_lsb`).
  int matched_bits = 0;
  // Unsigned big-endian bytes of `x mod 2^matched_bits`.
  std::string x_be;
  // Unsigned big-endian bytes of `y mod 2^matched_bits`.
  std::string y_be;
};

// Configuration options for SearchLsbHammingWeight.
struct LsbSearchOptions {
  // Early-abandon step budget on the 256-bit fast filter (0 disables filter).
  int64_t cutoff_steps = 25000;
  // Maximum outer Dial pops in the full-width 2-adic search.
  int64_t max_steps = 5000000;
  // Heuristic linear combination `rem_scale * (2*psize - b) + weight_scale*hw`.
  int rem_scale = 1;
  int weight_scale = 5;
  // Dense lookback window below `b` for simultaneous (1, 1) carry bits.
  int carry_window = 16;
};

// Outcome of SearchLsbHammingWeight.
struct LsbSearchResult {
  // True when factors were found or when the W = 5 heuristic reached a
  // statistically significant LSB weight deficit.
  bool potentially_weak = false;
  // Sorted pair of non-trivial big-endian factors [p, q] when n is factored, or
  // empty otherwise.
  std::vector<std::string> factors_be;
  // Minimum W = 5-equivalent heuristic `2 * psize - b + 5 * hw` observed.
  int min_heuristic = 0;
  // Valuation `b` at the minimum W = 5 heuristic node.
  int matched_bits_at_min = 0;
  // Up to three trimmed candidate LSB suffix pairs ordered by descending
  // `matched_bits` for downstream Coppersmith root finding.
  std::vector<LsbCandidate> candidates;
};

// Runs Dial's MSB Hamming-weight search on an unsigned big-endian modulus.
MsbSearchResult SearchMsbHammingWeight(std::string_view modulus_be,
                                       const MsbSearchOptions& options = {});

// Runs Dial's 2-adic LSB Hamming-weight search (covering both low-HW and
// high-HW suffixes simultaneously) on an unsigned big-endian modulus.
LsbSearchResult SearchLsbHammingWeight(std::string_view modulus_be,
                                       const LsbSearchOptions& options = {});

}  // namespace paranoid_crypto::lib::cc_util

#endif  // PARANOID_CRYPTO_LIB_CC_UTIL_RSA_HW_H_
