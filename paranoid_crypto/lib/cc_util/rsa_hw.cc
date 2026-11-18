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

#include "paranoid_crypto/lib/cc_util/rsa_hw.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include <gmp.h>
#include <gmpxx.h>

namespace paranoid_crypto::lib::cc_util {
namespace {

static_assert(GMP_NAIL_BITS == 0 && sizeof(mp_limb_t) == sizeof(uint64_t),
              "64-bit nail-free GMP limbs are required.");

constexpr uint32_t kNullIdx = 0xFFFFFFFFu;
// Caps arena size at 32M nodes (~512-640 MiB) so pathological inputs remain
// strictly memory-bounded.
constexpr uint32_t kMaxArenaNodes = 33554432u;

void BytesBeToMpz(std::string_view bytes_be, mpz_t out) {
  if (bytes_be.empty()) {
    mpz_set_ui(out, 0);
    return;
  }
  mpz_import(out, bytes_be.size(), /*order=*/1, /*size=*/1, /*endian=*/1,
             /*nails=*/0, bytes_be.data());
}

std::string MpzToBytesBe(const mpz_t val) {
  if (mpz_sgn(val) <= 0) {
    return {};
  }
  const size_t bits = mpz_sizeinbase(val, 2);
  std::string out((bits + 7) / 8, '\0');
  size_t written = 0;
  mpz_export(out.data(), &written, /*order=*/1, /*size=*/1, /*endian=*/1,
             /*nails=*/0, val);
  out.resize(written);
  return out;
}

inline int MpzBitLength(const mpz_t z) {
  const mp_size_t sz = mpz_size(z);
  if (sz == 0) {
    return 0;
  }
  const uint64_t top = static_cast<uint64_t>(mpz_getlimbn(z, sz - 1));
  return static_cast<int>((sz - 1) * 64 + (64 - __builtin_clzll(top)));
}

inline int BitLength128(unsigned __int128 v) {
  const uint64_t hi = static_cast<uint64_t>(v >> 64);
  if (hi != 0) {
    return 128 - __builtin_clzll(hi);
  }
  const uint64_t lo = static_cast<uint64_t>(v);
  return lo == 0 ? 0 : (64 - __builtin_clzll(lo));
}

void LimbsToMpz(const uint64_t* limbs, int len, mpz_t out) {
  while (len > 0 && limbs[len - 1] == 0) {
    --len;
  }
  if (len <= 0) {
    mpz_set_ui(out, 0);
    return;
  }
  mpz_import(out, static_cast<size_t>(len), /*order=*/-1, sizeof(uint64_t),
             /*endian=*/0, /*nails=*/0, limbs);
}

std::vector<std::string> SortedFactorPair(const mpz_t a, const mpz_t b) {
  if (mpz_cmp(a, b) <= 0) {
    return {MpzToBytesBe(a), MpzToBytesBe(b)};
  }
  return {MpzToBytesBe(b), MpzToBytesBe(a)};
}

std::vector<std::string> SortedFactorPairU64(uint64_t a, uint64_t b) {
  if (a > b) {
    std::swap(a, b);
  }
  mpz_class za;
  mpz_class zb;
  LimbsToMpz(&a, 1, za.get_mpz_t());
  LimbsToMpz(&b, 1, zb.get_mpz_t());
  return {MpzToBytesBe(za.get_mpz_t()), MpzToBytesBe(zb.get_mpz_t())};
}

// Compact 16-byte parent-linked node for SearchMsbHammingWeight.
struct MsbNode {
  uint32_t parent;
  uint32_t next;
  int32_t bit;
  uint16_t w;
  uint8_t op;  // 0: root, 1: (p, q + d), 2: (p + d, q), 3: (p + d, q + d)
  uint8_t pad;
};

void ReconstructMsbPrefixMpz(const std::vector<MsbNode>& arena, uint32_t idx,
                             int psize, bool high_hw, mpz_t p_out, mpz_t q_out,
                             mpz_t top_tmp,
                             std::vector<uint64_t>& limb_p_scratch,
                             std::vector<uint64_t>& limb_q_scratch) {
  const int target_bit = arena[idx].bit;
  const int known = psize - target_bit;
  const int num_limbs = (known >> 6) + 2;
  std::fill_n(limb_p_scratch.data(), num_limbs, 0ULL);
  std::fill_n(limb_q_scratch.data(), num_limbs, 0ULL);

  uint32_t cur = idx;
  while (cur != 0) {
    const MsbNode& node = arena[cur];
    const int pos = node.bit - target_bit;
    const uint64_t mask = uint64_t{1} << (pos & 63);
    if (node.op == 1 || node.op == 3) {
      limb_q_scratch[pos >> 6] |= mask;
    }
    if (node.op == 2 || node.op == 3) {
      limb_p_scratch[pos >> 6] |= mask;
    }
    cur = node.parent;
  }

  if (!high_hw) {
    const int top_pos = known - 1;
    const uint64_t top_mask = uint64_t{1} << (top_pos & 63);
    limb_p_scratch[top_pos >> 6] |= top_mask;
    limb_q_scratch[top_pos >> 6] |= top_mask;
    LimbsToMpz(limb_p_scratch.data(), num_limbs, p_out);
    LimbsToMpz(limb_q_scratch.data(), num_limbs, q_out);
  } else {
    mpz_set_ui(top_tmp, 1);
    mpz_mul_2exp(top_tmp, top_tmp, static_cast<mp_bitcnt_t>(known));
    LimbsToMpz(limb_p_scratch.data(), num_limbs, p_out);
    LimbsToMpz(limb_q_scratch.data(), num_limbs, q_out);
    mpz_sub(p_out, top_tmp, p_out);
    mpz_sub(q_out, top_tmp, q_out);
  }
}

void ReconstructMsbPrefixU64(const std::vector<MsbNode>& arena, uint32_t idx,
                             int psize, bool high_hw, uint64_t& p_out,
                             uint64_t& q_out) {
  const int target_bit = arena[idx].bit;
  const int known = psize - target_bit;
  uint64_t up = 0;
  uint64_t uq = 0;
  uint32_t cur = idx;
  while (cur != 0) {
    const MsbNode& node = arena[cur];
    const int pos = node.bit - target_bit;
    const uint64_t mask = uint64_t{1} << pos;
    if (node.op == 1 || node.op == 3) {
      uq |= mask;
    }
    if (node.op == 2 || node.op == 3) {
      up |= mask;
    }
    cur = node.parent;
  }
  if (!high_hw) {
    const uint64_t top = uint64_t{1} << (known - 1);
    p_out = top | up;
    q_out = top | uq;
  } else {
    const uint64_t top = uint64_t{1} << known;
    p_out = top - up;
    q_out = top - uq;
  }
}

// Unsigned 256-bit integer for the fast LSB filter.
struct U256 {
  uint64_t w[4];
};

inline int Ctz256(const U256& a) {
  for (int i = 0; i < 4; ++i) {
    if (a.w[i] != 0) {
      return i * 64 + __builtin_ctzll(a.w[i]);
    }
  }
  return 256;
}

inline U256 BitSet256(const U256& a, int bit) {
  U256 out = a;
  if (bit < 256) {
    out.w[bit >> 6] |= (uint64_t{1} << (bit & 63));
  }
  return out;
}

inline U256 Add256(const U256& a, const U256& b) {
  U256 out;
  unsigned __int128 carry = 0;
  for (int i = 0; i < 4; ++i) {
    carry += static_cast<unsigned __int128>(a.w[i]) + b.w[i];
    out.w[i] = static_cast<uint64_t>(carry);
    carry >>= 64;
  }
  return out;
}

inline U256 Shr256(const U256& a, int shift) {
  U256 out{{0, 0, 0, 0}};
  if (shift >= 256) {
    return out;
  }
  const int word_shift = shift >> 6;
  const int bit_shift = shift & 63;
  for (int i = 0; i < 4 - word_shift; ++i) {
    uint64_t v = a.w[i + word_shift];
    if (bit_shift != 0) {
      v >>= bit_shift;
      if (i + word_shift + 1 < 4) {
        v |= a.w[i + word_shift + 1] << (64 - bit_shift);
      }
    }
    out.w[i] = v;
  }
  return out;
}

inline int MulSubCtz256(const U256& n256, unsigned __int128 n128, const U256& x,
                        const U256& y) {
  if ((x.w[1] | x.w[2] | x.w[3] | y.w[1] | y.w[2] | y.w[3]) == 0) {
    const unsigned __int128 prod =
        static_cast<unsigned __int128>(x.w[0]) * y.w[0];
    const unsigned __int128 d128 = n128 - prod;
    const uint64_t lo = static_cast<uint64_t>(d128);
    if (lo != 0) {
      return __builtin_ctzll(lo);
    }
    const uint64_t hi = static_cast<uint64_t>(d128 >> 64);
    if (hi != 0) {
      return 64 + __builtin_ctzll(hi);
    }
  }
  uint64_t prod[4] = {0, 0, 0, 0};
  for (int i = 0; i < 4; ++i) {
    if (x.w[i] == 0) continue;
    unsigned __int128 carry = 0;
    for (int j = 0; i + j < 4; ++j) {
      carry += static_cast<unsigned __int128>(x.w[i]) * y.w[j] + prod[i + j];
      prod[i + j] = static_cast<uint64_t>(carry);
      carry >>= 64;
    }
  }
  U256 diff;
  __int128 borrow = 0;
  for (int i = 0; i < 4; ++i) {
    const __int128 acc = static_cast<__int128>(n256.w[i]) - prod[i] - borrow;
    diff.w[i] = static_cast<uint64_t>(acc);
    borrow = -(acc >> 64);
  }
  return Ctz256(diff);
}

struct Lsb256Node {
  uint32_t next;
  uint16_t hw;
  uint16_t start_s;
  uint16_t b;
  U256 x;
  U256 y;
};

// Fast 256-bit masked filter for normal keys (~0.3 ms at cutoff = 25,000).
bool HasPromisingLsb256(const mpz_t n, int psize, int64_t cutoff_steps) {
  U256 n256{{0, 0, 0, 0}};
  const mp_size_t n_sz = mpz_size(n);
  for (int i = 0; i < 4 && i < n_sz; ++i) {
    n256.w[i] = static_cast<uint64_t>(mpz_getlimbn(n, i));
  }
  const unsigned __int128 n128 =
      (static_cast<unsigned __int128>(n256.w[1]) << 64) | n256.w[0];
  U256 diff0 = n256;
  diff0.w[0] -= 1;
  const int b0 = Ctz256(diff0);
  int max_deficit = b0 - 10;
  if (max_deficit >= 16) {
    return true;
  }

  constexpr int kNumBuckets = 640;
  const int base_off = 2 * psize - 256;
  std::vector<uint32_t> bucket_heads(kNumBuckets, kNullIdx);
  std::vector<Lsb256Node> arena;
  arena.reserve(
      static_cast<size_t>(std::min<int64_t>(cutoff_steps * 3 + 16, 300000)));

  const U256 one{{1, 0, 0, 0}};
  int cur_idx = (2 * psize - max_deficit) - base_off;
  arena.push_back(
      Lsb256Node{kNullIdx, 2, 1, static_cast<uint16_t>(b0), one, one});
  bucket_heads[cur_idx] = 0;
  uint32_t queued = 1;
  int64_t steps = 0;
  const int max_useful_idx = 256 + 190;

  while (steps < cutoff_steps && queued > 0) {
    ++steps;
    while (cur_idx < kNumBuckets && bucket_heads[cur_idx] == kNullIdx) {
      ++cur_idx;
    }
    if (cur_idx >= kNumBuckets) {
      return false;
    }
    const uint32_t pop_id = bucket_heads[cur_idx];
    const Lsb256Node node = arena[pop_id];
    bucket_heads[cur_idx] = node.next;
    --queued;

    const int req_deficit = (steps <= 2500) ? 16 : 20;
    const U256 xy_sum = Add256(node.x, node.y);
    const int k_xy = Ctz256(xy_sum);
    const U256 u_xy = Shr256(xy_sum, k_xy);
    const int jx = Ctz256(Add256(u_xy, node.x));
    const int jy = Ctz256(Add256(u_xy, node.y));

    const int c1 = static_cast<int>(node.b) - k_xy;
    const int c2 = c1 - jx;
    const int c3 = c1 - jy;
    int carries[3] = {c1, c2, c3};
    const int num_carries = (c2 == c3) ? 2 : 3;

    const int hw2 = node.hw + 2;
    for (int ci = 0; ci < num_carries; ++ci) {
      const int s_carry = carries[ci];
      if (s_carry >= node.start_s && s_carry < node.b && s_carry < 256) {
        const U256 xn = BitSet256(node.x, s_carry);
        const U256 yn = BitSet256(node.y, s_carry);
        const int bn = MulSubCtz256(n256, n128, xn, yn);
        const int deficit = bn - 5 * hw2;
        if (deficit >= req_deficit || (bn >= 236 && deficit >= 6)) {
          return true;
        }
        const int b_idx = 256 - deficit;
        if (b_idx >= 0 && b_idx <= max_useful_idx && bn < 256 &&
            arena.size() < kMaxArenaNodes) {
          const uint32_t nid = static_cast<uint32_t>(arena.size());
          arena.push_back(Lsb256Node{bucket_heads[b_idx],
                                     static_cast<uint16_t>(hw2),
                                     static_cast<uint16_t>(s_carry + 1),
                                     static_cast<uint16_t>(bn), xn, yn});
          bucket_heads[b_idx] = nid;
          ++queued;
          if (b_idx < cur_idx) {
            cur_idx = b_idx;
          }
          if (deficit > max_deficit) {
            max_deficit = deficit;
          }
        }
      }
    }

    if (node.b < 256) {
      const int hw1 = node.hw + 1;
      const U256 yb = BitSet256(node.y, node.b);
      const bool eq_xy =
          (node.x.w[0] == node.y.w[0] && node.x.w[1] == node.y.w[1] &&
           node.x.w[2] == node.y.w[2] && node.x.w[3] == node.y.w[3]);
      const int num_pairs = eq_xy ? 1 : 2;
      for (int pi = 0; pi < num_pairs; ++pi) {
        const U256 xn = (pi == 0) ? node.x : BitSet256(node.x, node.b);
        const U256 yn = (pi == 0) ? yb : node.y;
        const int bn = MulSubCtz256(n256, n128, xn, yn);
        const int deficit = bn - 5 * hw1;
        if (deficit >= req_deficit || (bn >= 236 && deficit >= 6)) {
          return true;
        }
        const int b_idx = 256 - deficit;
        if (b_idx >= 0 && b_idx <= max_useful_idx && bn < 256 &&
            arena.size() < kMaxArenaNodes) {
          const uint32_t nid = static_cast<uint32_t>(arena.size());
          arena.push_back(Lsb256Node{bucket_heads[b_idx],
                                     static_cast<uint16_t>(hw1),
                                     static_cast<uint16_t>(node.b + 1),
                                     static_cast<uint16_t>(bn), xn, yn});
          bucket_heads[b_idx] = nid;
          ++queued;
          if (b_idx < cur_idx) {
            cur_idx = b_idx;
          }
          if (deficit > max_deficit) {
            max_deficit = deficit;
          }
        }
      }
    }
  }
  return false;
}

// Compact 20-byte parent-linked node for SearchLsbHammingWeight.
struct LsbNode {
  uint32_t parent;
  uint32_t next;
  uint16_t hw;
  uint16_t start_s;
  uint16_t b;
  uint16_t bit_x;  // 0xFFFF when unchanged
  uint16_t bit_y;  // 0xFFFF when unchanged
};

constexpr uint16_t kNoBit = 0xFFFFu;

void ReconstructLsbPairLimbs(const std::vector<LsbNode>& arena, uint32_t idx,
                             std::vector<uint64_t>& x_limbs, int& x_len,
                             std::vector<uint64_t>& y_limbs, int& y_len) {
  std::fill(x_limbs.begin(), x_limbs.end(), 0);
  std::fill(y_limbs.begin(), y_limbs.end(), 0);
  x_limbs[0] = 1;
  y_limbs[0] = 1;
  int max_bx = 0;
  int max_by = 0;
  uint32_t cur = idx;
  while (cur != 0) {
    const LsbNode& node = arena[cur];
    if (node.bit_x != kNoBit) {
      x_limbs[node.bit_x >> 6] |= (uint64_t{1} << (node.bit_x & 63));
      if (node.bit_x > max_bx) max_bx = node.bit_x;
    }
    if (node.bit_y != kNoBit) {
      y_limbs[node.bit_y >> 6] |= (uint64_t{1} << (node.bit_y & 63));
      if (node.bit_y > max_by) max_by = node.bit_y;
    }
    cur = node.parent;
  }
  x_len = (max_bx >> 6) + 1;
  y_len = (max_by >> 6) + 1;
}

std::vector<std::string> CheckDirectLsbFactors(const mpz_t n, int psize,
                                               const mpz_t x, const mpz_t y,
                                               mpz_t prod_tmp, mpz_t top_tmp,
                                               mpz_t px_tmp, mpz_t qy_tmp) {
  if (mpz_cmp_ui(x, 1) > 0 && mpz_cmp_ui(y, 1) > 0) {
    mpz_mul(prod_tmp, x, y);
    if (mpz_cmp(prod_tmp, n) == 0) {
      return SortedFactorPair(x, y);
    }
  }
  for (int kp : {psize - 1, psize, psize + 1}) {
    if (kp <= 1) continue;
    mpz_set_ui(top_tmp, 1);
    mpz_mul_2exp(top_tmp, top_tmp, static_cast<mp_bitcnt_t>(kp));
    if (mpz_cmp(x, top_tmp) < 0 && mpz_cmp(y, top_tmp) < 0) {
      mpz_sub(px_tmp, top_tmp, x);
      mpz_sub(qy_tmp, top_tmp, y);
      if (mpz_cmp_ui(px_tmp, 1) > 0 && mpz_cmp_ui(qy_tmp, 1) > 0) {
        mpz_mul(prod_tmp, px_tmp, qy_tmp);
        if (mpz_cmp(prod_tmp, n) == 0) {
          return SortedFactorPair(px_tmp, qy_tmp);
        }
      }
    }
  }
  return {};
}

inline uint64_t GetShiftedLimb(const uint64_t* arr, int arr_len, int shift,
                               int limb_idx) {
  const int word_shift = shift >> 6;
  const int bit_shift = shift & 63;
  const int idx = limb_idx - word_shift;
  if (idx < 0) return 0;
  uint64_t val = (idx < arr_len) ? arr[idx] : 0;
  if (bit_shift != 0 && idx - 1 >= 0 && idx - 1 < arr_len) {
    val = (val << bit_shift) | (arr[idx - 1] >> (64 - bit_shift));
  } else if (bit_shift != 0) {
    val <<= bit_shift;
  }
  return val;
}

inline int CtzLimbs(const uint64_t* arr, int len) {
  for (int i = 0; i < len; ++i) {
    if (arr[i] != 0) {
      return i * 64 + __builtin_ctzll(arr[i]);
    }
  }
  return len * 64;
}

// Computes min(max_b, v_2((n - x*y) - ((x+y)<<s + (1<<(2s))))) without
// multiplying x_n * y_n.
inline int ScanValuationCarry(const uint64_t* base_diff, int total_limbs,
                              const uint64_t* xy_sum, int xy_sum_len, int s,
                              int max_b) {
  const int start_limb = s >> 6;
  const int max_limb = std::min(total_limbs - 1, (max_b >> 6) + 1);
  const int two_s_limb = (2 * s) >> 6;
  const uint64_t two_s_mask = uint64_t{1} << ((2 * s) & 63);
  __int128 borrow = 0;
  for (int i = start_limb; i <= max_limb; ++i) {
    const uint64_t sub1 = GetShiftedLimb(xy_sum, xy_sum_len, s, i);
    const uint64_t sub2 = (i == two_s_limb) ? two_s_mask : 0;
    const __int128 acc = static_cast<__int128>(base_diff[i]) -
                         static_cast<__int128>(sub1) -
                         static_cast<__int128>(sub2) - borrow;
    const uint64_t diff_limb = static_cast<uint64_t>(acc);
    if (diff_limb != 0) {
      const int v = i * 64 + __builtin_ctzll(diff_limb);
      return v > max_b ? max_b : v;
    }
    borrow = -(acc >> 64);
  }
  return max_b;
}

// Computes min(max_b, v_2((n - x*y) - (term << b))) without multiplying.
inline int ScanValuationSingle(const uint64_t* base_diff, int total_limbs,
                               const uint64_t* term, int term_len, int b,
                               int max_b) {
  const int start_limb = b >> 6;
  const int max_limb = std::min(total_limbs - 1, (max_b >> 6) + 1);
  __int128 borrow = 0;
  for (int i = start_limb; i <= max_limb; ++i) {
    const uint64_t sub = GetShiftedLimb(term, term_len, b, i);
    const __int128 acc = static_cast<__int128>(base_diff[i]) -
                         static_cast<__int128>(sub) - borrow;
    const uint64_t diff_limb = static_cast<uint64_t>(acc);
    if (diff_limb != 0) {
      const int v = i * 64 + __builtin_ctzll(diff_limb);
      return v > max_b ? max_b : v;
    }
    borrow = -(acc >> 64);
  }
  return max_b;
}

}  // namespace

MsbSearchResult SearchMsbHammingWeight(std::string_view modulus_be,
                                       const MsbSearchOptions& options) {
  MsbSearchResult result;
  mpz_class n;
  BytesBeToMpz(modulus_be, n.get_mpz_t());
  if (mpz_cmp_ui(n.get_mpz_t(), 4) < 0) {
    return result;
  }

  const int n_bits = MpzBitLength(n.get_mpz_t());
  const int psize = (n_bits + 1) / 2;
  if (psize >= 32760) {
    return result;
  }
  const bool high_hw = options.high_hamming_weight;
  const int rem_scale = std::max(1, options.rem_scale);
  const int weight_scale = std::max(1, options.weight_scale);
  const bool is_w5 = (rem_scale == 1 && weight_scale == 5);

  const int base_cutoff_v5 = high_hw ? (2 * psize - 4) : n_bits;
  const int threshold_weak_v5 = high_hw ? (2 * psize - 16) : (n_bits - 12);
  const int d = high_hw ? -1 : 1;
  const int bound_adj = high_hw ? -3 : 1;

  mpz_class rem_source;
  mpz_class rem_init;
  mpz_realloc2(rem_source.get_mpz_t(),
               static_cast<mp_bitcnt_t>(2 * psize + 64));
  mpz_realloc2(rem_init.get_mpz_t(), static_cast<mp_bitcnt_t>(2 * psize + 64));
  if (high_hw) {
    mpz_set_ui(rem_source.get_mpz_t(), 1);
    mpz_mul_2exp(rem_source.get_mpz_t(), rem_source.get_mpz_t(),
                 static_cast<mp_bitcnt_t>(2 * psize));
    mpz_sub(rem_source.get_mpz_t(), rem_source.get_mpz_t(), n.get_mpz_t());
    mpz_set(rem_init.get_mpz_t(), rem_source.get_mpz_t());
  } else {
    mpz_set(rem_source.get_mpz_t(), n.get_mpz_t());
    mpz_set_ui(rem_init.get_mpz_t(), 1);
    mpz_mul_2exp(rem_init.get_mpz_t(), rem_init.get_mpz_t(),
                 static_cast<mp_bitcnt_t>(2 * (psize - 1)));
    mpz_sub(rem_init.get_mpz_t(), n.get_mpz_t(), rem_init.get_mpz_t());
  }

  std::vector<uint8_t> limbs(static_cast<size_t>(psize), 0);
  const mp_size_t src_sz = mpz_size(rem_source.get_mpz_t());
  for (int b = 0; b < psize; ++b) {
    const int bit_pos = 2 * b;
    const mp_size_t limb_i = bit_pos >> 6;
    if (limb_i < src_sz) {
      const uint64_t limb_w =
          static_cast<uint64_t>(mpz_getlimbn(rem_source.get_mpz_t(), limb_i));
      limbs[b] = static_cast<uint8_t>((limb_w >> (bit_pos & 63)) & 3u);
    }
  }

  const int init_rem_bits = MpzBitLength(rem_init.get_mpz_t());
  int min_v5 = init_rem_bits + 10;
  int cur_v = rem_scale * init_rem_bits + 2 * weight_scale;
  const int max_bucket =
      rem_scale * (2 * psize + 8) + weight_scale * 2 * psize + 64;
  std::vector<uint32_t> bucket_heads(static_cast<size_t>(max_bucket + 1),
                                     kNullIdx);

  std::vector<MsbNode> arena;
  arena.reserve(static_cast<size_t>(std::min<int64_t>(
      options.cutoff_steps > 0 ? options.cutoff_steps * 3 + 64 : 65536,
      262144)));
  arena.push_back(MsbNode{0, kNullIdx, psize - 1, 2, 0, 0});
  bucket_heads[cur_v] = 0;
  uint32_t queued = 1;

  int best_ps = rem_scale * psize + weight_scale * 8;
  uint32_t best_node_idx = 0;
  int deepest_ps = best_ps;
  int deepest_bit = psize - 1;
  uint32_t deepest_node_idx = 0;
  int deepest_push_bit = psize - 1;
  uint32_t deepest_push_idx = 0;

  const size_t p_limbs_cap = static_cast<size_t>((psize >> 6) + 4);
  std::vector<uint64_t> limb_p_scratch(p_limbs_cap, 0);
  std::vector<uint64_t> limb_q_scratch(p_limbs_cap, 0);

  const mp_bitcnt_t mpz_cap = static_cast<mp_bitcnt_t>(2 * psize + 128);
  mpz_class p_mpz, q_mpz, rem_mpz, rem0_mpz, bound_mpz, prod_mpz, top_mpz;
  for (mpz_class* z :
       {&p_mpz, &q_mpz, &rem_mpz, &rem0_mpz, &bound_mpz, &prod_mpz, &top_mpz}) {
    mpz_realloc2(z->get_mpz_t(), mpz_cap);
  }

  int64_t steps = 0;
  const int64_t cutoff = options.cutoff_steps;
  const int cutoff_v5 =
      (cutoff > 0 && cutoff <= 2500) ? base_cutoff_v5 : (base_cutoff_v5 - 4);
  const int64_t secondary_cutoff = (cutoff > 2500) ? (cutoff * 8) : 0;

  auto push_child = [&](uint32_t parent_idx, int bit, uint16_t w_new,
                        uint8_t op, int rem0_bits) {
    const int v_new = rem_scale * (rem0_bits + 2 * bit) + weight_scale * w_new;
    const int v5_new = rem0_bits + 2 * bit + 5 * static_cast<int>(w_new);
    if (v5_new < min_v5) {
      min_v5 = v5_new;
    }
    if (v_new < 0 || v_new > max_bucket || arena.size() >= kMaxArenaNodes) {
      return;
    }
    const uint32_t nid = static_cast<uint32_t>(arena.size());
    arena.push_back(
        MsbNode{parent_idx, bucket_heads[v_new], bit, w_new, op, 0});
    bucket_heads[v_new] = nid;
    ++queued;
    if (v_new < cur_v) {
      cur_v = v_new;
    }
    if (v5_new <= threshold_weak_v5 && bit < deepest_push_bit) {
      deepest_push_bit = bit;
      deepest_push_idx = nid;
    }
  };

  while (steps < options.max_steps && queued > 0) {
    ++steps;
    if (cutoff > 0 && steps == cutoff && min_v5 >= cutoff_v5) {
      result.min_heuristic = min_v5;
      return result;
    }
    if (secondary_cutoff > 0 && steps == secondary_cutoff &&
        min_v5 >= base_cutoff_v5 - 8) {
      result.min_heuristic = min_v5;
      return result;
    }
    while (cur_v <= max_bucket && bucket_heads[cur_v] == kNullIdx) {
      ++cur_v;
    }
    if (cur_v > max_bucket) {
      break;
    }
    const uint32_t pop_idx = bucket_heads[cur_v];
    const MsbNode popped = arena[pop_idx];
    bucket_heads[cur_v] = popped.next;
    --queued;

    const int ps =
        rem_scale * popped.bit + weight_scale * static_cast<int>(popped.w);
    if (ps < best_ps ||
        (ps == best_ps && popped.bit < arena[best_node_idx].bit)) {
      best_ps = ps;
      best_node_idx = pop_idx;
    }
    if (ps <= best_ps + 12 * rem_scale &&
        (deepest_ps > best_ps + 12 * rem_scale || popped.bit < deepest_bit)) {
      deepest_ps = ps;
      deepest_bit = popped.bit;
      deepest_node_idx = pop_idx;
    }

    int bit = popped.bit;
    const uint16_t w = popped.w;
    bool need_mpz_spine = true;

    // 64-bit / 128-bit register fast path for the top 62 MSB bits (covers 100%
    // of normal-key cutoff steps without touching GMP limbs).
    if (psize - bit <= 61) {
      uint64_t p64 = 0;
      uint64_t q64 = 0;
      ReconstructMsbPrefixU64(arena, pop_idx, psize, high_hw, p64, q64);
      // Extract (rem_source >> (2 * bit)) into unsigned __int128 if it fits.
      const int shift_bits = 2 * bit;
      const int top_rem_bits = (2 * psize) - shift_bits;
      if (top_rem_bits <= 124) {
        const int word_idx = shift_bits >> 6;
        const int bit_off = shift_bits & 63;
        auto get_src = [&](int idx) -> uint64_t {
          return (idx >= 0 && idx < src_sz)
                     ? static_cast<uint64_t>(
                           mpz_getlimbn(rem_source.get_mpz_t(), idx))
                     : 0ULL;
        };
        const uint64_t w0 = get_src(word_idx);
        const uint64_t w1 = get_src(word_idx + 1);
        const uint64_t w2 = get_src(word_idx + 2);
        unsigned __int128 src_top;
        if (bit_off == 0) {
          src_top = (static_cast<unsigned __int128>(w1) << 64) | w0;
        } else {
          const uint64_t lo = (w0 >> bit_off) | (w1 << (64 - bit_off));
          const uint64_t hi = (w1 >> bit_off) | (w2 << (64 - bit_off));
          src_top = (static_cast<unsigned __int128>(hi) << 64) | lo;
        }
        const unsigned __int128 pq128 =
            static_cast<unsigned __int128>(p64) * q64;
        unsigned __int128 rem128;
        if (!high_hw) {
          rem128 = src_top - pq128;
        } else {
          const int known = psize - bit;
          const unsigned __int128 top_sq = static_cast<unsigned __int128>(1)
                                           << (2 * known);
          rem128 = src_top - (top_sq - pq128);
        }

        need_mpz_spine = false;
        while (bit >= 1) {
          if ((psize - bit) >= 61 || (rem128 >> 122) != 0) {
            // Seamlessly hand off current (bit, p64, q64, rem128) to GMP spine.
            mpz_import(p_mpz.get_mpz_t(), 1, -1, sizeof(uint64_t), 0, 0, &p64);
            mpz_import(q_mpz.get_mpz_t(), 1, -1, sizeof(uint64_t), 0, 0, &q64);
            uint64_t r_words[2] = {static_cast<uint64_t>(rem128),
                                   static_cast<uint64_t>(rem128 >> 64)};
            mpz_import(rem_mpz.get_mpz_t(), 2, -1, sizeof(uint64_t), 0, 0,
                       r_words);
            need_mpz_spine = true;
            break;
          }
          p64 <<= 1;
          q64 <<= 1;
          --bit;
          rem128 = (rem128 << 2) | limbs[bit];
          if (rem128 < p64) {
            if (high_hw && bit == 0 && rem128 == 0) {
              result.potentially_weak = true;
              result.factors_be = SortedFactorPairU64(p64, q64);
              result.min_heuristic = 0;
              return result;
            }
            continue;
          }
          const unsigned __int128 bound128 = static_cast<unsigned __int128>(
              static_cast<__int128>(p64) + static_cast<__int128>(q64) +
              bound_adj);
          // Branch 1: (p, q + d)
          unsigned __int128 rem0 = rem128 - p64;
          if (bit != 0) {
            if (rem0 <= bound128 && (!high_hw || p64 < q64)) {
              push_child(pop_idx, bit, w + 1, 1, BitLength128(rem0));
            }
          } else if (rem0 == 0 && (!high_hw || p64 < q64)) {
            result.potentially_weak = true;
            result.factors_be = SortedFactorPairU64(
                p64, static_cast<uint64_t>(static_cast<int64_t>(q64) + d));
            result.min_heuristic = 0;
            return result;
          }

          // Branch 2: (p + d, q)
          if (rem128 < q64) {
            continue;
          }
          rem0 = rem128 - q64;
          if (bit != 0) {
            if (rem0 <= bound128 && (high_hw || p64 < q64)) {
              push_child(pop_idx, bit, w + 1, 2, BitLength128(rem0));
            }
          } else if (rem0 == 0 && (high_hw || p64 < q64)) {
            result.potentially_weak = true;
            result.factors_be = SortedFactorPairU64(
                static_cast<uint64_t>(static_cast<int64_t>(p64) + d), q64);
            result.min_heuristic = 0;
            return result;
          }

          // Branch 3: (p + d, q + d)
          const __int128 rem0_signed =
              static_cast<__int128>(rem0) - static_cast<__int128>(p64) - d;
          if (rem0_signed < 0) {
            continue;
          }
          rem0 = static_cast<unsigned __int128>(rem0_signed);
          const unsigned __int128 bound3 = static_cast<unsigned __int128>(
              static_cast<__int128>(bound128) + d);
          if (bit != 0) {
            if (rem0 <= bound3) {
              push_child(pop_idx, bit, w + 2, 3, BitLength128(rem0));
            }
          } else if (rem0 == 0) {
            result.potentially_weak = true;
            result.factors_be = SortedFactorPairU64(
                static_cast<uint64_t>(static_cast<int64_t>(p64) + d),
                static_cast<uint64_t>(static_cast<int64_t>(q64) + d));
            result.min_heuristic = 0;
            return result;
          }
          if (high_hw || rem0 > 0) {
            break;
          }
        }
        if (!need_mpz_spine) {
          continue;
        }
      }
    }

    if (bit == popped.bit) {
      ReconstructMsbPrefixMpz(arena, pop_idx, psize, high_hw, p_mpz.get_mpz_t(),
                              q_mpz.get_mpz_t(), top_mpz.get_mpz_t(),
                              limb_p_scratch, limb_q_scratch);
      mpz_tdiv_q_2exp(rem_mpz.get_mpz_t(), rem_source.get_mpz_t(),
                      static_cast<mp_bitcnt_t>(2 * bit));
      mpz_mul(prod_mpz.get_mpz_t(), p_mpz.get_mpz_t(), q_mpz.get_mpz_t());
      if (!high_hw) {
        mpz_sub(rem_mpz.get_mpz_t(), rem_mpz.get_mpz_t(), prod_mpz.get_mpz_t());
      } else {
        mpz_set_ui(top_mpz.get_mpz_t(), 1);
        mpz_mul_2exp(top_mpz.get_mpz_t(), top_mpz.get_mpz_t(),
                     static_cast<mp_bitcnt_t>(2 * (psize - bit)));
        mpz_sub(top_mpz.get_mpz_t(), top_mpz.get_mpz_t(), prod_mpz.get_mpz_t());
        mpz_sub(rem_mpz.get_mpz_t(), rem_mpz.get_mpz_t(), top_mpz.get_mpz_t());
      }
    }

    while (bit >= 1) {
      mpz_mul_2exp(p_mpz.get_mpz_t(), p_mpz.get_mpz_t(), 1);
      mpz_mul_2exp(q_mpz.get_mpz_t(), q_mpz.get_mpz_t(), 1);
      --bit;
      mpz_mul_2exp(rem_mpz.get_mpz_t(), rem_mpz.get_mpz_t(), 2);
      if (limbs[bit] != 0) {
        mpz_add_ui(rem_mpz.get_mpz_t(), rem_mpz.get_mpz_t(), limbs[bit]);
      }

      if (mpz_cmp(rem_mpz.get_mpz_t(), p_mpz.get_mpz_t()) < 0) {
        if (high_hw && bit == 0 && mpz_sgn(rem_mpz.get_mpz_t()) == 0) {
          result.potentially_weak = true;
          result.factors_be =
              SortedFactorPair(p_mpz.get_mpz_t(), q_mpz.get_mpz_t());
          result.min_heuristic = 0;
          return result;
        }
        continue;
      }

      mpz_add(bound_mpz.get_mpz_t(), p_mpz.get_mpz_t(), q_mpz.get_mpz_t());
      if (bound_adj > 0) {
        mpz_add_ui(bound_mpz.get_mpz_t(), bound_mpz.get_mpz_t(),
                   static_cast<unsigned long>(bound_adj));
      } else {
        mpz_sub_ui(bound_mpz.get_mpz_t(), bound_mpz.get_mpz_t(),
                   static_cast<unsigned long>(-bound_adj));
      }
      const bool p_lt_q = mpz_cmp(p_mpz.get_mpz_t(), q_mpz.get_mpz_t()) < 0;

      // Branch 1: (p, q + d)
      mpz_sub(rem0_mpz.get_mpz_t(), rem_mpz.get_mpz_t(), p_mpz.get_mpz_t());
      if (bit != 0) {
        if (mpz_cmp(rem0_mpz.get_mpz_t(), bound_mpz.get_mpz_t()) <= 0 &&
            (!high_hw || p_lt_q)) {
          push_child(pop_idx, bit, w + 1, 1,
                     MpzBitLength(rem0_mpz.get_mpz_t()));
        }
      } else if (mpz_sgn(rem0_mpz.get_mpz_t()) == 0 && (!high_hw || p_lt_q)) {
        if (d > 0) {
          mpz_add_ui(q_mpz.get_mpz_t(), q_mpz.get_mpz_t(), 1);
        } else {
          mpz_sub_ui(q_mpz.get_mpz_t(), q_mpz.get_mpz_t(), 1);
        }
        result.potentially_weak = true;
        result.factors_be =
            SortedFactorPair(p_mpz.get_mpz_t(), q_mpz.get_mpz_t());
        result.min_heuristic = 0;
        return result;
      }

      // Branch 2: (p + d, q)
      mpz_sub(rem0_mpz.get_mpz_t(), rem_mpz.get_mpz_t(), q_mpz.get_mpz_t());
      if (mpz_sgn(rem0_mpz.get_mpz_t()) < 0) {
        continue;
      }
      if (bit != 0) {
        if (mpz_cmp(rem0_mpz.get_mpz_t(), bound_mpz.get_mpz_t()) <= 0 &&
            (high_hw || p_lt_q)) {
          push_child(pop_idx, bit, w + 1, 2,
                     MpzBitLength(rem0_mpz.get_mpz_t()));
        }
      } else if (mpz_sgn(rem0_mpz.get_mpz_t()) == 0 && (high_hw || p_lt_q)) {
        if (d > 0) {
          mpz_add_ui(p_mpz.get_mpz_t(), p_mpz.get_mpz_t(), 1);
        } else {
          mpz_sub_ui(p_mpz.get_mpz_t(), p_mpz.get_mpz_t(), 1);
        }
        result.potentially_weak = true;
        result.factors_be =
            SortedFactorPair(p_mpz.get_mpz_t(), q_mpz.get_mpz_t());
        result.min_heuristic = 0;
        return result;
      }

      // Branch 3: (p + d, q + d)
      mpz_sub(rem0_mpz.get_mpz_t(), rem0_mpz.get_mpz_t(), p_mpz.get_mpz_t());
      if (d > 0) {
        mpz_sub_ui(rem0_mpz.get_mpz_t(), rem0_mpz.get_mpz_t(), 1);
      } else {
        mpz_add_ui(rem0_mpz.get_mpz_t(), rem0_mpz.get_mpz_t(), 1);
      }
      if (mpz_sgn(rem0_mpz.get_mpz_t()) < 0) {
        continue;
      }
      if (bit != 0) {
        if (d > 0) {
          mpz_add_ui(bound_mpz.get_mpz_t(), bound_mpz.get_mpz_t(), 1);
        } else {
          mpz_sub_ui(bound_mpz.get_mpz_t(), bound_mpz.get_mpz_t(), 1);
        }
        if (mpz_cmp(rem0_mpz.get_mpz_t(), bound_mpz.get_mpz_t()) <= 0) {
          push_child(pop_idx, bit, w + 2, 3,
                     MpzBitLength(rem0_mpz.get_mpz_t()));
        }
      } else if (mpz_sgn(rem0_mpz.get_mpz_t()) == 0) {
        if (d > 0) {
          mpz_add_ui(p_mpz.get_mpz_t(), p_mpz.get_mpz_t(), 1);
          mpz_add_ui(q_mpz.get_mpz_t(), q_mpz.get_mpz_t(), 1);
        } else {
          mpz_sub_ui(p_mpz.get_mpz_t(), p_mpz.get_mpz_t(), 1);
          mpz_sub_ui(q_mpz.get_mpz_t(), q_mpz.get_mpz_t(), 1);
        }
        result.potentially_weak = true;
        result.factors_be =
            SortedFactorPair(p_mpz.get_mpz_t(), q_mpz.get_mpz_t());
        result.min_heuristic = 0;
        return result;
      }

      if (high_hw || mpz_sgn(rem0_mpz.get_mpz_t()) > 0) {
        break;
      }
    }
  }

  result.min_heuristic = min_v5;
  result.potentially_weak = is_w5 && (min_v5 <= threshold_weak_v5);

  uint32_t cand_indices[3] = {best_node_idx, deepest_node_idx,
                              deepest_push_idx};
  for (uint32_t c_idx : cand_indices) {
    const MsbNode& cn = arena[c_idx];
    if (psize - cn.bit < 24) {
      continue;
    }
    ReconstructMsbPrefixMpz(arena, c_idx, psize, high_hw, p_mpz.get_mpz_t(),
                            q_mpz.get_mpz_t(), top_mpz.get_mpz_t(),
                            limb_p_scratch, limb_q_scratch);
    std::string p_be = MpzToBytesBe(p_mpz.get_mpz_t());
    std::string q_be = MpzToBytesBe(q_mpz.get_mpz_t());
    bool dup = false;
    for (const MsbCandidate& existing : result.candidates) {
      if (existing.bit_remaining == cn.bit && existing.p0_be == p_be &&
          existing.q0_be == q_be) {
        dup = true;
        break;
      }
    }
    if (!dup) {
      result.candidates.push_back(MsbCandidate{
          cn.bit, static_cast<int>(cn.w), std::move(p_be), std::move(q_be)});
    }
  }
  return result;
}

LsbSearchResult SearchLsbHammingWeight(std::string_view modulus_be,
                                       const LsbSearchOptions& options) {
  LsbSearchResult result;
  mpz_class n;
  BytesBeToMpz(modulus_be, n.get_mpz_t());
  if (mpz_cmp_ui(n.get_mpz_t(), 4) < 0 || mpz_tstbit(n.get_mpz_t(), 0) == 0) {
    return result;
  }

  const int n_bits = MpzBitLength(n.get_mpz_t());
  const int psize = (n_bits + 1) / 2;
  if (psize >= 32760) {
    return result;
  }
  const int rem_scale = std::max(1, options.rem_scale);
  const int weight_scale = std::max(1, options.weight_scale);
  const bool is_w5 = (rem_scale == 1 && weight_scale == 5);
  const int carry_window = std::clamp(options.carry_window, 4, 28);

  mpz_class one_mpz;
  mpz_set_ui(one_mpz.get_mpz_t(), 1);
  mpz_class prod_tmp;
  mpz_class top_tmp;
  mpz_class px_tmp;
  mpz_class qy_tmp;
  mpz_class x_cand_mpz;
  mpz_class y_cand_mpz;

  std::vector<std::string> direct0 = CheckDirectLsbFactors(
      n.get_mpz_t(), psize, one_mpz.get_mpz_t(), one_mpz.get_mpz_t(),
      prod_tmp.get_mpz_t(), top_tmp.get_mpz_t(), px_tmp.get_mpz_t(),
      qy_tmp.get_mpz_t());
  if (!direct0.empty()) {
    result.potentially_weak = true;
    result.factors_be = std::move(direct0);
    result.matched_bits_at_min = psize;
    return result;
  }

  if (options.cutoff_steps > 0 && psize >= 128 && is_w5 &&
      !HasPromisingLsb256(n.get_mpz_t(), psize, options.cutoff_steps)) {
    result.min_heuristic = 2 * psize + 8;
    result.matched_bits_at_min = 1;
    return result;
  }

  const int max_b = psize + 1;
  const int total_limbs = (2 * psize) / 64 + 4;
  const int p_limbs_cap = psize / 64 + 3;

  std::vector<uint64_t> n_limbs(static_cast<size_t>(total_limbs), 0);
  const mp_size_t n_sz = mpz_size(n.get_mpz_t());
  for (mp_size_t i = 0; i < n_sz && i < total_limbs; ++i) {
    n_limbs[i] = static_cast<uint64_t>(mpz_getlimbn(n.get_mpz_t(), i));
  }

  mpz_class n_minus_1;
  mpz_sub_ui(n_minus_1.get_mpz_t(), n.get_mpz_t(), 1);
  const mp_bitcnt_t raw_b0 = mpz_scan1(n_minus_1.get_mpz_t(), 0);
  const int b0 = (raw_b0 == ~static_cast<mp_bitcnt_t>(0) ||
                  raw_b0 > static_cast<mp_bitcnt_t>(max_b))
                     ? max_b
                     : static_cast<int>(raw_b0);

  int min_v5 = 2 * psize - b0 + 10;
  int b_at_min_v5 = b0;
  const int max_v_cap = rem_scale * (2 * psize + 80);
  int min_scaled_v =
      std::min(max_v_cap, rem_scale * (2 * psize - b0) + 2 * weight_scale);

  // FIFO per-bucket queues via head/tail indices into `arena`.
  std::vector<uint32_t> bucket_heads(static_cast<size_t>(max_v_cap + 1),
                                     kNullIdx);
  std::vector<uint32_t> bucket_tails(static_cast<size_t>(max_v_cap + 1),
                                     kNullIdx);
  std::vector<int64_t> pops_at_v(static_cast<size_t>(max_v_cap + 1), 0);

  std::vector<LsbNode> arena;
  arena.reserve(65536);
  arena.push_back(
      LsbNode{0, kNullIdx, 2, 1, static_cast<uint16_t>(b0), kNoBit, kNoBit});
  bucket_heads[min_scaled_v] = 0;
  bucket_tails[min_scaled_v] = 0;
  uint32_t queued = 1;

  uint32_t best_minv_idx = 0;
  uint32_t deepest_good_idx = 0;
  int deepest_good_b = b0;

  std::vector<uint64_t> x_limbs(static_cast<size_t>(p_limbs_cap), 0);
  std::vector<uint64_t> y_limbs(static_cast<size_t>(p_limbs_cap), 0);
  std::vector<uint64_t> xy_sum_limbs(static_cast<size_t>(p_limbs_cap + 1), 0);
  std::vector<uint64_t> u_xy_limbs(static_cast<size_t>(p_limbs_cap + 1), 0);
  std::vector<uint64_t> tmp_sum_limbs(static_cast<size_t>(p_limbs_cap + 2), 0);
  std::vector<uint64_t> xy_prod_limbs(static_cast<size_t>(total_limbs), 0);
  std::vector<uint64_t> base_diff_limbs(static_cast<size_t>(total_limbs), 0);

  int64_t steps = 0;
  int cur_v = min_scaled_v;
  const int64_t pass_caps[4] = {128, 1024, 8192, options.max_steps};
  const int min_weak_b = std::min(96, std::max(16, psize / 2));

  auto enqueue_lsb = [&](uint32_t parent_idx, uint16_t hw_new, uint16_t start_s,
                         int bn, uint16_t bx, uint16_t by, int64_t pass_cap) {
    const int v_scaled =
        rem_scale * (2 * psize - bn) + weight_scale * static_cast<int>(hw_new);
    const int v5 = 2 * psize - bn + 5 * static_cast<int>(hw_new);
    if (v5 < min_v5) {
      min_v5 = v5;
      b_at_min_v5 = bn;
    }
    if (v_scaled < 0 || v_scaled > max_v_cap) {
      return;
    }
    uint32_t nid = kNullIdx;
    if ((bn <= psize || v5 < 2 * psize - 16 || v5 <= min_v5) &&
        arena.size() < kMaxArenaNodes) {
      nid = static_cast<uint32_t>(arena.size());
      arena.push_back(LsbNode{parent_idx, kNullIdx, hw_new, start_s,
                              static_cast<uint16_t>(bn), bx, by});
      if (bn <= psize) {
        if (bucket_heads[v_scaled] == kNullIdx) {
          bucket_heads[v_scaled] = nid;
          bucket_tails[v_scaled] = nid;
        } else {
          arena[bucket_tails[v_scaled]].next = nid;
          bucket_tails[v_scaled] = nid;
        }
        ++queued;
        if (v_scaled < cur_v && pops_at_v[v_scaled] < pass_cap) {
          cur_v = v_scaled;
        }
        if (v_scaled < min_scaled_v) {
          min_scaled_v = v_scaled;
        }
      }
    }
    if (nid != kNullIdx) {
      if (v5 == min_v5 && bn == b_at_min_v5) {
        best_minv_idx = nid;
      }
      if (v5 < 2 * psize - 16 && bn > deepest_good_b) {
        deepest_good_b = bn;
        deepest_good_idx = nid;
      }
    }
  };

  for (int64_t pass_cap : pass_caps) {
    cur_v = std::min({cur_v, min_scaled_v, max_v_cap});
    while (steps < options.max_steps && queued > 0) {
      if (psize < 128 && options.cutoff_steps > 0 &&
          steps == options.cutoff_steps && min_v5 >= 2 * psize) {
        result.min_heuristic = min_v5;
        result.matched_bits_at_min = b_at_min_v5;
        return result;
      }
      if (options.cutoff_steps > 0 && steps == 10 * options.cutoff_steps &&
          min_v5 > 2 * psize - 24) {
        result.min_heuristic = min_v5;
        result.matched_bits_at_min = b_at_min_v5;
        return result;
      }
      while (cur_v <= max_v_cap && (bucket_heads[cur_v] == kNullIdx ||
                                    pops_at_v[cur_v] >= pass_cap)) {
        ++cur_v;
      }
      if (cur_v > max_v_cap) {
        break;
      }
      ++steps;
      ++pops_at_v[cur_v];
      const uint32_t pop_idx = bucket_heads[cur_v];
      const LsbNode node = arena[pop_idx];
      bucket_heads[cur_v] = node.next;
      if (bucket_heads[cur_v] == kNullIdx) {
        bucket_tails[cur_v] = kNullIdx;
      }
      --queued;

      int x_len = 1;
      int y_len = 1;
      ReconstructLsbPairLimbs(arena, pop_idx, x_limbs, x_len, y_limbs, y_len);

      // Compute base_diff = n - x * y once in two's-complement limbs.
      std::fill(xy_prod_limbs.begin(), xy_prod_limbs.end(), 0);
      if (x_len >= y_len) {
        mpn_mul(reinterpret_cast<mp_ptr>(xy_prod_limbs.data()),
                reinterpret_cast<mp_srcptr>(x_limbs.data()), x_len,
                reinterpret_cast<mp_srcptr>(y_limbs.data()), y_len);
      } else {
        mpn_mul(reinterpret_cast<mp_ptr>(xy_prod_limbs.data()),
                reinterpret_cast<mp_srcptr>(y_limbs.data()), y_len,
                reinterpret_cast<mp_srcptr>(x_limbs.data()), x_len);
      }
      mpn_sub_n(reinterpret_cast<mp_ptr>(base_diff_limbs.data()),
                reinterpret_cast<mp_srcptr>(n_limbs.data()),
                reinterpret_cast<mp_srcptr>(xy_prod_limbs.data()), total_limbs);

      // Compute xy_sum = x + y, k_xy = ctz(xy_sum), u_xy = xy_sum >> k_xy,
      // jx = ctz(u_xy + x), jy = ctz(u_xy + y).
      const int max_xy_len = std::max(x_len, y_len);
      const mp_limb_t c_xy =
          mpn_add_n(reinterpret_cast<mp_ptr>(xy_sum_limbs.data()),
                    reinterpret_cast<mp_srcptr>(x_limbs.data()),
                    reinterpret_cast<mp_srcptr>(y_limbs.data()), max_xy_len);
      xy_sum_limbs[max_xy_len] = static_cast<uint64_t>(c_xy);
      const int xy_sum_len = max_xy_len + (c_xy != 0 ? 1 : 0);
      const int k_xy = CtzLimbs(xy_sum_limbs.data(), xy_sum_len);

      const int word_k = k_xy >> 6;
      const int bit_k = k_xy & 63;
      const int u_len = std::max(1, xy_sum_len - word_k);
      for (int i = 0; i < u_len; ++i) {
        uint64_t v = xy_sum_limbs[i + word_k];
        if (bit_k != 0) {
          v >>= bit_k;
          if (i + word_k + 1 < xy_sum_len) {
            v |= xy_sum_limbs[i + word_k + 1] << (64 - bit_k);
          }
        }
        u_xy_limbs[i] = v;
      }
      u_xy_limbs[u_len] = 0;

      auto add_ctz = [&](const uint64_t* other, int other_len) -> int {
        const int mlen = std::max(u_len, other_len);
        uint64_t carry = 0;
        for (int i = 0; i < mlen; ++i) {
          const uint64_t a = (i < u_len) ? u_xy_limbs[i] : 0;
          const uint64_t b_val = (i < other_len) ? other[i] : 0;
          const unsigned __int128 sum =
              static_cast<unsigned __int128>(a) + b_val + carry;
          tmp_sum_limbs[i] = static_cast<uint64_t>(sum);
          carry = static_cast<uint64_t>(sum >> 64);
        }
        tmp_sum_limbs[mlen] = carry;
        return CtzLimbs(tmp_sum_limbs.data(), mlen + (carry != 0 ? 1 : 0));
      };
      const int jx = add_ctz(x_limbs.data(), x_len);
      const int jy = add_ctz(y_limbs.data(), y_len);

      const int b = node.b;
      const int limit_s = std::min(b, max_b);
      int s_cands[36];
      int num_s = 0;
      auto add_s = [&](int s_val) {
        if (s_val < node.start_s || s_val >= limit_s) return;
        for (int i = 0; i < num_s; ++i) {
          if (s_cands[i] == s_val) return;
        }
        s_cands[num_s++] = s_val;
      };
      for (int s_val = std::max<int>(node.start_s, limit_s - carry_window);
           s_val < limit_s; ++s_val) {
        add_s(s_val);
      }
      add_s(b - k_xy);
      add_s(b - k_xy - jx);
      add_s(b - k_xy - jy);
      if ((b & 1) == 0) {
        add_s(b / 2);
      }

      for (int si = 0; si < num_s; ++si) {
        const int s = s_cands[si];
        const int bn =
            ScanValuationCarry(base_diff_limbs.data(), total_limbs,
                               xy_sum_limbs.data(), xy_sum_len, s, max_b);
        if (bn >= max_b || s >= psize - 2) {
          x_limbs[s >> 6] |= (uint64_t{1} << (s & 63));
          y_limbs[s >> 6] |= (uint64_t{1} << (s & 63));
          const int cand_x_len = std::max(x_len, (s >> 6) + 1);
          const int cand_y_len = std::max(y_len, (s >> 6) + 1);
          LimbsToMpz(x_limbs.data(), cand_x_len, x_cand_mpz.get_mpz_t());
          LimbsToMpz(y_limbs.data(), cand_y_len, y_cand_mpz.get_mpz_t());
          x_limbs[s >> 6] &= ~(uint64_t{1} << (s & 63));
          y_limbs[s >> 6] &= ~(uint64_t{1} << (s & 63));
          std::vector<std::string> direct = CheckDirectLsbFactors(
              n.get_mpz_t(), psize, x_cand_mpz.get_mpz_t(),
              y_cand_mpz.get_mpz_t(), prod_tmp.get_mpz_t(), top_tmp.get_mpz_t(),
              px_tmp.get_mpz_t(), qy_tmp.get_mpz_t());
          if (!direct.empty()) {
            result.potentially_weak = true;
            result.factors_be = std::move(direct);
            result.min_heuristic = min_v5;
            result.matched_bits_at_min = b_at_min_v5;
            return result;
          }
        }
        enqueue_lsb(pop_idx, node.hw + 2, static_cast<uint16_t>(s + 1), bn,
                    static_cast<uint16_t>(s), static_cast<uint16_t>(s),
                    pass_cap);
      }

      if (b <= psize && b >= node.start_s) {
        bool eq_xy = (x_len == y_len);
        if (eq_xy) {
          for (int i = 0; i < x_len; ++i) {
            if (x_limbs[i] != y_limbs[i]) {
              eq_xy = false;
              break;
            }
          }
        }
        // Pair 0: (x, y | (1 << b)) -> delta = x << b
        {
          const int bn =
              ScanValuationSingle(base_diff_limbs.data(), total_limbs,
                                  x_limbs.data(), x_len, b, max_b);
          if (bn >= max_b || b >= psize - 2) {
            y_limbs[b >> 6] |= (uint64_t{1} << (b & 63));
            const int cand_y_len = std::max(y_len, (b >> 6) + 1);
            LimbsToMpz(x_limbs.data(), x_len, x_cand_mpz.get_mpz_t());
            LimbsToMpz(y_limbs.data(), cand_y_len, y_cand_mpz.get_mpz_t());
            y_limbs[b >> 6] &= ~(uint64_t{1} << (b & 63));
            std::vector<std::string> direct = CheckDirectLsbFactors(
                n.get_mpz_t(), psize, x_cand_mpz.get_mpz_t(),
                y_cand_mpz.get_mpz_t(), prod_tmp.get_mpz_t(),
                top_tmp.get_mpz_t(), px_tmp.get_mpz_t(), qy_tmp.get_mpz_t());
            if (!direct.empty()) {
              result.potentially_weak = true;
              result.factors_be = std::move(direct);
              result.min_heuristic = min_v5;
              result.matched_bits_at_min = b_at_min_v5;
              return result;
            }
          }
          enqueue_lsb(pop_idx, node.hw + 1, static_cast<uint16_t>(b + 1), bn,
                      kNoBit, static_cast<uint16_t>(b), pass_cap);
        }
        // Pair 1: (x | (1 << b), y) -> delta = y << b
        if (!eq_xy) {
          const int bn =
              ScanValuationSingle(base_diff_limbs.data(), total_limbs,
                                  y_limbs.data(), y_len, b, max_b);
          if (bn >= max_b || b >= psize - 2) {
            x_limbs[b >> 6] |= (uint64_t{1} << (b & 63));
            const int cand_x_len = std::max(x_len, (b >> 6) + 1);
            LimbsToMpz(x_limbs.data(), cand_x_len, x_cand_mpz.get_mpz_t());
            LimbsToMpz(y_limbs.data(), y_len, y_cand_mpz.get_mpz_t());
            x_limbs[b >> 6] &= ~(uint64_t{1} << (b & 63));
            std::vector<std::string> direct = CheckDirectLsbFactors(
                n.get_mpz_t(), psize, x_cand_mpz.get_mpz_t(),
                y_cand_mpz.get_mpz_t(), prod_tmp.get_mpz_t(),
                top_tmp.get_mpz_t(), px_tmp.get_mpz_t(), qy_tmp.get_mpz_t());
            if (!direct.empty()) {
              result.potentially_weak = true;
              result.factors_be = std::move(direct);
              result.min_heuristic = min_v5;
              result.matched_bits_at_min = b_at_min_v5;
              return result;
            }
          }
          enqueue_lsb(pop_idx, node.hw + 1, static_cast<uint16_t>(b + 1), bn,
                      static_cast<uint16_t>(b), kNoBit, pass_cap);
        }
      }
    }
  }

  result.min_heuristic = min_v5;
  result.matched_bits_at_min = b_at_min_v5;
  result.potentially_weak =
      is_w5 && (min_v5 <= 2 * psize - 36 && b_at_min_v5 >= min_weak_b);

  const int max_m_lsb = std::max(24, psize - 4);
  const int trim1 = std::max(16, psize / 32);
  const int trim2 = std::max(32, psize / 16);
  mpz_class xm_mpz;
  mpz_class ym_mpz;

  uint32_t node_ids[2] = {best_minv_idx, deepest_good_idx};
  for (uint32_t nid : node_ids) {
    const int bn = arena[nid].b;
    if (bn < 24) continue;
    int x_len = 1;
    int y_len = 1;
    ReconstructLsbPairLimbs(arena, nid, x_limbs, x_len, y_limbs, y_len);
    LimbsToMpz(x_limbs.data(), x_len, x_cand_mpz.get_mpz_t());
    LimbsToMpz(y_limbs.data(), y_len, y_cand_mpz.get_mpz_t());

    for (int raw_m : {bn, bn - trim1, bn - trim2}) {
      const int m_lsb = std::min(raw_m, max_m_lsb);
      if (m_lsb < 24) continue;
      mpz_fdiv_r_2exp(xm_mpz.get_mpz_t(), x_cand_mpz.get_mpz_t(),
                      static_cast<mp_bitcnt_t>(m_lsb));
      mpz_fdiv_r_2exp(ym_mpz.get_mpz_t(), y_cand_mpz.get_mpz_t(),
                      static_cast<mp_bitcnt_t>(m_lsb));
      std::string x_be = MpzToBytesBe(xm_mpz.get_mpz_t());
      std::string y_be = MpzToBytesBe(ym_mpz.get_mpz_t());
      bool dup = false;
      for (const LsbCandidate& existing : result.candidates) {
        if (existing.matched_bits == m_lsb && existing.x_be == x_be &&
            existing.y_be == y_be) {
          dup = true;
          break;
        }
      }
      if (!dup) {
        result.candidates.push_back(
            LsbCandidate{m_lsb, std::move(x_be), std::move(y_be)});
      }
      if (result.candidates.size() >= 3) break;
    }
    if (result.candidates.size() >= 3) break;
  }

  std::sort(result.candidates.begin(), result.candidates.end(),
            [](const LsbCandidate& a, const LsbCandidate& b) {
              return a.matched_bits > b.matched_bits;
            });
  return result;
}

}  // namespace paranoid_crypto::lib::cc_util
