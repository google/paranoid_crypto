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

#include <cstddef>
#include <cstdint>
#include <random>
#include <string>
#include <vector>

#include "testing/base/public/gunit.h"
#include <gmp.h>
#include <gmpxx.h>

namespace paranoid_crypto::lib::cc_util {
namespace {

std::string MpzToBe(const mpz_class& z) {
  if (sgn(z) <= 0) return {};
  size_t count = 0;
  const size_t bits = mpz_sizeinbase(z.get_mpz_t(), 2);
  std::string out((bits + 7) / 8, '\0');
  mpz_export(out.data(), &count, 1, 1, 1, 0, z.get_mpz_t());
  out.resize(count);
  return out;
}

TEST(RsaHwTest, HandlesSmallAndEdgeModuli) {
  EXPECT_FALSE(SearchMsbHammingWeight("").potentially_weak);
  EXPECT_FALSE(SearchLsbHammingWeight("").potentially_weak);

  mpz_class z(15);
  LsbSearchResult r15 = SearchLsbHammingWeight(MpzToBe(z));
  EXPECT_TRUE(r15.potentially_weak);
  EXPECT_EQ(r15.factors_be.size(), 2u);

  z = 127 * 127;
  MsbSearchOptions high_opts;
  high_opts.high_hamming_weight = true;
  MsbSearchResult r_high = SearchMsbHammingWeight(MpzToBe(z), high_opts);
  EXPECT_TRUE(r_high.potentially_weak);
  EXPECT_EQ(r_high.factors_be.size(), 2u);

  LsbSearchResult r_lsb_high = SearchLsbHammingWeight(MpzToBe(z));
  EXPECT_TRUE(r_lsb_high.potentially_weak);
  EXPECT_EQ(r_lsb_high.factors_be.size(), 2u);
}

TEST(RsaHwTest, FactorsSparse2048BitModulusDirectly) {
  std::mt19937_64 rng(42);
  mpz_class p;
  mpz_class q;

  auto make_sparse_prime = [&](mpz_class& out) {
    while (true) {
      out = 0;
      mpz_setbit(out.get_mpz_t(), 1023);
      mpz_setbit(out.get_mpz_t(), 0);
      for (int i = 0; i < 30; ++i) {
        mpz_setbit(out.get_mpz_t(), 1 + (rng() % 1022));
      }
      if (mpz_probab_prime_p(out.get_mpz_t(), 15) > 0) break;
    }
  };
  make_sparse_prime(p);
  make_sparse_prime(q);
  const mpz_class n = p * q;
  const std::string n_be = MpzToBe(n);

  MsbSearchOptions msb_opts;
  msb_opts.max_steps = 500000;
  MsbSearchResult msb_res = SearchMsbHammingWeight(n_be, msb_opts);
  EXPECT_TRUE(msb_res.potentially_weak);
  EXPECT_EQ(msb_res.factors_be.size(), 2u)
      << "n_bits=" << mpz_sizeinbase(n.get_mpz_t(), 2)
      << " p_hw=" << mpz_popcount(p.get_mpz_t())
      << " q_hw=" << mpz_popcount(q.get_mpz_t())
      << " min_heuristic=" << msb_res.min_heuristic
      << " cands=" << msb_res.candidates.size() << " bit="
      << (msb_res.candidates.empty() ? -1
                                     : msb_res.candidates[0].bit_remaining);

  LsbSearchResult lsb_res = SearchLsbHammingWeight(n_be);
  EXPECT_TRUE(lsb_res.potentially_weak);
  EXPECT_EQ(lsb_res.factors_be.size(), 2u);
}

TEST(RsaHwTest, RejectsNormalRandomModuliWithoutFalsePositives) {
  gmp_randclass rand_gen(gmp_randinit_default);
  rand_gen.seed(1337);

  MsbSearchOptions high_opts;
  high_opts.high_hamming_weight = true;

  for (int iter = 0; iter < 50; ++iter) {
    mpz_class p = rand_gen.get_z_bits(1024);
    mpz_setbit(p.get_mpz_t(), 1023);
    mpz_setbit(p.get_mpz_t(), 1022);
    mpz_setbit(p.get_mpz_t(), 0);
    mpz_class q = rand_gen.get_z_bits(1024);
    mpz_setbit(q.get_mpz_t(), 1023);
    mpz_setbit(q.get_mpz_t(), 1022);
    mpz_setbit(q.get_mpz_t(), 0);
    const mpz_class n = p * q;
    const std::string n_be = MpzToBe(n);

    EXPECT_FALSE(SearchMsbHammingWeight(n_be).potentially_weak);
    EXPECT_FALSE(SearchMsbHammingWeight(n_be, high_opts).potentially_weak);
    EXPECT_FALSE(SearchLsbHammingWeight(n_be).potentially_weak);
  }
}

}  // namespace
}  // namespace paranoid_crypto::lib::cc_util
