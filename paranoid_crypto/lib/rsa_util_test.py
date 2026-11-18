# Copyright 2022 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Tests for paranoid_crypto.lib.rsa_util.py."""

import random
from absl.testing import absltest
import gmpy2 as gmpy
from paranoid_crypto.lib import rsa_util


class RsaUtilTest(absltest.TestCase):

  def testBatchGcd(self):
    self.assertFalse(
        all(value == 1 for value in rsa_util.BatchGCD([1, 2, 3, 2 * 2]))
    )
    self.assertFalse(
        all(value == 1 for value in rsa_util.BatchGCD([1, 2, 3, 2 * 2, 5]))
    )
    self.assertFalse(
        all(
            value == 1
            for value in rsa_util.BatchGCD([2 * 5, 3 * 7, 11, 13, 17, 19 * 5])
        )
    )
    self.assertTrue(
        all(
            value == 1
            for value in rsa_util.BatchGCD([2 * 5, 3 * 7, 11, 13, 17, 19 * 23])
        )
    )
    self.assertTrue(
        all(
            value == 1
            for value in rsa_util.BatchGCD(
                [3 * 7, 13, 17, 19, 25], 11 * 16 * 23 * 29
            )
        )
    )
    # 13, 17 and 19 are repeated values. They should be filtered by
    # OnSetRSAContext, before passing to this function.
    self.assertEqual(
        rsa_util.BatchGCD(list(range(2, 22)), 13 * 17 * 19),
        [2, 3, 4, 5, 6, 7, 8, 9, 10, 1, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21],
    )
    self.assertEqual(
        rsa_util.BatchGCD([2 * 3, 5 * 7, 5 * 11, 2 * 3]), [1, 5, 5, 1]
    )
    self.assertEqual(
        rsa_util.BatchGCD([2 * 3, 2 * 5, 3 * 5]), [2 * 3, 2 * 5, 3 * 5]
    )
    self.assertEmpty(rsa_util.BatchGCD([]))
    self.assertEqual(rsa_util.BatchGCD([35]), [1])
    self.assertEqual(rsa_util.BatchGCD([35], 15), [5])

  def testBatchGcdRandomizedDifferential(self):
    rng = random.Random(42)
    shared = [int(gmpy.next_prime(rng.getrandbits(128))) for _ in range(4)]
    vals = []
    for i in range(60):
      p = (
          shared[i % len(shared)]
          if i % 13 == 0
          else int(gmpy.next_prime(rng.getrandbits(256)))
      )
      q = int(gmpy.next_prime(rng.getrandbits(256)))
      vals.append(gmpy.mpz(p * q))
    vals.append(vals[0])  # Duplicate must not self-collide.
    vals.append(gmpy.mpz(1))

    unique = list(set(vals))
    expected = []
    for v in vals:
      prod = gmpy.mpz(1)
      for u in unique:
        if u != v:
          prod *= u
      expected.append(gmpy.gcd(v, prod))
    self.assertEqual(rsa_util.BatchGCD(vals), expected)

  def testFermat(self):
    p_fermat = gmpy.next_prime(random.getrandbits(1024))
    q_fermat = gmpy.next_prime(p_fermat + 2**100)
    # abs(p_fermat - q_fermat) is much smaller than the square root
    # of the two primes. Hence the first or second attempt should already
    # factor their product.
    max_steps = 2
    result = rsa_util.FermatFactor(p_fermat * q_fermat, max_steps)
    self.assertEqual(result[0] * result[1], p_fermat * q_fermat)  # pyrefly: ignore[unsupported-operation]
    result = rsa_util.FermatFactor(2 * p_fermat, max_steps)
    self.assertEqual(result[0] * result[1], 2 * p_fermat)  # pyrefly: ignore[unsupported-operation]
    result = rsa_util.FermatFactor(q_fermat * q_fermat, max_steps)
    self.assertEqual(result[0] * result[1], q_fermat * q_fermat)  # pyrefly: ignore[unsupported-operation]

  def testPollardpm1(self):
    # Only p-1 is smooth enough:
    res, factors = rsa_util.Pollardpm1(
        23 * 47, m=2 * 3 * 5 * 7 * 11, gcd_bound=1
    )
    self.assertTrue(res)
    self.assertEqual(factors[0] * factors[1], 23 * 47)

    # Both p-1 and q-1 are smooth enough:
    res, factors = rsa_util.Pollardpm1(
        23 * 47, m=2 * 3 * 5 * 7 * 11 * 23, gcd_bound=1
    )
    self.assertTrue(res)
    self.assertEmpty(factors)

    # Not smoooth enough.
    res, factors = rsa_util.Pollardpm1(23 * 47, m=2 * 3 * 5 * 7, gcd_bound=1)
    self.assertFalse(res)
    self.assertEmpty(factors)

    # gcd(n-1, m) is too low, so test is skipped:
    res, factors = rsa_util.Pollardpm1(23 * 47, m=2 * 3 * 5 * 7 * 11 * 23)
    self.assertFalse(res)
    self.assertEmpty(factors)

    # Both p-1 and q-1 divide m, but with different 2-adic valuations (p=17,
    # q=23: p-1=16, q-1=2*11), so stripping powers of 2 splits n:
    res, factors = rsa_util.Pollardpm1(17 * 23, m=16 * 11, gcd_bound=1)
    self.assertTrue(res)
    self.assertCountEqual(factors, [17, 23])

  def testCheckContinuedFractionOddBits(self):
    # Two 124-bit primes whose product is 247 bits (odd bit length) with
    # repeating patterns:
    p = int(gmpy.next_prime(int('8a157ca157ca157ca157ca157ca1000', 16)))
    q = int(gmpy.next_prime(int('91acb1acb1acb1acb1acb1acb100000', 16)))
    n = p * q
    self.assertEqual(n.bit_length(), 247)
    ok, factors = rsa_util.CheckContinuedFraction(n, bound=2**48)
    self.assertFalse(ok)
    self.assertCountEqual(factors, [p, q])

  def testCheckSmallUpperDifferences256(self):
    # 1024-bit modulus (prime_size=512) with q - p = 2**(512 - 256) + delta
    p = int(gmpy.next_prime(2**511 + 2**510 + 123456789))
    q = int(gmpy.next_prime(p + 2**256 + 2**200 + 98765))
    n = p * q
    factors = rsa_util.CheckSmallUpperDifferences(n)
    self.assertIsNotNone(factors)
    self.assertCountEqual(factors, [p, q])

  def testCheckHighHammingWeight(self):
    # Tiny edge cases below 4 should return (False, []) cleanly.
    for small_n in (0, 1, 2, 3):
      self.assertEqual(rsa_util.CheckHighHammingWeight(small_n), (False, []))

    # Mersenne square (zero interior 0-bits).
    weak, factors = rsa_util.CheckHighHammingWeight(127 * 127)
    self.assertTrue(weak)
    self.assertCountEqual(factors, [127, 127])

    # 1024-bit modulus whose 512-bit primes each have 32 interior 0-bits.
    rng = random.Random(12345)
    p = (1 << 512) - 1
    for z in rng.sample(range(1, 510), 32):
      p ^= 1 << z
    while not gmpy.is_prime(p):
      p -= 2
    q = (1 << 512) - 1
    for z in rng.sample(range(1, 510), 32):
      q ^= 1 << z
    while not gmpy.is_prime(q):
      q -= 2
    weak, factors = rsa_util.CheckHighHammingWeight(p * q)
    self.assertTrue(weak)
    self.assertCountEqual(factors, [p, q])

    # Normal random 2048-bit modulus should not be flagged.
    p_rand = int(gmpy.next_prime(rng.getrandbits(1024) | (3 << 1022)))
    q_rand = int(gmpy.next_prime(rng.getrandbits(1024) | (3 << 1022)))
    self.assertEqual(
        rsa_util.CheckHighHammingWeight(p_rand * q_rand), (False, [])
    )

  def testCheckLSBHammingWeight(self):
    # Tiny and even inputs should return (False, []) cleanly.
    for small_n in (0, 1, 2, 3, 4, 6):
      self.assertEqual(rsa_util.CheckLSBHammingWeight(small_n), (False, []))

    # Direct tiny and Mersenne-square factorizations.
    self.assertEqual(rsa_util.CheckLSBHammingWeight(15), (True, [3, 5]))
    self.assertEqual(
        rsa_util.CheckLSBHammingWeight(127 * 127), (True, [127, 127])
    )

    rng = random.Random(54321)

    def make_prime(
        msb_mode: str,
        msb_bits: int,
        msb_w: int,
        lsb_mode: str,
        lsb_bits: int,
        lsb_w: int,
        k: int = 512,
    ) -> int:
      mid_bits = k - msb_bits - lsb_bits
      while True:
        if msb_bits == 0:
          top = (3 << (mid_bits - 2)) | rng.getrandbits(mid_bits - 2)
          cand = top << lsb_bits
        else:
          if msb_mode == 'low':
            msb = 1 << (msb_bits - 1)
            for pos in rng.sample(range(0, msb_bits - 1), msb_w - 1):
              msb |= 1 << pos
          else:
            msb = (1 << msb_bits) - 1
            for pos in rng.sample(range(0, msb_bits - 2), msb_w):
              msb &= ~(1 << pos)
          mid = rng.getrandbits(mid_bits) if mid_bits > 0 else 0
          cand = (msb << (mid_bits + lsb_bits)) | (mid << lsb_bits)
        if lsb_bits > 0:
          if lsb_mode == 'low':
            lsb = 1
            for pos in rng.sample(range(1, lsb_bits), lsb_w - 1):
              lsb |= 1 << pos
          else:
            lsb = (1 << lsb_bits) - 1
            for pos in rng.sample(range(1, lsb_bits), lsb_w):
              lsb &= ~(1 << pos)
          cand |= lsb
        else:
          cand |= 1
        if gmpy.is_prime(cand):
          return int(cand)

    # 1. LSB-only low-HW + univariate Coppersmith (2048-bit modulus).
    p_ll = make_prime('low', 0, 0, 'low', 640, 18, k=1024)
    q_ll = make_prime('low', 0, 0, 'low', 640, 18, k=1024)
    weak, factors = rsa_util.CheckLSBHammingWeight(p_ll * q_ll)
    self.assertTrue(weak)
    self.assertCountEqual(factors, [p_ll, q_ll])

    # 2. LSB-only high-HW + univariate Coppersmith (2048-bit modulus).
    p_lh = make_prime('low', 0, 0, 'high', 640, 18, k=1024)
    q_lh = make_prime('low', 0, 0, 'high', 640, 18, k=1024)
    weak, factors = rsa_util.CheckLSBHammingWeight(p_lh * q_lh)
    self.assertTrue(weak)
    self.assertCountEqual(factors, [p_lh, q_lh])

    # 3. Same-polarity (high-MSB + high-LSB) + Coppersmith on middle bits.
    p_hh = make_prime('high', 320, 14, 'high', 320, 14, k=1024)
    q_hh = make_prime('high', 320, 14, 'high', 320, 14, k=1024)
    weak, factors = rsa_util.CheckLSBHammingWeight(p_hh * q_hh)
    self.assertTrue(weak)
    self.assertCountEqual(factors, [p_hh, q_hh])

    # 4. Mixed-polarity (high-MSB + low-LSB) + Coppersmith on middle bits.
    p_mx = make_prime('high', 320, 14, 'low', 320, 14, k=1024)
    q_mx = make_prime('high', 320, 14, 'low', 320, 14, k=1024)
    weak, factors = rsa_util.CheckLSBHammingWeight(p_mx * q_mx)
    self.assertTrue(weak)
    self.assertCountEqual(factors, [p_mx, q_mx])

    # 5. Suspicious partial LSB bias that is too short to factor -> (True, []).
    p_part = make_prime('low', 0, 0, 'low', 256, 10, k=1024)
    q_part = make_prime('low', 0, 0, 'low', 256, 10, k=1024)
    self.assertEqual(
        rsa_util.CheckLSBHammingWeight(p_part * q_part, maxsteps=50_000),
        (True, []),
    )

    # 6. Normal random 2048-bit modulus should not be flagged.
    p_rand = int(gmpy.next_prime(rng.getrandbits(1024) | (3 << 1022)))
    q_rand = int(gmpy.next_prime(rng.getrandbits(1024) | (3 << 1022)))
    self.assertEqual(
        rsa_util.CheckLSBHammingWeight(p_rand * q_rand), (False, [])
    )


if __name__ == '__main__':
  absltest.main()
