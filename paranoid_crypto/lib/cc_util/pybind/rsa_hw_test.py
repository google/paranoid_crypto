# Copyright 2026 Google LLC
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
"""Tests for the rsa_hw pybind11 extension."""

from absl.testing import absltest
from paranoid_crypto.lib import util
from paranoid_crypto.lib.cc_util.pybind import rsa_hw


class RsaHwPybindTest(absltest.TestCase):

  def test_msb_and_lsb_direct_factorization(self):
    p = (1 << 511) + (1 << 120) + 7
    q = (1 << 511) + (1 << 200) + 15
    n_be = util.Int2Bytes(p * q)

    weak_msb, facs_msb, _, _ = rsa_hw.SearchMsbHammingWeight(n_be)
    self.assertTrue(weak_msb)
    self.assertEqual(sorted(util.Bytes2Int(b) for b in facs_msb), [p, q])

    weak_lsb, facs_lsb, _, _, _ = rsa_hw.SearchLsbHammingWeight(n_be)
    self.assertTrue(weak_lsb)
    self.assertEqual(sorted(util.Bytes2Int(b) for b in facs_lsb), [p, q])

  def test_2048_sparse_low_and_high_hw(self):
    n_low_be = util.Hex2Bytes(
        '903300181184c80198d2ab3e01cc5c8efb11b7682db0887315d32fbfad37a9d4'
        '8cec930aede6995ade5268ee9382c074d36adc4b0582cdce3c20079699ba0aef'
        'ca3a5d814215a8dcc8b06bcf07e300b82c1f221d50f7de0c2d792b1bd5050f14'
        '4659ba4621f0180a27ff6d8a2a207f4004a8b81828af29bb3f934ac2fc3ff7a8'
        '4b8db86be61eaf52fc1ce5375d0092a2a8499e304edd5d2ca2b2748e4469c912'
        'c05e2c1eea15d0618f4842c7f1491ada4717a568e6f74d879a9d0d17b3395248'
        '32a7845e673406fa0758a53049ceffdf5eecba6d9af4ad1087bc82327afcc0d8'
        '52888a8d5c5bf520b0f6469dde354b7e16d63da82611cf360c18400830482041'
    )
    weak, facs, _, _ = rsa_hw.SearchMsbHammingWeight(n_low_be)
    self.assertTrue(weak)
    self.assertLen(facs, 2)
    self.assertEqual(
        util.Bytes2Int(facs[0]) * util.Bytes2Int(facs[1]),
        util.Bytes2Int(n_low_be),
    )

    n_high_be = util.Hex2Bytes(
        'fffbddb079409f688498119e25c4d45fb5eda7760a974cc1240f0a710a4a91c4'
        'aad46f05c723e394bcad2cb69ac3054cd54257e9893bc7224d773bbbc2b1634d'
        '80e419863fa0f58785f7ddb7992f40b2211050a21f1c45d2e3d9aaa2a692a682'
        '6218e30782c959ce684bbe1f9d257c6b0304ef2e1235221a2e44c358109bd848'
        'cfab6a3b61d0cdb1d531b022d514399750fd74115ef02ad5c166223d0a88227b'
        '286db2d6077c4f096c51c7828b969359352077fd91e7b7be3d9b85d253ee66c5'
        '51dffccba638d078245b18007cd9d024d6d00c351acfe5f8f706acb873715488'
        '0b39e18e0324ca5d311cab5d4b70c3310f204899ea22235062548354029007d9'
    )
    weak_h, facs_h, _, _ = rsa_hw.SearchMsbHammingWeight(
        n_high_be, high_hamming_weight=True
    )
    self.assertTrue(weak_h)
    self.assertLen(facs_h, 2)
    self.assertEqual(
        util.Bytes2Int(facs_h[0]) * util.Bytes2Int(facs_h[1]),
        util.Bytes2Int(n_high_be),
    )


if __name__ == '__main__':
  absltest.main()
