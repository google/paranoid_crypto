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

#include <cstdint>
#include <string>
#include <string_view>

#include "pybind11/pybind11.h"
#include "pybind11/stl.h"

namespace paranoid_crypto::lib::cc_util::pybind {

namespace py = ::pybind11;

PYBIND11_MODULE(rsa_hw, m) {
  m.def(
      "SearchMsbHammingWeight",
      [](py::bytes modulus_be, bool high_hamming_weight, int64_t cutoff_steps,
         int64_t max_steps, int rem_scale, int weight_scale) {
        const auto sv = static_cast<std::string_view>(modulus_be);
        MsbSearchOptions opts;
        opts.high_hamming_weight = high_hamming_weight;
        opts.cutoff_steps = cutoff_steps;
        opts.max_steps = max_steps;
        opts.rem_scale = rem_scale;
        opts.weight_scale = weight_scale;
        MsbSearchResult res;
        {
          py::gil_scoped_release release;
          res = SearchMsbHammingWeight(sv, opts);
        }
        py::list factors(res.factors_be.size());
        for (size_t i = 0; i < res.factors_be.size(); ++i) {
          factors[i] = py::bytes(res.factors_be[i]);
        }
        py::list cands(res.candidates.size());
        for (size_t i = 0; i < res.candidates.size(); ++i) {
          const MsbCandidate& c = res.candidates[i];
          cands[i] = py::make_tuple(c.bit_remaining, c.weight,
                                    py::bytes(c.p0_be), py::bytes(c.q0_be));
        }
        return py::make_tuple(res.potentially_weak, factors, res.min_heuristic,
                              cands);
      },
      py::arg("modulus_be"), py::arg("high_hamming_weight") = false,
      py::arg("cutoff_steps") = 25000, py::arg("max_steps") = 5000000,
      py::arg("rem_scale") = 1, py::arg("weight_scale") = 5);

  m.def(
      "SearchLsbHammingWeight",
      [](py::bytes modulus_be, int64_t cutoff_steps, int64_t max_steps,
         int rem_scale, int weight_scale, int carry_window) {
        const auto sv = static_cast<std::string_view>(modulus_be);
        LsbSearchOptions opts;
        opts.cutoff_steps = cutoff_steps;
        opts.max_steps = max_steps;
        opts.rem_scale = rem_scale;
        opts.weight_scale = weight_scale;
        opts.carry_window = carry_window;
        LsbSearchResult res;
        {
          py::gil_scoped_release release;
          res = SearchLsbHammingWeight(sv, opts);
        }
        py::list factors(res.factors_be.size());
        for (size_t i = 0; i < res.factors_be.size(); ++i) {
          factors[i] = py::bytes(res.factors_be[i]);
        }
        py::list cands(res.candidates.size());
        for (size_t i = 0; i < res.candidates.size(); ++i) {
          const LsbCandidate& c = res.candidates[i];
          cands[i] = py::make_tuple(c.matched_bits, py::bytes(c.x_be),
                                    py::bytes(c.y_be));
        }
        return py::make_tuple(res.potentially_weak, factors, res.min_heuristic,
                              res.matched_bits_at_min, cands);
      },
      py::arg("modulus_be"), py::arg("cutoff_steps") = 25000,
      py::arg("max_steps") = 5000000, py::arg("rem_scale") = 1,
      py::arg("weight_scale") = 5, py::arg("carry_window") = 16);
}

}  // namespace paranoid_crypto::lib::cc_util::pybind
