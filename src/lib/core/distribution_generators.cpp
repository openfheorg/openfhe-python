//==================================================================================
// BSD 2-Clause License
//
// Copyright (c) 2023-2026, Duality Technologies Inc. and other contributors
//
// All rights reserved.
//
// Author TPOC: contact@openfhe.org
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this
//    list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
// OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//==================================================================================

// Bindings for the core distribution generators. The samples are returned as Python
// ints and numpy arrays; the generators are immutable, so that vector sampling can
// release the GIL while other threads use the same generator. Single samples take
// microseconds at most and keep the GIL.

#include "bindings.h"
#include "distribution_generators_docs.h"
#include "integer_conversions.h"

#include "openfhe.h"
#include "math/distrgen.h"

#include <pybind11/numpy.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

using namespace lbcrypto;
namespace py = pybind11;

using DggType = DiscreteGaussianGeneratorImpl<NativeVector>;
using DugType = DiscreteUniformGeneratorImpl<NativeVector>;
using TugType = TernaryUniformGeneratorImpl<NativeVector>;
using BugType = BinaryUniformGeneratorImpl<NativeVector>;

namespace {

// Largest standard deviation (and center) that keeps the samples within int64_t.
constexpr double MAX_STD = 0x1p59;

// Rejects NaN as well: every comparison with it is false.
double CheckedStd(double std) {
    if (!(std > 0.0 && std <= MAX_STD))
        throw py::value_error("the standard deviation must be positive and at most 2^59, got " + std::to_string(std));
    return std;
}

NativeInteger CheckedModulus(const py::int_& modulus) {
    auto q = openfhe_python::PyIntToInteger<NativeInteger>(modulus);
    if (q == NativeInteger(0))
        throw py::value_error("the modulus must be positive");
    return q;
}

// Hands the samples to numpy without a copy.
py::array_t<int64_t> ToArray(std::vector<int64_t>&& samples) {
    auto* values = new std::vector<int64_t>(std::move(samples));
    py::capsule owner(values, [](void* p) { delete static_cast<std::vector<int64_t>*>(p); });
    return py::array_t<int64_t>(static_cast<py::ssize_t>(values->size()), values->data(), owner);
}

py::array_t<int64_t> ToArray(const std::vector<int32_t>& values) {
    py::array_t<int64_t> result(static_cast<py::ssize_t>(values.size()));
    std::copy(values.begin(), values.end(), result.mutable_data());
    return result;
}

py::array_t<uint64_t> ToArray(const NativeVector& values) {
    const uint32_t size = values.GetLength();
    py::array_t<uint64_t> result(static_cast<py::ssize_t>(size));
    uint64_t* data = result.mutable_data();
    for (uint32_t i = 0; i < size; ++i)
        data[i] = values[i].ConvertToInt<uint64_t>();
    return result;
}

int64_t GenerateIntegerKarney(double mean, double stddev) {
    if (!(std::abs(mean) <= MAX_STD))
        throw py::value_error("the absolute value of the mean must be at most 2^59, got " + std::to_string(mean));
    // Below 1, the rejection loop of Karney's method can run practically forever for a non-integer mean.
    if (!(stddev >= 1.0 && stddev <= MAX_STD))
        throw py::value_error("the standard deviation must be between 1 and 2^59, got " + std::to_string(stddev));
    // Shifting by an integer does not change the distribution. Sampling around the fractional part keeps
    // the double-precision arithmetic of the sampler exact enough for means of any size.
    const double shift = std::floor(mean);
    return static_cast<int64_t>(shift) + DggType::GenerateIntegerKarney(mean - shift, stddev);
}

}  // namespace

void bind_distribution_generators(py::module& m) {
    py::class_<DggType>(m, "DiscreteGaussianGenerator", dgg_docs)
        .def(py::init([](double std) { return DggType(CheckedStd(std)); }),
            py::arg("std") = 1.0,
            py::doc(dgg_init_docs))
        .def("GetStd", &DggType::GetStd,
            py::doc(dgg_GetStd_docs))
        // DggType::GenerateInt supports only standard deviations below KARNEY_THRESHOLD
        .def("GenerateInt", [](const DggType& self) { return self.GenerateIntVector(1)[0]; },
            py::doc(dgg_GenerateInt_docs))
        .def("GenerateIntVector",
            [](const DggType& self, uint32_t size) {
                std::vector<int64_t> values;
                {
                    py::gil_scoped_release release;
                    values = self.GenerateIntVector(size);
                }
                return ToArray(std::move(values));
            },
            py::arg("size"),
            py::doc(dgg_GenerateIntVector_docs))
        .def_static("GenerateIntegerKarney", &GenerateIntegerKarney,
            py::arg("mean"), py::arg("stddev"),
            py::doc(dgg_GenerateIntegerKarney_docs));

    py::class_<DugType>(m, "DiscreteUniformGenerator", dug_docs)
        .def(py::init([](const py::int_& modulus) { return DugType(CheckedModulus(modulus)); }),
            py::arg("modulus"),
            py::doc(dug_init_docs))
        .def("GenerateInteger",
            [](const DugType& self) { return openfhe_python::IntegerToPyInt(self.GenerateInteger()); },
            py::doc(dug_GenerateInteger_docs))
        .def("GenerateVector",
            [](const DugType& self, uint32_t size) {
                if constexpr (sizeof(BasicInteger) > sizeof(uint64_t)) {
                    // DugType has no getter for the modulus, but an empty vector carries it
                    if (self.GenerateVector(0).GetModulus() > NativeInteger(std::numeric_limits<uint64_t>::max()))
                        throw py::value_error("samples for a modulus above 64 bits do not fit a numpy uint64 array; "
                                              "use GenerateInteger");
                }
                NativeVector values;
                {
                    py::gil_scoped_release release;
                    values = self.GenerateVector(size);
                }
                return ToArray(values);
            },
            py::arg("size"),
            py::doc(dug_GenerateVector_docs));

    py::class_<TugType>(m, "TernaryUniformGenerator", tug_docs)
        .def(py::init<>(),
            py::doc(tug_init_docs))
        .def("GenerateIntVector",
            [](const TugType& self, uint32_t size, uint32_t h) {
                std::vector<int32_t> values;
                // for size 0 and a nonzero h, OpenFHE would draw indices from the invalid range [0, -1]
                if (size > 0) {
                    py::gil_scoped_release release;
                    values = self.GenerateIntVector(size, h);
                }
                return ToArray(values);
            },
            py::arg("size"), py::arg("h") = 0,
            py::doc(tug_GenerateIntVector_docs));

    py::class_<BugType>(m, "BinaryUniformGenerator", bug_docs)
        .def(py::init<>(),
            py::doc(bug_init_docs))
        .def("GenerateInteger",
            [](const BugType& self) { return openfhe_python::IntegerToPyInt(self.GenerateInteger()); },
            py::doc(bug_GenerateInteger_docs))
        .def("GenerateVector",
            [](const BugType& self, uint32_t size) {
                NativeVector values;
                {
                    py::gil_scoped_release release;
                    values = self.GenerateVector(size, NativeInteger(2));
                }
                return ToArray(values);
            },
            py::arg("size"),
            py::doc(bug_GenerateVector_docs));
}
