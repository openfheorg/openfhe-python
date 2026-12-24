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
// ints and numpy arrays; the generators are immutable, so that sampling can release
// the GIL while other threads use the same generator.

#include "bindings.h"
#include "integer_conversions.h"

#include "openfhe.h"
#include "math/distrgen.h"

#include <pybind11/numpy.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <string>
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

template <typename Out, typename In>
py::array_t<Out> ToArray(const std::vector<In>& values) {
    py::array_t<Out> result(static_cast<py::ssize_t>(values.size()));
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

}  // namespace

void bind_distribution_generators(py::module& m) {
    py::class_<DggType>(m, "DiscreteGaussianGenerator",
            "Samples integers from the discrete Gaussian distribution centered at zero, using OpenFHE's "
            "cryptographically secure pseudorandom number generator.\n\n"
            "Real-valued noise can be sampled in fixed point: for a standard deviation sigma and a "
            "scale such as 2**40, DiscreteGaussianGenerator(sigma * scale).GenerateIntVector(size) / scale "
            "is Gaussian with a resolution of 1 / scale.")
        .def(py::init([](double std) { return DggType(CheckedStd(std)); }),
            py::arg("std") = 1.0,
            py::doc("Create a generator with the standard deviation std, which must be positive and at most 2^59."))
        .def("GetStd", &DggType::GetStd,
            py::doc("Get the standard deviation."))
        // DggType::GenerateInt supports only standard deviations below KARNEY_THRESHOLD
        .def("GenerateInt", [](const DggType& self) { return self.GenerateIntVector(1)[0]; },
            py::doc("Generate one sample."), release_gil)
        .def("GenerateIntVector",
            [](const DggType& self, uint32_t size) {
                std::vector<int64_t> values;
                {
                    py::gil_scoped_release release;
                    values = self.GenerateIntVector(size);
                }
                return ToArray<int64_t>(values);
            },
            py::arg("size"),
            py::doc("Generate size samples as a 1-D numpy int64 array."))
        .def_static("GenerateIntegerKarney",
            [](double mean, double stddev) {
                if (!(std::abs(mean) <= MAX_STD))
                    throw py::value_error("the absolute value of the mean must be at most 2^59, got " +
                                          std::to_string(mean));
                return DggType::GenerateIntegerKarney(mean, CheckedStd(stddev));
            },
            py::arg("mean"), py::arg("stddev"),
            py::doc("Generate one sample from the discrete Gaussian distribution with an arbitrary real center "
                    "mean and the standard deviation stddev, using Karney's method."));

    py::class_<DugType>(m, "DiscreteUniformGenerator",
            "Samples integers uniformly from [0, modulus), using OpenFHE's cryptographically secure "
            "pseudorandom number generator.")
        .def(py::init([](const py::int_& modulus) { return DugType(CheckedModulus(modulus)); }),
            py::arg("modulus"),
            py::doc("Create a generator for the given modulus, which must be positive and fit the native "
                    "integer size of the OpenFHE build (see get_native_int)."))
        .def("GenerateInteger",
            [](const DugType& self) { return openfhe_python::IntegerToPyInt(self.GenerateInteger()); },
            py::doc("Generate one sample."))
        .def("GenerateVector",
            [](const DugType& self, uint32_t size) {
                NativeVector values;
                {
                    py::gil_scoped_release release;
                    values = self.GenerateVector(size);
                }
                if constexpr (sizeof(BasicInteger) > sizeof(uint64_t)) {
                    if (values.GetModulus() > NativeInteger(std::numeric_limits<uint64_t>::max()))
                        throw py::value_error("samples for a modulus above 64 bits do not fit a numpy uint64 array; "
                                              "use GenerateInteger");
                }
                return ToArray(values);
            },
            py::arg("size"),
            py::doc("Generate size samples as a 1-D numpy uint64 array. The modulus must fit 64 bits."));

    py::class_<TugType>(m, "TernaryUniformGenerator",
            "Samples integers uniformly from {-1, 0, 1}, using OpenFHE's cryptographically secure "
            "pseudorandom number generator.")
        .def(py::init<>())
        .def("GenerateIntVector",
            [](const TugType& self, uint32_t size, uint32_t h) {
                std::vector<int32_t> values;
                if (size > 0) {
                    py::gil_scoped_release release;
                    values = self.GenerateIntVector(size, h);
                }
                return ToArray<int64_t>(values);
            },
            py::arg("size"), py::arg("h") = 0,
            py::doc("Generate size samples as a 1-D numpy int64 array. A nonzero h selects the sparse "
                    "distribution with exactly min(h, size) nonzero entries, roughly half of them 1 and "
                    "half of them -1."));

    py::class_<BugType>(m, "BinaryUniformGenerator",
            "Samples integers uniformly from {0, 1}, using OpenFHE's cryptographically secure "
            "pseudorandom number generator.")
        .def(py::init<>())
        .def("GenerateInteger",
            [](const BugType& self) { return openfhe_python::IntegerToPyInt(self.GenerateInteger()); },
            py::doc("Generate one sample."))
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
            py::doc("Generate size samples as a 1-D numpy uint64 array."));
}
