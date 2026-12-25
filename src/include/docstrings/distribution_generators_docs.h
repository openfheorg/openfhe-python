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
#ifndef __DISTRIBUTION_GENERATORS_DOCS_H__
#define __DISTRIBUTION_GENERATORS_DOCS_H__

// Docstrings for the bindings in src/lib/core/distribution_generators.cpp.
// These constants have external linkage, so this header must be included by
// distribution_generators.cpp only, like the other docstring headers.

const char* dgg_docs = R"pbdoc(
    Samples integers from the discrete Gaussian distribution centered at zero, using
    OpenFHE's cryptographically secure pseudorandom number generator.

    Real-valued noise can be sampled in fixed point: for a standard deviation sigma and a
    scale such as 2**40, DiscreteGaussianGenerator(sigma * scale).GenerateIntVector(size) / scale
    is Gaussian with a resolution of 1 / scale.
)pbdoc";

const char* dgg_init_docs = R"pbdoc(
    Create a discrete Gaussian generator.

    :param std: standard deviation; must be positive and at most 2^59
    :type std: float
    :raises ValueError: if the standard deviation is out of range
)pbdoc";

const char* dgg_GetStd_docs = R"pbdoc(
    Get the standard deviation of the generator.

    :return: the standard deviation
    :rtype: float
)pbdoc";

const char* dgg_GenerateInt_docs = R"pbdoc(
    Generate one sample.

    :return: the sample
    :rtype: int
)pbdoc";

const char* dgg_GenerateIntVector_docs = R"pbdoc(
    Generate a vector of samples.

    :param size: number of samples
    :type size: int
    :return: the samples as a 1-D int64 array
    :rtype: numpy.ndarray
)pbdoc";

const char* dgg_GenerateIntegerKarney_docs = R"pbdoc(
    Generate one sample from the discrete Gaussian distribution with an arbitrary real center,
    using Karney's method.

    The standard deviation must be at least 1, because the method becomes extremely slow below
    that for a non-integer center. DiscreteGaussianGenerator supports smaller standard
    deviations for a center of zero.

    :param mean: center of the distribution; its absolute value must be at most 2^59
    :type mean: float
    :param stddev: standard deviation; must be between 1 and 2^59
    :type stddev: float
    :return: the sample
    :rtype: int
    :raises ValueError: if an argument is out of range
)pbdoc";

const char* dug_docs = R"pbdoc(
    Samples integers uniformly from [0, modulus), using OpenFHE's cryptographically secure
    pseudorandom number generator.
)pbdoc";

const char* dug_init_docs = R"pbdoc(
    Create a discrete uniform generator.

    :param modulus: modulus; must be positive and fit the native integer size of the OpenFHE
        build (see get_native_int)
    :type modulus: int
    :raises ValueError: if the modulus is not positive
    :raises OverflowError: if the modulus does not fit the native integer size
)pbdoc";

const char* dug_GenerateInteger_docs = R"pbdoc(
    Generate one sample.

    :return: the sample
    :rtype: int
)pbdoc";

const char* dug_GenerateVector_docs = R"pbdoc(
    Generate a vector of samples.

    :param size: number of samples
    :type size: int
    :return: the samples as a 1-D uint64 array
    :rtype: numpy.ndarray
    :raises ValueError: if the modulus does not fit 64 bits (possible in 128-bit builds only)
)pbdoc";

const char* tug_docs = R"pbdoc(
    Samples integers uniformly from {-1, 0, 1}, using OpenFHE's cryptographically secure
    pseudorandom number generator.
)pbdoc";

const char* tug_init_docs = R"pbdoc(
    Create a ternary uniform generator.
)pbdoc";

const char* tug_GenerateIntVector_docs = R"pbdoc(
    Generate a vector of samples.

    A nonzero h selects the sparse ternary distribution: exactly min(h, size) entries are
    nonzero, roughly half of them 1 and half of them -1. It is meant for h much smaller than
    size. OpenFHE starts over until the numbers of 1 and -1 are balanced, which gets slow for
    large h: size = h = 2^18 can take a minute or more.

    :param size: number of samples
    :type size: int
    :param h: Hamming weight (number of nonzero entries) of the sparse distribution, or 0 for
        the uniform ternary distribution
    :type h: int
    :return: the samples as a 1-D int64 array
    :rtype: numpy.ndarray
)pbdoc";

const char* bug_docs = R"pbdoc(
    Samples integers uniformly from {0, 1}, using OpenFHE's cryptographically secure
    pseudorandom number generator.
)pbdoc";

const char* bug_init_docs = R"pbdoc(
    Create a binary uniform generator.
)pbdoc";

const char* bug_GenerateInteger_docs = R"pbdoc(
    Generate one sample.

    :return: the sample
    :rtype: int
)pbdoc";

const char* bug_GenerateVector_docs = R"pbdoc(
    Generate a vector of samples.

    :param size: number of samples
    :type size: int
    :return: the samples as a 1-D uint64 array
    :rtype: numpy.ndarray
)pbdoc";

#endif  // __DISTRIBUTION_GENERATORS_DOCS_H__
