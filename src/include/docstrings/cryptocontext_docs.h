//==================================================================================
// BSD 2-Clause License
//
// Copyright (c) 2023-2025, Duality Technologies Inc. and other contributors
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
#ifndef __CRYPTOCONTEXT_DOCS_H__
#define __CRYPTOCONTEXT_DOCS_H__

#include "pybind11/pybind11.h"
#include "pybind11/attr.h"

namespace py = pybind11;

// const char* cc_docs = R"doc(
//     test
// )doc";
// auto cc_docs2 = py::doc(cc_docs);

const char* cc_SetKeyGenLevel_docs = R"pbdoc(
    Deprecated: has no effect. Use the levels argument of the Eval*KeyGen and KeySwitchGen
    methods instead.

    :param level: ignored
    :type level: int
)pbdoc";

const char* cc_GetKeyGenLevel_docs = R"pbdoc(
    Deprecated: always returns 0. Use the levels argument of the Eval*KeyGen and KeySwitchGen
    methods instead.

    :return: 0
    :rtype: int
)pbdoc";

const char* cc_GetRingDimension_docs = R"pbdoc(
    Getter for ring dimension

    :return: The ring dimension
    :rtype: int
)pbdoc";

const char* cc_GetPlaintextModulus_docs = R"pbdoc(
    Get the plaintext modulus used for this context

    :return: The plaintext modulus
    :rtype: int
)pbdoc";

const char* cc_GetCyclotomicOrder_docs = R"pbdoc(
    Getter for cyclotomic order

    :return: cyclotomic order
    :rtype: int
)pbdoc";

const char* cc_GetElementParams_docs = R"pbdoc(
    Getter for the element (ring) parameters of the crypto context.

    Supplies the elementParams argument of GetPlaintextForDecrypt().

    :return: element parameters
    :rtype: ParmType
)pbdoc";

const char* cc_GetRootOfUnity_docs = R"pbdoc(
    Getter for the root of unity of the element parameters.

    DCRTPoly keeps a root of unity per RNS tower rather than one for the whole
    ciphertext modulus, so this returns 0 for every DCRTPoly context.

    :return: root of unity, 0 for DCRTPoly
    :rtype: int
)pbdoc";

const char* cc_GetModulus_docs = R"pbdoc(
    Getter for ciphertext modulus

    :return: modulus
    :rtype: int
)pbdoc";

const char* cc_Enable_docs = R"pbdoc(
    Enable a particular feature for use with this CryptoContext

    :param feature: the feature that should be enabled. 
                    The list of available features is defined in the PKESchemeFeature enum.
    :type feature: PKESchemeFeature
)pbdoc";

const char* cc_KeyGen_docs = R"pbdoc(
    Generates a standard public/secret key pair.

    :return: a public/secret key pair
    :rtype: KeyPair
)pbdoc";

const char* cc_EvalMultKeyGen_docs = R"pbdoc(
    EvalMultKeyGen creates a key that can be used with the OpenFHE EvalMult operator.
    The new evaluation key is stored in cryptocontext.

    :param privateKey: the private key
    :type privateKey: PrivateKey
    :param levels: number of RNS limbs to drop from the generated key relative to a full key
                   (0 by default). The key can only be applied to ciphertexts with at most
                   (full - levels) limbs. Not supported for BFV.
    :type levels: int
)pbdoc";

const char* cc_EvalMultKeysGen_docs = R"pbdoc(
    EvalMultsKeyGen creates a vector evalmult keys that can be used with the OpenFHE EvalMult operator.
    The 1st key (for s^2) is used for multiplication of ciphertexts of depth 1.
    The 2nd key (for s^3) is used for multiplication of ciphertexts of depth 2, etc.
    A vector of new evaluation keys is stored in cryptocontext.

    :param privateKey: the private key
    :type privateKey: PrivateKey
    :param levels: number of RNS limbs to drop from the generated keys relative to full keys
                   (0 by default). Not supported for BFV.
    :type levels: int
)pbdoc";

const char* cc_EvalRotateKeyGen_docs = R"pbdoc(
    EvalRotateKeyGen generates evaluation keys for a list of indices. Calls EvalAtIndexKeyGen under the hood.

    :param privateKey: private key
    :type privateKey: PrivateKey
    :param indexList: list of integers representing the indices
    :type indexList: list
    :param levels: number of RNS limbs to drop from the generated keys relative to full keys
                   (0 by default). Not supported for BFV.
    :type levels: int
)pbdoc";

const char* cc_MakeStringPlaintext_docs = R"pbdoc(
    MakeStringPlaintext constructs a StringEncoding in this context.

    :param str: string to be encoded
    :type str: str
    :return: plaintext
)pbdoc";

const char* cc_MakePackedPlaintext_docs = R"pbdoc(
    MakePackedPlaintext constructs a PackedEncoding in this context

    :param value: vector of signed integers mod t
    :type value: List[int]
    :param noiseScaleDeg: is degree of the scaling factor to encode the plaintext at
    :type noiseScaleDeg: int
    :param level: is the level to encode the plaintext at
    :type level: int
    :return: plaintext
    :rtype: Plaintext
)pbdoc";

const char* cc_MakeCoefPackedPlaintext_docs = R"pbdoc(
    MakeCoefPackedPlaintext constructs a CoefPackedEncoding in this context

    :param value: vector of signed integers mod t
    :type value: List[int]
    :param noiseScaleDeg: is degree of the scaling factor to encode the plaintext at
    :type noiseScaleDeg: int
    :param level: is the level to encode the plaintext at
    :type level: int
    :return: plaintext
    :rtype: Plaintext

)pbdoc";

const char* cc_MakeCKKSPackedPlaintextComplex_docs = R"pbdoc(
    MakeCKKSPackedPlaintext constructs a CKKSPackedEncoding in this context from a vector of complex numbers. Imaginary parts are only preserved when the context was configured with CCParamsCKKSRNS.SetCKKSDataType(CKKSDataType.COMPLEX); with the default REAL data type they are discarded.

    :param value: input vector of complex numbers
    :type value: List[complex]
    :param noiseScaleDeg: degree of scaling factor used to encode the vector
    :type noiseScaleDeg: int
    :param level: level at each the vector will get encrypted
    :type level: int
    :param params: ring-element parameters used to encode the plaintext; None derives them from the context at the given level
    :type params: openfhe.ParmType
    :param slots: number of slots
    :type slots: int
    :return: plaintext
    :rtype: Plaintext
)pbdoc";

const char* cc_MakeCKKSPlaintextReal_docs = R"pbdoc(
    MakeCKKSPackedPlaintext constructs a CKKSPackedEncoding in this context from a vector of real numbers

    :param value: input vector (of floats)
    :type value: list
    :param noiseScaleDeg: degree of scaling factor used to encode the vector
    :type noiseScaleDeg: int
    :param level: level at each the vector will get encrypted
    :type level: int
    :param params: ring-element parameters used to encode the plaintext; None derives them from the context at the given level
    :type params: openfhe.ParmType
    :param slots: number of slots
    :type slots: int
    :return: plaintext
    :rtype: Plaintext
)pbdoc";

const char* cc_EvalRotate_docs = R"pbdoc(
    Rotates a ciphertext by an index (positive index is a left shift, negative index is a right shift). Uses a rotation key stored in a crypto context. Calls EvalAtIndex under the hood.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param index: rotation index
    :type index: int
    :return: a rotated ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalFastRotationPreCompute_docs = R"pbdoc(
    EvalFastRotationPrecompute implements the precomputation step of hoisted automorphisms.

    Please refer to Section 5 of Halevi and Shoup, "Faster Homomorphic
    linear transformations in HELib." for more details, link:
    https://eprint.iacr.org/2018/244.

    Generally, automorphisms are performed with three steps:
    (1) The automorphism is applied to the ciphertext.
    (2) The automorphed values are decomposed into digits.
    (3) Key switching is applied to enable further computations on the ciphertext.

    Hoisted automorphisms are a technique that performs the digit decomposition for the original ciphertext first,
    and then performs the automorphism and the key switching on the decomposed digits.
    The benefit of this is that the digit decomposition is independent of the automorphism rotation index,
    so it can be reused for multiple different indices.
    This can greatly improve performance when we have to compute many automorphisms on the same ciphertext.
    This routinely happens when we do permutations (EvalPermute).

    EvalFastRotationPrecompute implements the digit decomposition step of hoisted automorphisms.

    :param ciphertext: the input ciphertext on which to do the precomputation (digit decomposition)
    :type ciphertext: Ciphertext
    :return: the precomputed ciphertext created using the digit decomposition
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalFastRotation_docs = R"pbdoc(
    EvalFastRotation implements the automorphism and key switching step of hoisted automorphisms.

    Please refer to Section 5 of Halevi and Shoup, "Faster Homomorphic
    linear transformations in HELib." for more details, link:
    https://eprint.iacr.org/2018/244.

    Generally, automorphisms are performed with three steps:
    (1) The automorphism is applied to the ciphertext.
    (2) The automorphed values are decomposed into digits.
    (3) Key switching is applied to enable further computations on the ciphertext.

    Hoisted automorphisms are a technique that performs the digit decomposition for the original ciphertext first,
    and then performs the automorphism and the key switching on the decomposed digits.
    The benefit of this is that the digit decomposition is independent of the automorphism rotation index,
    so it can be reused for multiple different indices.
    This can greatly improve performance when we have to compute many automorphisms on the same ciphertext.
    This routinely happens when we do permutations (EvalPermute).

    EvalFastRotation implements the automorphism and key switching step of hoisted automorphisms.

    This method assumes that all required rotation keys exist.
    This may not be true if we are using baby-step/giant-step key switching.
    Please refer to Section 5.1 of the above reference and EvalPermuteBGStepHoisted to see how to deal with this issue.

    :param ciphertext:  the input ciphertext to perform the automorphism on
    :type ciphertext: Ciphertext
    :param index: the index of the rotation. Positive indices correspond to left rotations and negative indices correspond to right rotations.
    :type index: int
    :param m: is the cyclotomic order
    :type m: int
    :param digits: the precomputed ciphertext created by EvalFastRotationPrecompute using the digit decomposition at the precomputation step
    :type digits: Ciphertext
    :return: the rotated ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalFastRotationDefaultOrder_docs = R"pbdoc(
    EvalFastRotation with the default cyclotomic order (2 * ring dimension); see the overload
    that takes m.

    :param ciphertext: the input ciphertext to perform the automorphism on
    :type ciphertext: Ciphertext
    :param index: the index of the rotation. Positive indices correspond to left rotations and negative indices correspond to right rotations.
    :type index: int
    :param digits: the precomputed ciphertext created by EvalFastRotationPrecompute using the digit decomposition at the precomputation step
    :type digits: Ciphertext
    :return: the rotated ciphertext
    :rtype: Ciphertext
)pbdoc";


const char* cc_EvalFastRotationExt_docs = R"pbdoc(
    Only supported for hybrid key switching. Performs fast (hoisted) rotation and returns the results in the extended CRT basis P*Q

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param index: the rotation index
    :type index: int
    :param digits: the precomputed ciphertext created by EvalFastRotationPrecompute
    :type digits: Ciphertext
    :param addFirst: if true, the first element c0 is also computed (otherwise ignored)
    :type addFirst: bool
    :return: resulting ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalAtIndex_docs = R"pbdoc(
    Rotates a ciphertext by an index (positive index is a left shift, negative index is a right shift). Uses a rotation key stored in a crypto context.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param index: rotation index
    :type index: int
    :return: a rotated ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalAtIndexKeyGen_docs = R"pbdoc(
    EvalAtIndexKeyGen generates evaluation keys for a list of rotation indices

    :param privateKey: the private key
    :type privateKey: PrivateKey
    :param indexList: list of indices
    :type indexList: list
    :param levels: number of RNS limbs to drop from the generated keys relative to full keys
                   (0 by default). The keys can only be applied to ciphertexts with at most
                   (full - levels) limbs. Not supported for BFV.
    :type levels: int
    :return: None
)pbdoc";

const char* cc_EncryptPubkey_docs = R"doc(
    Encrypt a plaintext using a given public key

    :param plaintext: plaintext
    :type plaintext: ConstPlaintext
    :param publicKey: public key
    :type publicKey: PublicKey
    :return: ciphertext (or null on failure)
    :rtype: Ciphertext
)doc";

const char* cc_EncryptPrivkey_docs = R"doc(
    Encrypt a plaintext using a given private key

    :param plaintext: plaintext
    :type plaintext: ConstPlaintext
    :param privateKey: private key
    :type privateKey: PrivateKey
    :return: ciphertext (or null on failure)
    :rtype: Ciphertext
)doc";

const char* cc_Decrypt_docs = R"pbdoc(
    Decrypt a single ciphertext into the appropriate plaintext

    :param ciphertext: ciphertext to decrypt
    :type ciphertext: Ciphertext
    :param privateKey: decryption key
    :type privateKey: PrivateKey
    :return: decrypted plaintext
    :rtype: Plaintext
)pbdoc";

const char* cc_KeySwitchGen_docs = R"pbdoc(
    Generates a key switching key from one secret key to another.

    :param oldPrivateKey: Original secret key.
    :type oldPrivateKey: PrivateKey
    :param newPrivateKey: Target secret key.
    :type newPrivateKey: PrivateKey
    :param levels: number of RNS limbs to drop from the generated key relative to a full key
                   (0 by default). The key can only be applied to ciphertexts with at most
                   (full - levels) limbs. Not supported for BFV.
    :type levels: int
    :return: New evaluation key for key switching.
    :rtype: EvalKey
)pbdoc";

const char* cc_EvalAdd_docs = R"pbdoc(
    Homomorphic addition of two ciphertexts

    :param ciphertext1: first addend
    :type ciphertext1: Ciphertext
    :param ciphertext2: second addend
    :type ciphertext2: Ciphertext
    :return: the result as a new ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalAddfloat_docs = R"pbdoc(
    EvalAdd - OpenFHE EvalAdd method for a ciphertext and a real number. Supported only in CKKS.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param scalar: a real number
    :type scalar: float
    :return: new ciphertext for ciphertext + constant
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalAddPlaintext_docs = R"pbdoc(
    EvalAdd - OpenFHE EvalAdd method for a ciphertext and plaintext

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param plaintext: input plaintext
    :type plaintext: Plaintext
    :return: new ciphertext for ciphertext + constant
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalAddInPlace_docs = R"pbdoc(
    In-place homomorphic addition of two ciphertexts

    :param ciphertext1: input/output ciphertext (first addend)
    :type ciphertext1: Ciphertext
    :param ciphertext2: second addend
    :type ciphertext2: Ciphertext
)pbdoc";

const char* cc_EvalAddInPlacePlaintext_docs = R"pbdoc(
    In-place addition for a ciphertext and plaintext

    :param ciphertext: Input/output ciphertext
    :type ciphertext: Ciphertext
    :param plaintext: Input plaintext
    :type plaintext: Plaintext
)pbdoc";

const char* cc_EvalAddMutable_docs = R"pbdoc(
    Homomorphic addition of two mutable ciphertexts (they can be changed during the operation)

    :param ciphertext1: first addend
    :type ciphertext1: Ciphertext
    :param ciphertext2: second addend
    :type ciphertext2: Ciphertext
    :return: the result as a new ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalAddMutablePlaintext_docs = R"pbdoc(
    Homomorphic addition a mutable ciphertext and plaintext

    :param ciphertext: ciphertext
    :type ciphertext: Ciphertext
    :param plaintext: plaintext
    :type plaintext: Plaintext
    :return: new ciphertext for ciphertext + plaintext
    :rtype: Ciphertext
)pbdoc";


const char* cc_EvalAddMutableInPlace_docs = R"pbdoc(
    Homomorphic addition a mutable ciphertext and plaintext

    :param ciphertext1: first addend
    :type ciphertext1: Ciphertext
    :param ciphertext2: second addend
    :type ciphertext2: Ciphertext
)pbdoc";

const char* cc_EvalSub_docs = R"pbdoc(
    Homomorphic subtraction of two ciphertexts

    :param ciphertext1: minuend
    :type ciphertext1: Ciphertext
    :param ciphertext2: subtrahend
    :type ciphertext2: Ciphertext
    :return: the result as a new ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalSubfloat_docs = R"pbdoc(
    Subtraction of a ciphertext and a real number. Supported only in CKKS.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param scalar: a real number
    :type scalar: float
    :return: new ciphertext for ciphertext - constant
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalSubPlaintext_docs = R"pbdoc(
    Homomorphic subtraction of a plaintext from a ciphertext

    :param ciphertext: minuend
    :type ciphertext: Ciphertext
    :param plaintext: subtrahend
    :type plaintext: Plaintext
    :return: new ciphertext for ciphertext - plaintext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalSubInPlace_docs = R"pbdoc(
    In-place homomorphic subtraction of two ciphertexts

    :param ciphertext1: minuend
    :type ciphertext1: Ciphertext
    :param ciphertext2: subtrahend
    :type ciphertext2: Ciphertext
)pbdoc";

const char* cc_EvalSubInPlacefloat_docs = R"pbdoc(
    In-place subtraction of a ciphertext and a real number. Supported only in CKKS.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param scalar: a real number
    :type scalar: float
)pbdoc";

// EvalSubMutable
const char* cc_EvalSubMutable_docs = R"pbdoc(
    Homomorphic subtraction of two mutable ciphertexts

    :param ciphertext1: minuend
    :type ciphertext1: Ciphertext
    :param ciphertext2: subtrahend
    :type ciphertext2: Ciphertext
    :return: the result as a new ciphertext
)pbdoc";

// EvalSubMutableInPlace
const char* cc_EvalSubMutableInPlace_docs = R"pbdoc(
    In-place homomorphic subtraction of two mutable ciphertexts

    :param ciphertext1: minuend
    :type ciphertext1: Ciphertext
    :param ciphertext2: subtrahend
    :type ciphertext2: Ciphertext
)pbdoc";

// EvalSubMutablePlaintext
const char* cc_EvalSubMutablePlaintext_docs = R"pbdoc(
    Homomorphic subtraction of mutable ciphertext and plaintext

    :param ciphertext: minuend
    :type ciphertext: Ciphertext
    :param plaintext: subtrahend
    :type plaintext: Plaintext
    :return: new ciphertext for ciphertext - plaintext
)pbdoc";

const char* cc_EvalMult_docs = R"pbdoc(
    EvalMult - OpenFHE EvalMult method for a pair of ciphertexts (uses a relinearization key from the crypto context)

    :param ciphertext1: multiplier
    :type ciphertext1: Ciphertext
    :param ciphertext2: multiplicand
    :type ciphertext2: Ciphertext
    :return: new ciphertext for ciphertext1 * ciphertext2
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalMultfloat_docs = R"pbdoc(
    Multiplication of a ciphertext by a real number. Supported only in CKKS.

    :param ciphertext: multiplier
    :type ciphertext: Ciphertext
    :param scalar: multiplicand
    :type scalar: float
    :return: the result of multiplication
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalMultPlaintext_docs = R"pbdoc(
    Multiplication of a ciphertext by a plaintext

    :param ciphertext: multiplier
    :type ciphertext: Ciphertext
    :param plaintext: multiplicand
    :type plaintext: Plaintext
    :return: the result of multiplication
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalMultMutable_docs = R"pbdoc(
    EvalMult - OpenFHE EvalMult method for a pair of mutable ciphertexts (uses a relinearization key from the crypto context)

    :param ciphertext1: multiplier
    :type ciphertext1: Ciphertext
    :param ciphertext2: multiplicand
    :type ciphertext2: Ciphertext
    :return: new ciphertext for ciphertext1 * ciphertext2
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalMultMutablePlaintext_docs = R"pbdoc(
    Multiplication of mutable ciphertext and plaintext
    :param ciphertext: multiplier
    :type ciphertext: Ciphertext
    :param plaintext: multiplicand
    :type plaintext: Plaintext
    :return: the result of multiplication
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalMultMutableInPlace_docs = R"pbdoc(
    In-place EvalMult method for a pair of mutable ciphertexts (uses a relinearization key from the crypto context)

    :param ciphertext1: multiplier
    :type ciphertext1: Ciphertext
    :param ciphertext2: multiplicand
    :type ciphertext2: Ciphertext
)pbdoc";

const char* cc_EvalSquare_docs = R"pbdoc(
    Efficient homomorphic squaring of a ciphertext - uses a relinearization key stored in the crypto context

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :return: squared ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalSquareMutable_docs = R"pbdoc(
    Efficient homomorphic squaring of a mutable ciphertext - uses a relinearization key stored in the crypto context

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :return: squared ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalSquareInPlace_docs = R"pbdoc(
    In-place homomorphic squaring of a mutable ciphertext - uses a relinearization key stored in the crypto context

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
)pbdoc";


const char* cc_EvalMultNoRelin_docs = R"pbdoc(
    Homomorphic multiplication of two ciphertexts without relinearization

    :param ciphertext1: multiplier
    :type ciphertext1: Ciphertext
    :param ciphertext2: multiplicand
    :type ciphertext2: Ciphertext
    :return: new ciphertext for ciphertext1 * ciphertext2
    :rtype: Ciphertext
)pbdoc";

const char* cc_Relinearize_docs = R"pbdoc(
    Homomorphic multiplication of two ciphertexts withour relinearization

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :return: relinearized ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_RelinearizeInPlace_docs = R"pbdoc(
    In-place relinearization of a ciphertext to the lowest level (with 2 polynomials per ciphertext).

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
)pbdoc";

const char* cc_EvalMultAndRelinearize_docs = R"pbdoc(
    Homomorphic multiplication of two ciphertexts followed by relinearization to the lowest level

    :param ciphertext1: first input ciphertext
    :type ciphertext1: Ciphertext
    :param ciphertext2: second input ciphertext
    :type ciphertext2: Ciphertext
    :return: new ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalNegate_docs = R"pbdoc(
    Negates a ciphertext

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :return: new ciphertext: -ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalNegateInPlace_docs = R"pbdoc(
    In-place negation of a ciphertext

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
)pbdoc";

const char* cc_EvalChebyshevSeries_docs = R"pbdoc(
    Method for evaluating Chebyshev polynomial interpolation; first the range [a,b] is mapped to [-1,1] using linear transformation 1 + 2 (x-a)/(b-a) If the degree of the polynomial is less than 5, use EvalChebyshevSeriesLinear (naive linear method), otherwise, use EvalChebyshevSeriesPS (Paterson-Stockmeyer method). Supported only in CKKS.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param coefficients: is the vector of coefficients in Chebyshev expansion
    :type coefficients: list
    :param a: lower bound of argument for which the coefficients were found
    :type a: float
    :param b: upper bound of argument for which the coefficients were found
    :type b: float
    :return: the result of polynomial evaluation
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalChebyshevSeriesLinear_docs = R"pbdoc(
    Naive linear method for evaluating Chebyshev polynomial interpolation; first the range [a,b] is mapped to [-1,1] using linear transformation 1 + 2 (x-a)/(b-a). Supported only in CKKS.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param coefficients:  is the vector of coefficients in Chebyshev expansion
    :type coefficients: list
    :param a: lower bound of argument for which the coefficients were found
    :type a: float
    :param b: upper bound of argument for which the coefficients were found
    :type b: float
    :return: the result of polynomial evaluation
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalChebyshevSeriesPS_docs = R"pbdoc(
    Paterson-Stockmeyer method for evaluating Chebyshev polynomial interpolation; first the range [a,b] is mapped to [-1,1] using linear transformation 1 + 2 (x-a)/(b-a). Supported only in CKKS.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param coefficients: is the vector of coefficients in Chebyshev expansion
    :type coefficients: list
    :param a: lower bound of argument for which the coefficients were found
    :type a: float
    :param b: upper bound of argument for which the coefficients were found
    :type b: float
    :return: the result of polynomial evaluation
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalChebyshevFunction_docs = R"pbdoc(
    Method for calculating Chebyshev evaluation on a ciphertext for a smooth input function over the range [a,b]. Supported only in CKKS.

    :param func: the function to be approximated
    :type func: function
    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param a: lower bound of argument for which the coefficients were found
    :type a: float
    :param b: upper bound of argument for which the coefficients were found
    :type b: float
    :param degree: Desired degree of approximation
    :type degree: int
    :return: the coefficients of the Chebyshev approximation.
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalSin_docs = R"pbdoc(
    Evaluate approximate sine function on a ciphertext using the Chebyshev approximation. Supported only in CKKS.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param a: lower bound of argument for which the coefficients were found
    :type a: float
    :param b: upper bound of argument for which the coefficients were found
    :type b: float
    :param degree: Desired degree of approximation
    :type degree: int
    :return: the result of polynomial evaluation.
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalCos_docs = R"pbdoc(
    Evaluate approximate cosine function on a ciphertext using the Chebyshev approximation. Supported only in CKKS.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param a: lower bound of argument for which the coefficients were found
    :type a: float
    :param b: upper bound of argument for which the coefficients were found
    :type b: float
    :param degree: Desired degree of approximation
    :type degree: int
    :return: the result of polynomial evaluation.
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalLogistic_docs = R"pbdoc(
    Evaluate approximate logistic function 1/(1 + exp(-x)) on a ciphertext using the Chebyshev approximation. Supported only in CKKS.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param a: lower bound of argument for which the coefficients were found
    :type a: float
    :param b: upper bound of argument for which the coefficients were found
    :type b: float
    :param degree: Desired degree of approximation
    :type degree: int
    :return: the result of polynomial evaluation.
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalDivide_docs = R"pbdoc(
    Evaluate approximate division function 1/x where x >= 1 on a ciphertext using the Chebyshev approximation. Supported only in CKKS.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param a: lower bound of argument for which the coefficients were found
    :type a: float
    :param b: upper bound of argument for which the coefficients were found
    :type b: float
    :param degree: Desired degree of approximation
    :type degree: int
    :return: the result of polynomial evaluation.
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalSumKeyGen_docs = R"pbdoc(
    EvalSumKeyGen Generates the key map to be used by EvalSum

    :param privateKey: private key
    :type privateKey: PrivateKey
    :param levels: number of RNS limbs to drop from the generated keys relative to full keys
                   (0 by default). The keys can only be applied to ciphertexts with at most
                   (full - levels) limbs. Not supported for BFV.
    :type levels: int
    :return: None
)pbdoc";

const char* cc_EvalSumRowsKeyGen_docs = R"pbdoc(
    Generates automorphism keys for EvalSumRows (only for packed encoding).

    :param privateKey: Private key used for key generation.
    :type privateKey: PrivateKey
    :param rowSize: Number of slots per row in the packed matrix.
    :type rowSize: int
    :param subringDim: Subring dimension (use cyclotomic order if 0).
    :type subringDim: int
    :param levels: number of RNS limbs to drop from the generated keys relative to full keys
                   (0 by default).
    :type levels: int
    :return: Map of generated evaluation keys.
    :rtype: EvalKeyMap
)pbdoc";

const char* cc_EvalSumRowsKeyGenPublicKey_docs = R"pbdoc(
    Generates automorphism keys for EvalSumRows (only for packed encoding). Kept for backwards
    compatibility; the public key is unused.

    :param privateKey: Private key used for key generation.
    :type privateKey: PrivateKey
    :param publicKey: Unused.
    :type publicKey: PublicKey
    :param rowSize: Number of slots per row in the packed matrix.
    :type rowSize: int
    :param subringDim: Subring dimension (use cyclotomic order if 0).
    :type subringDim: int
    :return: Map of generated evaluation keys.
    :rtype: EvalKeyMap
)pbdoc";

const char* cc_EvalSumColsKeyGen_docs = R"pbdoc(
    Generates automorphism keys for EvalSumCols (only for packed encoding).

    :param privateKey: Private key used for key generation.
    :type privateKey: PrivateKey
    :param levels: number of RNS limbs to drop from the generated keys relative to full keys
                   (0 by default).
    :type levels: int
    :return: Map of generated evaluation keys.
    :rtype: EvalKeyMap
)pbdoc";

const char* cc_EvalSumRows_docs = R"pbdoc(
    Sums all elements across each row in a packed-encoded matrix ciphertext.

    :param ciphertext: Input ciphertext.
    :type ciphertext: Ciphertext
    :param numRows: Number of rows in the matrix.
    :type numRows: int
    :param evalSumKeyMap: Map of evaluation keys generated for row summation.
    :type evalSumKeyMap: EvalKeyMap
    :param subringDim: Subring dimension (use full cyclotomic order if 0).
    :type subringDim: int
    :return: Ciphertext: Ciphertext containing row-wise sums.
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalSumCols_docs = R"pbdoc(
    Sums all elements across each column in a packed-encoded matrix ciphertext.

    :param ciphertext: Input ciphertext.
    :type ciphertext: Ciphertext
    :param numCols: Number of columns in the matrix.
    :type numCols: int
    :param evalSumKeyMap: Map of evaluation keys generated for column summation.
    :type evalSumKeyMap: EvalKeyMap
    :return: Ciphertext: Ciphertext containing column-wise sums.
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalInnerProduct_docs = R"pbdoc(
    Evaluates inner product in packed encoding (uses EvalSum)

    :param ciphertext1: first vector
    :type ciphertext1: Ciphertext
    :param ciphertext2: second vector
    :type ciphertext2: Ciphertext
    :param batchSize: size of the batch to be summed up
    :type batchSize: int
    :return: Ciphertext: resulting ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalInnerProductPlaintext_docs = R"pbdoc(
    Evaluates inner product in packed encoding (uses EvalSum)

    :param ciphertext: first vector - ciphertext
    :type ciphertext: Ciphertext
    :param plaintext: second vector - plaintext
    :type plaintext: Plaintext
    :param batchSize: size of the batch to be summed up
    :type batchSize: int
    :return: Ciphertext: resulting ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_MultipartyKeyGen_docs = R"pbdoc(
    Threshold FHE: Generation of a public key derived from a previous joined public key (for prior secret shares) and the secret key share of the current party.

    :param publicKey:  joined public key from prior parties.
    :type publicKey: PublicKey
    :param makeSparse: set to true if ring reduce by a factor of 2 is to be used. NOT SUPPORTED BY ANY SCHEME ANYMORE.
    :type makeSparse: bool
    :param fresh: set to true if proxy re-encryption is used in the multi-party protocol or star topology is used
    :type fresh: bool
    :return: KeyPair: key pair including the secret share for the current party and joined public key
    :rtype: KeyPair
)pbdoc";

const char* cc_MultipartyKeyGen_vector_docs = R"pbdoc(
    Threshold FHE: Generates a public key from a vector of secret shares. ONLY FOR DEBUGGIN PURPOSES. SHOULD NOT BE USED IN PRODUCTION.

    :param privateKeyVec: secret key shares.
    :type privateKeyVec: List[PrivateKey]
    :return KeyPair: key pair including the private for the current party and joined public key
    :rtype: KeyPair
)pbdoc";

const char* cc_MultipartyDecryptLead_docs = R"pbdoc(
    Threshold FHE: Method for decryption operation run by the lead decryption client

    :param ciphertextVec: a list of ciphertexts
    :type ciphertextVec: list
    :param privateKey:  secret key share used for decryption.
    :type privateKey: PrivateKey
    :return: list of partially decrypted ciphertexts.
    :rtype: List[Ciphertext]
)pbdoc";

const char* cc_MultipartyDecryptMain_docs = R"pbdoc(
    Threshold FHE: "Partial" decryption computed by all parties except for the lead one

    :param ciphertextVec: a list of ciphertexts
    :type ciphertextVec: list
    :param privateKey:  secret key share used for decryption.
    :type privateKey: PrivateKey
    :return: list of partially decrypted ciphertexts.
    :rtype: List[Ciphertext]
)pbdoc";

const char* cc_MultipartyDecryptFusion_docs = R"pbdoc(
    Threshold FHE: Method for combining the partially decrypted ciphertexts and getting the final decryption in the clear.

    :param partialCiphertextVec: list of "partial" decryptions
    :type partialCiphertextVec: list
    :return: Plaintext: resulting plaintext
    :rtype: Plaintext
)pbdoc";

const char* cc_MultiKeySwitchGen_docs = R"pbdoc(
    Threshold FHE: Generates a joined evaluation key from the current secret share and a prior joined evaluation key

    :param originalPrivateKey: secret key transformed from.
    :type originalPrivateKey: PrivateKey
    :param newPrivateKey: secret key transformed from.
    :type newPrivateKey: PrivateKey
    :param evalKey: the prior joined evaluation key.
    :type evalKey: EvalKey
    :return: EvalKey: the new joined evaluation key.
    :rtype: EvalKey
)pbdoc";

const char* cc_GetEvalMultKeyVector_docs = R"pbdoc(
    Get relinearization keys for a specific secret key tag

    :param keyTag: key identifier used for private key
    :type keyTag: str
    :return: EvalKeyVector: vector with all relinearization keys.
    :rtype: EvalKeyVector
)pbdoc";

const char* cc_GetEvalAutomorphismKeyMap_docs = R"pbdoc(
    Get automorphism keys for a specific secret key tag

    :param keyTag: key identifier used for private key
    :type keyTag: str
    :return: EvalKeyMap: map with all automorphism keys.
    :rtype: EvalKeyMap
)pbdoc";

const char* cc_GetExistingEvalAutomorphismKeyIndices_docs = R"pbdoc(
    Get the automorphism indices of all evaluation keys held for a secret key tag, including
    the conjugation keys generated by EvalBootstrapKeyGen.

    These are automorphism indices, not the slot offsets passed to EvalRotateKeyGen. Map a
    signed offset with FindAutomorphismIndex() to look it up here.

    :param keyTag: secret key identifier, obtained with secretKey.GetKeyTag()
    :type keyTag: str
    :return: sorted list of unique automorphism indices; empty if no keys exist for the tag
    :rtype: list[int]
)pbdoc";

const char* cc_GetEvalSumKeyMap_docs = R"pbdoc(
    Get a map of summation keys (each is composed of several automorphism keys) for a specific secret key tag
    :return: EvalKeyMap: key map
    :rtype: EvalKeyMap
    :param keyTag: secret key identifier
    :type keyTag: str
)pbdoc";
const char* cc_InsertEvalSumKey_docs = R"pbdoc(
    InsertEvalSumKey - add the given map of keys to the map, replacing the existing map if there

    :param evalKeyMap: key map
    :type evalKeyMap: EvalKeyMap
    :param keyTag: secret key identifier; empty means the keys carry their own tag
    :type keyTag: str
)pbdoc";

const char* cc_MultiEvalAtIndexKeyGen_docs = R"pbdoc(
    Threshold FHE: Generates joined rotation keys from the current secret key and prior joined rotation keys

    :param privateKey: secret key share
    :type privateKey: PrivateKey
    :param evalKeyMap: a map with prior joined rotation keys
    :type evalKeyMap: EvalKeyMap
    :param indexList: a vector of rotation indices
    :type indexList: List[int32]
    :param keyTag: new key identifier used for resulting evaluation key
    :type keyTag: str
    :return: EvalKeyMap: a map with new joined rotation keys
    :rtype: EvalKeyMap
)pbdoc";

const char* cc_MultiEvalSumKeyGen_docs = R"pbdoc(
    Threshold FHE: Generates joined summation evaluation keys from the current secret share and prior joined summation keys

    :param privateKey: secret key share
    :type privateKey: PrivateKey
    :param evalKeyMap: a map with prior joined summation keys
    :type evalKeyMap: EvalKeyMap
    :param keyTag: new key identifier used for resulting evaluation key
    :type keyTag: str
    :return: EvalKeyMap: new joined summation keys
    :rtype: EvalKeyMap
)pbdoc";

const char* cc_MultiAddEvalAutomorphismKeys_docs = R"pbdoc(
    Threshold FHE: Adds two prior evaluation key sets for automorphisms

    :param evalKeyMap1: first automorphism key set
    :type evalKeyMap1: EvalKeyMap
    :param evalKeyMap2: second automorphism key set
    :type evalKeyMap2: EvalKeyMap
    :param keyTag: new key identifier used for resulting evaluation key
    :type keyTag: str
    :return: the new joined key set for summation
    :rtype: evalKeyMap
)pbdoc";

const char* cc_MultiAddPubKeys_docs = R"pbdoc(
    Threshold FHE: Adds two prior public keys

    :param publicKey1: first public key
    :type publicKey1: PublicKey
    :param publicKey2: second public key
    :type publicKey2: PublicKey
    :param keyTag: new key identifier used for the resulting key
    :type keyTag: str
    :return: the new combined key
    :rtype: PublicKey
)pbdoc";

const char* cc_MultiAddEvalKeys_docs = R"pbdoc(
    Threshold FHE: Adds two prior evaluation keys

    :param evalKey1: first evaluation key
    :type evalKey1: EvalKey
    :param evalKey2: second evaluation key
    :type evalKey2: EvalKey
    :param keyTag: new key identifier used for resulting evaluation key
    :type keyTag: str
    :return: the new joined key
    :rtype: EvalKey
)pbdoc";

const char* cc_MultiMultEvalKey_docs = R"pbdoc(
    Threshold FHE: Generates a partial evaluation key for homomorphic multiplication based on the current secret share and an existing partial evaluation key

    :param privateKey: current secret share
    :type privateKey: PrivateKey
    :param evalKey: prior evaluation key
    :type evalKey: EvalKey
    :param keyTag: new key identifier used for resulting evaluation key
    :type keyTag: str
    :return: the new joined key
    :rtype: EvalKey
)pbdoc";

const char* cc_MultiAddEvalSumKeys_docs = R"pbdoc(
    Threshold FHE: Adds two prior evaluation key sets for summation

    :param evalKeyMap1: first summation key set
    :type evalKeyMap1: EvalKeyMap
    :param evalKeyMap2: second summation key set
    :type evalKeyMap2: EvalKeyMap
    :param keyTag: new key identifier used for resulting evaluation key
    :type keyTag: str
    :return: the neew joined key set for summation
    :rtype: EvalKeyMap
)pbdoc";

const char* cc_MultiAddEvalMultKeys_docs = R"pbdoc(
    Threshold FHE: Adds two prior evaluation key sets for summation

    :param evalKey1: first evaluation key
    :type evalKey1: EvalKey
    :param evalKey2: second evaluation key
    :type evalKey2: EvalKey
    :param keyTag: new key identifier used for resulting evaluation key
    :type keyTag: str
    :return: the new joined key
    :rtype: EvalKey
)pbdoc";

const char* cc_IntBootDecrypt_docs = R"pbdoc(
    Performs masked decryption for interactive bootstrapping (2-party protocol).

    :param privateKey: Secret key share
    :type privateKey: PrivateKey
    :param ciphertext: Input Ciphertext
    :type ciphertext: Ciphertext
    :return: Resulting ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_IntBootEncrypt_docs = R"pbdoc(
    Encrypts Client's masked decryption for interactive bootstrapping. Increases ciphertext modulus to allow further computation. Done by Client.

    :param publicKey: Joined public key (Threshold FHE)
    :type publicKey: PublicKey
    :param ciphertext: Input Ciphertext
    :type ciphertext: Ciphertext
    :return: Resulting ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_IntBootAdd_docs = R"pbdoc(
    Combines encrypted and unencrypted masked decryptions in 2-party interactive bootstrapping. It is the last step in the boostrapping.

    :param ciphertext1: Encrypted masked decryption
    :type ciphertext1: Ciphertext
    :param ciphertext2: Unencrypted masked decryption
    :type ciphertext2: Ciphertext
    :return: Refreshed ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_IntBootAdjustScale_docs = R"pbdoc(
    Prepares a ciphertext for interactive bootstrapping.

    :param ciphertext: Input ciphertext
    :type ciphertext: Ciphertext
    :return: Adjusted ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_IntMPBootAdjustScale_docs = R"pbdoc(
    Threshold FHE: Prepare a ciphertext for Multi-Party Interactive Bootstrapping.

    :param ciphertext: Input Ciphertext
    :type ciphertext: Ciphertext
    :return: Resulting Ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_IntMPBootRandomElementGenPublicKey_docs = R"pbdoc(
    Threshold FHE: Generate a common random polynomial for Multi-Party Interactive Bootstrapping

    :param publicKey: the scheme public key (you can also provide the lead party's public-key)
    :type publicKey: PublicKey
    :return: Resulting ring element
    :rtype: Ciphertext
)pbdoc";

const char* cc_IntMPBootRandomElementGenCiphertext_docs = R"pbdoc(
    Threshold FHE: Generate a common random polynomial for Multi-Party Interactive Bootstrapping

    :param ciphertext: reference ciphertext used to derive cryptographic parameters
    :type ciphertext: Ciphertext
    :return: Resulting ring element
    :rtype: Ciphertext
)pbdoc";

const char* cc_IntMPBootDecrypt_docs = R"pbdoc(
    Threshold FHE: Does masked decryption as part of Multi-Party Interactive Bootstrapping. Each party calls this function as part of the protocol

    :param privateKey: secret key share for party i
    :type privateKey: PrivateKey
    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param a: input common random polynomial
    :type a: Ciphertext
    :return: Resulting masked decryption
    :rtype: Ciphertext
)pbdoc";

const char* cc_IntMPBootAdd_docs = R"pbdoc(
    Threshold FHE: Aggregates a vector of masked decryptions and re-encryotion shares, which is the second step of the interactive multiparty bootstrapping procedure.

    :param sharePairVec: vector of pair of ciphertexts, each element of this vector contains (h_0i, h_1i) - the masked-decryption and encryption shares ofparty i
    :type sharePairVec: List[List[Ciphertext]]
    :return: aggregated pair of shares ((h_0, h_1)
    :rtype: List[Ciphertext]
)pbdoc";

const char* cc_IntMPBootEncrypt_docs = R"pbdoc(
    Threshold FHE: Does public key encryption of lead party's masked decryption as part of interactive multi-party bootstrapping, which increases the ciphertext modulus and enables future computations. This operation is done by the lead party as the final step of interactive multi-party bootstrapping.

    :param publicKey: the lead party's public key
    :type publicKey: PublicKey
    :param sharePair: aggregated decryption and re-encryption shares
    :type sharePair: List[Ciphertext]
    :param a: common random ring element
    :type a: Ciphertext
    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :return: Resulting encryption
    :rtype: Ciphertext
)pbdoc";

const char* cc_InsertEvalMultKey_docs = R"pbdoc(
    Adds the given vector of keys to the map, replacing the existing vector if there

    :param evalKeyVec: vector of keys
    :type evalKeyVec: List[EvalKey]
    :param keyTag: secret key identifier; empty means the keys carry their own tag
    :type keyTag: str
)pbdoc";

const char* cc_InsertEvalAutomorphismKey_docs = R"pbdoc(
    Add the given map of keys to the map, replacing the existing map if there is one

    :param evalKeyMap: map of keys to be inserted
    :type evalKeyMap: EvalKeyMap
    :param keyTag: key identifier for the given key map
    :type keyTag: str

)pbdoc";

const char* cc_EvalSum_docs = R"pbdoc(
    Function for evaluating a sum of all components in a vector.

    :param ciphertext: the input ciphertext
    :type ciphertext: Ciphertext
    :param batchSize: size of the batch
    :type batchSize: int
    :return: resulting ciphertext
    :rtype: Ciphertext
)pbdoc";


const char* cc_EvalMerge_docs = R"pbdoc(
    Merges multiple ciphertexts with encrypted results in slot 0 into a single ciphertext. The slot assignment is done based on the order of ciphertexts in the vector. Requires the generation of rotation keys for the indices that are needed.

    :param ciphertextVec: vector of ciphertexts to be merged.
    :type ciphertextVec: list
    :return: resulting ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_ReKeyGen_docs = R"pbdoc(
    ReKeyGen produces an Eval Key that OpenFHE can use for Proxy Re-Encryption

    :param oldPrivateKey: original private key
    :type privateKey: PrivateKey
    :param newPublicKey: public key
    :type publicKey: PublicKey
    :return: new evaluation key
    :rtype: EvalKey
)pbdoc";

const char* cc_ReEncrypt_docs = R"pbdoc(
    ReEncrypt - Proxy Re-Encryption mechanism for OpenFHE

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param evalKey: evaluation key for PRE keygen method
    :type evalKey: EvalKey
    :param publicKey: the public key of the recipient of the reencrypted ciphertext
    :type publicKey: PublicKey
    :return: the resulting ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalPoly_docs = R"pbdoc(
    Evaluates a polynomial (given as a power series) on a ciphertext (CKKS only). Use EvalPolyLinear() for low polynomial degrees (degree < 5), or EvalPolyPS() for higher degrees.

    :param ciphertext: Input ciphertext.
    :type ciphertext: Ciphertext
    :param coefficients: Polynomial coefficients (vector's size = (degree + 1)).
    :type coefficients: list
    :return: Ciphertext: Resulting ciphertext.
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalPolyLinear_docs = R"pbdoc(
    Naive method for polynomial evaluation for polynomials represented in the power series (fast only for small-degree polynomials; less than 10). Uses a binary tree computation of the polynomial powers. Supported only in CKKS.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param coefficients: is the vector of coefficients in the polynomial; the size of the vector is the degree of the polynomial
    :type coefficients: list
    :return: Ciphertext: the result of polynomial evaluation.
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalPolyPS_docs = R"pbdoc(
    Paterson-Stockmeyer method for evaluation for polynomials represented in the power series. Supported only in CKKS.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param coefficients: is the vector of coefficients in the polynomial; the size of the vector is the degree of the polynomial
    :type coefficients: list
    :return: Ciphertext: the result of polynomial evaluation.
    :rtype: Ciphertext
)pbdoc";

const char* cc_Rescale_docs = R"pbdoc(
    Rescale - An alias for OpenFHE ModReduce method. This is because ModReduce is called Rescale in CKKS.

    :param ciphertext: ciphertext
    :type ciphertext: Ciphertext
    :return: Ciphertext: rescaled ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_RescaleInPlace_docs = R"pbdoc(
    Rescale - An alias for OpenFHE ModReduceInPlace method. This is because ModReduceInPlace is called RescaleInPlace in CKKS.

    :param ciphertext:  ciphertext to be rescaled in-place
    :type ciphertext: Ciphertext
)pbdoc";

const char* cc_ModReduce_docs = R"pbdoc(
    ModReduce - OpenFHE ModReduce method used only for BGV/CKKS.

    :param ciphertext: ciphertext
    :type ciphertext: Ciphertext
    :return: Ciphertext: mod reduced ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_ModReduceInPlace_docs = R"pbdoc(
    ModReduce - OpenFHE ModReduceInPlace method used only for BGV/CKKS.

    :param ciphertext: ciphertext to be mod-reduced in-place
    :type ciphertext: Ciphertext
)pbdoc";

const char* cc_EvalBootstrapSetup_docs = R"pbdoc(
    Bootstrap functionality: There are three methods that have to be called in this specific order:

    1. EvalBootstrapSetup: computes and encodes the coefficients for encoding and decoding and stores the necessary parameters

    2. EvalBootstrapKeyGen: computes and stores the keys for rotations and conjugation

    3. EvalBootstrap: refreshes the given ciphertext Sets all parameters for both linear and FTT-like methods. Supported in CKKS only.

    :param levelBudget: vector of budgets for the amount of levels in encoding and decoding
    :type levelBudget: list
    :param dim1: vector of inner dimension in the baby-step giant-step routine for encoding and decodingl
    :type dim1: list
    :param slots: number of slots to be bootstraped
    :type slots: int
    :param correctionFactor: value to internally rescale message by to improve precision of bootstrapping. If set to 0, we use the default logic. This value is only used when NATIVE_SIZE=64.
    :type correctionFactor: int
    :return: None
    :param precompute: whether to run the bootstrapping precomputation immediately
    :type precompute: bool
    :param BTSlotsEncoding: whether to use the slots-encoding bootstrapping variant
    :type BTSlotsEncoding: bool
)pbdoc";

const char* cc_EvalBootstrapKeyGen_docs = R"pbdoc(
    Generates all automorphism keys for EvalBootstrap. Supported in CKKS only. EvalBootstrapKeyGen uses the baby-step/giant-step strategy.

    :param privateKey: private key.
    :type privateKey: PrivateKey
    :param slots: number of slots to support permutations on.
    :type slots: int
    :return: None
)pbdoc";

const char* cc_EvalBootstrap_docs = R"pbdoc(
    Defines the bootstrapping evaluation of ciphertext using either the FFT-like method or the linear method

    :param ciphertext: the input ciphertext
    :type ciphertext: Ciphertext
    :param numIterations: number of iterations to run iterative bootstrapping (Meta-BTS). Increasing the iterations increases the precision of bootstrapping
    :type numIterations: int
    :param precision: precision of initial bootstrapping algorithm. This value is determined by the user experimentally by first running EvalBootstrap with numIterations = 1 and precision = 0 (unused).
    :type precision: int
    :param correctionApplied: whether the input has already been scaled by 2^-c, where c is the
                              correction of ModRaise-first bootstrapping. The input may then be at
                              the bottom level, and the result is scaled back up by 2^c as usual.
                              Not available for two iterations, in the StC-first variant or in the
                              128-bit build.
    :type correctionApplied: bool
    :return: Ciphertext: the refreshed ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalCKKStoFHEWSetup_docs = R"pbdoc(
    Sets all parameters for switching from CKKS to FHEW.

    :param schswchparams: Parameters for CKKS-to-FHEW scheme switching.
    :type schswchparams: SchSwchParams
    :return: FHEW secret key.
    :rtype: LWEPrivateKey
)pbdoc";

const char* cc_EvalCKKStoFHEWKeyGen_docs = R"pbdoc(
    Sets all parameters for switching from CKKS to FHEW.

    :param keyPair: CKKS key pair.
    :type keyPair: KeyPair
    :param lwesk: FHEW secret key.
    :type lwesk: LWEPrivateKey
)pbdoc";

const char* cc_EvalCKKStoFHEWPrecompute_docs = R"pbdoc(
    Performs precomputations for CKKS homomorphic decoding. Allows setting a custom scale factor. Given as a separate method than EvalCKKStoFHEWSetup to allow the user to specify a scale that depends on the CKKS and FHEW cryptocontexts

    :param scale: Scaling factor for the linear transform matrix.
    :type scale: float
)pbdoc";

const char* cc_EvalCKKStoFHEW_docs = R"pbdoc(
    Switches a CKKS ciphertext to a vector of FHEW ciphertexts.

    :param ciphertext: Input CKKS ciphertext.
    :type ciphertext: Ciphertext
    :param numCtxts: Number of coefficients to extract (defaults to number of slots if 0).
    :type numCtxts: int
    :return: the extracted FHEW/LWE ciphertexts
    :rtype: list[LWECiphertext]
)pbdoc";

const char* cc_EvalFHEWtoCKKSSetup_docs = R"pbdoc(
    Sets parameters for switching from FHEW to CKKS. Requires existing CKKS context.

    :param ccLWE: Source FHEW crypto context.
    :type ccLWE: BinFHEContext
    :param numSlotsCKKS:  Number of slots in resulting CKKS ciphertext.
    :type numSlotsCKKS: int
    :param logQ: Ciphertext modulus size in FHEW (for high precision).
    :type logQ: int

)pbdoc";

const char* cc_EvalFHEWtoCKKSKeyGen_docs = R"pbdoc(
    Generates keys for switching from FHEW to CKKS.

    :param keyPair:   CKKS key pair.
    :type keyPair:    KeyPair
    :param lwesk:     FHEW secret key.
    :type lwesk:      LWEPrivateKey
    :param numSlots:  Number of slots for CKKS encryption.
    :type numSlots:   int
    :param numCtxts:  Number of LWE ciphertext values to encrypt.
    :type numCtxts:   int
    :param dim1:      Baby-step parameter for linear transform.
    :type dim1:       int
    :param L:         Target level for homomorphic decoding matrix.
    :type L:          int
)pbdoc";

const char* cc_EvalFHEWtoCKKS_docs = R"pbdoc(
    Switches a vector of FHEW ciphertexts to a single CKKS ciphertext.

    :param LWECiphertexts:  Input vector of FHEW ciphertexts.
    :type  LWECiphertexts:  list of LWECiphertext.
    :param numCtxts:        Number of values to encode.
    :type  numCtxts:        int
    :param numSlots:        Number of CKKS slots to use.
    :type  numSlots:        int
    :param p:               Plaintext modulus (default = 4).
    :type  p:               int.
    :param pmin:            Minimum expected plaintext value (default = 0.0).
    :type  pmin:            float.
    :param pmax:            Maximum expected plaintext value (default = 2.0).
    :type  pmax:            float.
    :param dim1:            Baby-step parameter (used in argmin).
    :type  dim1:            int.
    :return:                CKKS ciphertext encoding the input LWE messages.
    :rtype:                 Ciphertext
)pbdoc";

const char* cc_EvalSchemeSwitchingSetup_docs = R"pbdoc(
    Sets parameters for switching between CKKS and FHEW.

    :param schswchparams:  Scheme switching parameter object.
    :type  schswchparams:  SchSwchParams.
    :return:               FHEW secret key.
    :rtype:                LWEPrivateKey.
)pbdoc";

const char* cc_EvalSchemeSwitchingKeyGen_docs = R"pbdoc(
    Generates keys for switching between CKKS and FHEW.

    :param keyPair:  CKKS key pair.
    :type  keyPair:  KeyPair.
    :param lwesk:    FHEW secret key.
    :type  lwesk:    LWEPrivateKey.
)pbdoc";

const char* cc_EvalCompareSwitchPrecompute_docs = R"pbdoc(
    Performs precomputations for scheme switching in CKKS-to-FHEW comparison. Given as a separate method than EvalSchemeSwitchingSetup to allow the user to specify a scale.

    :param pLWE:       Target plaintext modulus for FHEW ciphertexts.
    :type  pLWE:       int.
    :param scaleSign:  Scaling factor for CKKS ciphertexts before switching.
    :type  scaleSign:  float.
    :param unit:       Indicates if input messages are normalized to unit circle.
    :type  unit:       bool.
)pbdoc";

const char* cc_EvalCompareSchemeSwitching_docs = R"pbdoc(
    Compares two CKKS ciphertexts using FHEW-based scheme switching and returns CKKS result.

    :param ciphertext1:  First input CKKS ciphertext.
    :type  ciphertext1:  Ciphertext.
    :param ciphertext2:  Second input CKKS ciphertext.
    :type  ciphertext2:  Ciphertext.
    :param numCtxts:     Number of coefficients to extract.
    :type  numCtxts:     int.
    :param numSlots:     Number of slots to encode in the result.
    :type  numSlots:     int.
    :param pLWE:         Target plaintext modulus for FHEW ciphertexts.
    :type  pLWE:         int.
    :param scaleSign:    Scaling factor for CKKS ciphertexts before switching.
    :type  scaleSign:    float.
    :param unit:         Indicates if input messages are normalized to unit circle.
    :type  unit:         bool.
    :return:             CKKS ciphertext encoding sign comparison result.
    :rtype:              Ciphertext
)pbdoc";

const char* cc_EvalMinSchemeSwitching_docs = R"pbdoc(
    Computes minimum and index of the first packed values using scheme switching.

    :param ciphertext:  Input CKKS ciphertext.
    :type  ciphertext:  Ciphertext.
    :param publicKey:   CKKS public key.
    :type  publicKey:   PublicKey.
    :param numValues:   Number of values to compare (we assume that numValues is a power of two).
    :type  numValues:   int.
    :param numSlots:    Number of output slots.
    :type  numSlots:    int.
    :param pLWE:        Target plaintext modulus for FHEW.
    :type  pLWE:        int.
    :param scaleSign:   Scaling factor before switching to FHEW. The resulting FHEW ciphertexts will encrypt values modulo pLWE, so scaleSign should account for this pLWE and is given here only if the homomorphic decoding matrix is not scaled with the desired values
    :type  scaleSign:   float.
    :return: A vector of two CKKS ciphertexts: [min, argmin]. The ciphertexts have junk after the first slot in the first ciphertext
         and after numValues in the second ciphertext if oneHot=true and after the first slot if oneHot=false.
    :rtype:             list of Ciphertext.
)pbdoc";

const char* cc_EvalMinSchemeSwitchingAlt_docs = R"pbdoc(
    Computes minimum and index using more FHEW operations than CKKS with higher precision, but slower than EvalMinSchemeSwitching.

    :param ciphertext:  Input CKKS ciphertext.
    :type  ciphertext:  Ciphertext.
    :param publicKey:   CKKS public key.
    :type  publicKey:   PublicKey.
    :param numValues:   Number of packed values to compare.
    :type  numValues:   int.
    :param numSlots:    Number of slots in the output ciphertexts.
    :type  numSlots:    int.
    :param pLWE:        Target plaintext modulus for FHEW ciphertexts.
    :type  pLWE:        int.
    :param scaleSign:   Scaling factor before switching to FHEW.
    :type  scaleSign:   float.
    :return:            A vector with two CKKS ciphertexts: [min, argmin].
    :rtype:             list of Ciphertext.
)pbdoc";

const char* cc_EvalMaxSchemeSwitching_docs = R"pbdoc(
    Computes maximum and index from the first packed values using scheme switching.

    :param ciphertext:  Input CKKS ciphertext.
    :type  ciphertext:  Ciphertext.
    :param publicKey:   CKKS public key.
    :type  publicKey:   PublicKey.
    :param numValues:   Number of values to compare (we assume that numValues is a power of two).
    :type  numValues:   int.
    :param numSlots:    Number of output slots.
    :type  numSlots:    int.
    :param pLWE:        Target plaintext modulus for FHEW.
    :type  pLWE:        int.
    :param scaleSign:   Scaling factor before switching to FHEW.
    :type  scaleSign:   float.
    :return:            A vector of two CKKS ciphertexts: [max, argmax]. The ciphertexts have junk after the first slot in the first ciphertext and after numValues in the second ciphertext if oneHot=true and after the first slot if oneHot=false.
    :rtype:             list of Ciphertext.
)pbdoc";

const char* cc_EvalMaxSchemeSwitchingAlt_docs = R"pbdoc(
    Computes max and index via scheme switching, with more FHEW operations for better precision than EvalMaxSchemeSwitching.

    :param ciphertext:  Input CKKS ciphertext.
    :type  ciphertext:  Ciphertext.
    :param publicKey:   CKKS public key.
    :type  publicKey:   PublicKey.
    :param numValues:   Number of values to compare.
    :type  numValues:   int.
    :param numSlots:    Number of output slots.
    :type  numSlots:    int.
    :param pLWE:        Target plaintext modulus for FHEW.
    :type  pLWE:        int.
    :param scaleSign:   Scaling factor before switching to FHEW.
    :type  scaleSign:   float.
    :return:            A vector of two CKKS ciphertexts: [max, argmax].
    :rtype:             list of Ciphertext.
)pbdoc";

const char* cc_EvalAutomorphismKeyGen_docs = R"pbdoc(
    Generate automophism keys for a given private key; Uses the private key for encryption

    :param privateKey: private key.
    :type privateKey: PrivateKey
    :param indexList: list of automorphism indices to be computed.
    :type indexList: list
    :param levels: number of RNS limbs to drop from the generated keys relative to full keys
                   (0 by default). The keys can only be applied to ciphertexts with at most
                   (full - levels) limbs. Not supported for BFV.
    :type levels: int
    :return: returns the evaluation key
    :rtype: EvalKeyMap
)pbdoc";

const char* cc_FindAutomorphismIndex_docs = R"pbdoc(
    Finds an automorphism index for a given vector index using a scheme-specific algorithm

    :param idx: signed 32-bit rotation offset, as accepted by EvalRotateKeyGen
    :type idx: int
    :return: the automorphism index
    :rtype: int
)pbdoc";

const char* cc_FindAutomorphismIndices_docs = R"pbdoc(
    Finds automorphism indices for a given list of vector indices using a scheme-specific algorithm

    :param idxList: list of signed 32-bit rotation offsets, as accepted by EvalRotateKeyGen
    :type idxList: List[int]
    :return: a list of automorphism indices
    :rtype: List[int]
)pbdoc";

const char* cc_ClearEvalMultKeys_docs = R"pbdoc(
    ClearEvalMultKeys - flush EvalMultKey cache for a given id

    :param id: the corresponding key id
    :type id: str
)pbdoc";

const char* cc_ClearEvalAutomorphismKeys_docs = R"pbdoc(
    Flush EvalAutomorphismKey cache
)pbdoc";

const char* cc_SerializeEvalAutomorphismKey_docs = R"pbdoc(
    SerializeEvalAutomorphismKey for a single EvalAuto key or all of the EvalAuto keys

    :param filename: output file
    :type filename: str
    :param sertype: serialization type
    :type sertype: SERJSON, SERBINARY
    :param keyTag: key to serialize; empty string means all keys
    :type keyTag: str
    :return: bool: true on success
)pbdoc";

const char* cc_SerializeEvalMultKey_docs = R"pbdoc(
    SerializeEvalMultKey for a single EvalMult key or all of the EvalMult keys

    :param filename: output file to serialize to
    :type filename: str
    :param sertype: type of serialization
    :type sertype: SERJSON, SERBINARY
    :param keyTag: for key to serialize - if empty string, serialize them all
    :type keyTag: str
    :return: bool: true on success (false on failure or no keys found)
)pbdoc";

const char* cc_DeserializeEvalAutomorphismKey_docs = R"pbdoc(
    DeserializeEvalAutomorphismKey deserialize all keys in the serialization deserialized keys silently replace any existing matching keys deserialization will create CryptoContext if necessary

    :param filename: path for the file to deserialize from
    :type filename: str
    :param sertype: type of serialization
    :type sertype: SERJSON, SERBINARY
    :return: bool: true on success
)pbdoc";

const char* cc_DeserializeEvalMultKey_docs = R"pbdoc(
    DeserializeEvalMultKey deserialize all keys in the serialization deserialized keys silently replace any existing matching keys deserialization will create CryptoContext if necessary

    :param filename: path for the file to deserialize from
    :type filename: str
    :param sertype: type of serialization
    :type sertype: SERJSON, SERBINARY
    :return: bool: true on success
)pbdoc";


const char* cc_ClearAllCKKSCaches_docs = R"pbdoc(
    Release all scheme-level CKKS caches, both bootstrapping and scheme switching.
)pbdoc";

const char* cc_ClearSchemeSwitchPrecom_docs = R"pbdoc(
    Clear the CKKS/FHEW scheme switching precomputations cached by this context.
)pbdoc";

const char* cc_ComposedEvalMult_docs = R"pbdoc(
    Multiply two ciphertexts, then relinearize and rescale, in one step.

    :param ciphertext1: first ciphertext
    :type ciphertext1: Ciphertext
    :param ciphertext2: second ciphertext
    :type ciphertext2: Ciphertext
    :return: resulting ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_DeserializeEvalSumKey_docs = R"pbdoc(
    Deserialize summation keys from a file.

    :param filename: path of the file
    :type filename: str
    :param sertype: type of serialization
    :type sertype: SERBINARY | SERJSON
    :return: true on success
    :rtype: bool
)pbdoc";

const char* cc_EvalAddInPlaceNoCheck_docs = R"pbdoc(
    Add two ciphertexts in place without any type, level or scaling factor checks.

    :param ciphertext1: the first ciphertext
    :type ciphertext1: Ciphertext
    :param ciphertext2: the second ciphertext
    :type ciphertext2: Ciphertext
)pbdoc";

const char* cc_EvalBootstrapPrecompute_docs = R"pbdoc(
    Precompute the plaintexts used for encoding and decoding in bootstrapping. CKKS only.

    :param slots: number of slots to be bootstrapped
    :type slots: int
)pbdoc";

const char* cc_EvalBootstrapStCFirst_docs = R"pbdoc(
    Evaluate the slots-encoding variant of CKKS bootstrapping, applying SlotsToCoeffs first.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param numIterations: number of Meta-BTS iterations to improve precision (1 or 2)
    :type numIterations: int
    :param precision: initial bootstrapping precision (set to 0 for default; tune experimentally)
    :type precision: int
    :return: refreshed ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalChebyPolys_docs = R"pbdoc(
    Compute the Chebyshev polynomials of a ciphertext for EvalChebyshevSeriesWithPrecomp (CKKS only).

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param coefficients: polynomial coefficients (vector's size = (degree + 1))
    :type coefficients: list[int] | list[float] | list[complex]
    :param a: lower bound of argument for which the coefficients were found
    :type a: float
    :param b: upper bound of argument for which the coefficients were found
    :type b: float
    :return: resulting structure of Chebyshev polynomials
    :rtype: SeriesPowers
)pbdoc";

const char* cc_EvalChebyshevSeriesWithPrecomp_docs = R"pbdoc(
    Evaluate a Chebyshev series from the polynomials precomputed by EvalChebyPolys (CKKS only).

    :param polys: chebyshev polynomials of the input ciphertext, as returned by EvalChebyPolys
    :type polys: SeriesPowers
    :param coefficients: chebyshev series coefficients
    :type coefficients: list[int] | list[float] | list[complex]
    :return: resulting ciphertext
    :rtype: Ciphertext
)pbdoc";


const char* cc_EvalMultNoCheck_docs = R"pbdoc(
    Multiply a ciphertext by an unscaled integer without any checks.

    :param ciphertext: the ciphertext
    :type ciphertext: Ciphertext
    :param scalar: the scalar
    :type scalar: int
    :return: resulting ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalMultNoRelinNoCheck_docs = R"pbdoc(
    Multiply two ciphertexts without relinearization and without any type, level or scaling factor checks.

    :param ciphertext1: the first ciphertext
    :type ciphertext1: Ciphertext
    :param ciphertext2: the second ciphertext
    :type ciphertext2: Ciphertext
    :return: resulting ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalPolyWithPrecomp_docs = R"pbdoc(
    Evaluate a polynomial from the powers precomputed by EvalPowers (CKKS only).

    :param powers: powers of the input ciphertext, as returned by EvalPowers
    :type powers: SeriesPowers
    :param coefficients: polynomial coefficients (vector's size = (degree + 1))
    :type coefficients: list[int] | list[float] | list[complex]
    :return: resulting ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalPowers_docs = R"pbdoc(
    Compute the powers of a ciphertext for EvalPolyWithPrecomp (CKKS only).

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param coefficients: polynomial coefficients (vector's size = (degree + 1))
    :type coefficients: list[int] | list[float] | list[complex]
    :return: resulting structure of powers
    :rtype: SeriesPowers
)pbdoc";

const char* cc_GetAllEvalAutomorphismKeys_docs = R"pbdoc(
    Get all automorphism keys, as a map keyed by secret key tag.

    :return: std::map where the map key/data pair is "keyTag"/"shared_ptr to EvalMultKey map"
    :rtype: dict
)pbdoc";

const char* cc_GetAllEvalMultKeys_docs = R"pbdoc(
    Get all relinearization keys, as a map keyed by secret key tag.

    :return: std::map where the map key/data pair is "keyTag"/"EvalMultKeys vector"
    :rtype: dict
)pbdoc";

const char* cc_GetAllEvalSumKeys_docs = R"pbdoc(
    Get all summation keys, as a map keyed by secret key tag.

    :return: std::map where the map key/data pair is "keyTag"/"shared_ptr to EvalSumKey map"
    :rtype: dict
)pbdoc";

const char* cc_GetEncodingParams_docs = R"pbdoc(
    Getter for the encoding parameters.

    :return: encodingParams
    :rtype: EncodingParams
)pbdoc";

const char* cc_GetEvalAutomorphismNoKeyIndices_docs = R"pbdoc(
    Get the indices in the given set that have no automorphism key for a secret key tag.

    :param keyTag: secret key tag
    :type keyTag: str
    :param indices: set of specific indices to check the key map against
    :type indices: set[int]
    :param minNumTowers: keys with fewer towers than this are treated as missing
    :type minNumTowers: int
    :return: indices that do not have automorphism keys associated with
    :rtype: set[int]
)pbdoc";

const char* cc_GetPlaintextForDecrypt_docs = R"pbdoc(
    Create an empty plaintext of the given encoding type, to decrypt into.

    :param encodingType: the encoding type
    :type encodingType: PlaintextEncodings
    :param elementParams: the element parameters
    :type elementParams: ParmType
    :param encodingParams: the encoding parameters
    :type encodingParams: EncodingParams
    :param ckksDataType: the CKKS data type
    :type ckksDataType: CKKSDataType
    :return: plaintext for decryption
    :rtype: Plaintext
)pbdoc";

const char* cc_GetScheme_docs = R"pbdoc(
    Getter for the scheme.

    :return: scheme object
    :rtype: SchemeBase
)pbdoc";

const char* cc_GetSwkFC_docs = R"pbdoc(
    Get the FHEW-to-CKKS scheme switching key.

    :return: switching key ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_GetUniqueValues_docs = R"pbdoc(
    Return the values present in the second set but not in the first.

    :param oldValues: first set to compare against
    :type oldValues: set[int]
    :param newValues: second set to extract unique values from
    :type newValues: set[int]
    :return: set of values present in newValues but not in oldValues
    :rtype: set[int]
)pbdoc";

const char* cc_KeySwitchDownFirstElement_docs = R"pbdoc(
    Scale the first polynomial down from the extended CRT basis P*Q to Q. Hybrid key switching only.

    :param ciphertext: input ciphertext in extended basis
    :type ciphertext: Ciphertext
    :return: scaled polynomial c0 in basis Q
    :rtype: DCRTPoly
)pbdoc";

const char* cc_CompressEvalKey_docs = R"pbdoc(
    Creates a copy of an evaluation key with a reduced number of RNS limbs. The compressed key
    can only be applied to ciphertexts with at most as many limbs as the compressed key and
    takes less memory; key switching with it costs the same as with the full key. Not supported
    for BFV.

    :param evalKey: evaluation key to compress
    :type evalKey: EvalKey
    :param levels: number of RNS limbs to drop from the Q basis of the key
    :type levels: int
    :return: compressed evaluation key
    :rtype: EvalKey
)pbdoc";

const char* cc_KeySwitchAndModReduce_docs = R"pbdoc(
    Key switches a ciphertext and reduces its modulus by levels towers (ModReduce) in one fused
    operation; bit-identical to KeySwitch followed by the internal modulus reduction. Hybrid
    key switching only.

    :param ciphertext: input ciphertext; must have 2 elements (use Relinearize first otherwise)
    :type ciphertext: Ciphertext
    :param evalKey: key switching key
    :type evalKey: EvalKey
    :param levels: number of towers to drop (the composite degree for composite scaling)
    :type levels: int
    :return: key switched and modulus-reduced ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_KeySwitchAndModReduceInPlace_docs = R"pbdoc(
    In-place version of KeySwitchAndModReduce.

    :param ciphertext: ciphertext to modify; must have 2 elements (use Relinearize first otherwise)
    :type ciphertext: Ciphertext
    :param evalKey: key switching key
    :type evalKey: EvalKey
    :param levels: number of towers to drop
    :type levels: int
)pbdoc";

const char* cc_KeySwitchDownAndModReduce_docs = R"pbdoc(
    Scales a ciphertext down from the extended CRT basis P*Q to Q and reduces its modulus by
    levels towers (ModReduce) in one fused operation; bit-identical to KeySwitchDown followed by
    the internal modulus reduction. Hybrid key switching only.

    :param ciphertext: input ciphertext in extended basis
    :type ciphertext: Ciphertext
    :param levels: number of towers to drop (the composite degree for composite scaling)
    :type levels: int
    :return: scaled down and modulus-reduced ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_GetCKKSBootCorrection_docs = R"pbdoc(
    Gets the correction c of ModRaise-first CKKS bootstrapping: the exponent of the scaling 2^-c
    applied to the message before the modulus raise, i.e., the correction factor minus
    log2(q0 / scaling factor), or 0 when the latter is larger (as with composite scaling). This
    is the scaling a caller applies itself when passing correctionApplied = True to
    EvalBootstrap. Always 0 in 128-bit builds. Supported only in CKKS.

    :return: the correction
    :rtype: int
)pbdoc";

const char* cc_KeySwitchDown_docs = R"pbdoc(
    Scale a ciphertext down from the extended CRT basis P*Q to Q. Hybrid key switching only.

    :param ciphertext: input ciphertext in extended basis
    :type ciphertext: Ciphertext
    :return: scaled ciphertext in basis Q
    :rtype: Ciphertext
)pbdoc";

const char* cc_KeySwitchExt_docs = R"pbdoc(
    Extend a ciphertext from basis Q to the extended CRT basis P*Q. Hybrid key switching only.

    :param ciphertext: input ciphertext in basis Q
    :type ciphertext: Ciphertext
    :param addFirst: if true, includes the first component c0 in the output
    :type addFirst: bool
    :return: extended ciphertext in basis P*Q
    :rtype: Ciphertext
)pbdoc";

const char* cc_KeySwitchInPlace_docs = R"pbdoc(
    Apply key switching to a ciphertext in place.

    :param ciphertext: ciphertext to modify
    :type ciphertext: Ciphertext
    :param evalKey: evaluation key for key switching
    :type evalKey: EvalKey
)pbdoc";

const char* cc_KeySwitch_docs = R"pbdoc(
    Apply key switching to a ciphertext using the given evaluation key.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param evalKey: evaluation key for key switching
    :type evalKey: EvalKey
    :return: ciphertext after key switching
    :rtype: Ciphertext
)pbdoc";

const char* cc_LevelReduceInPlace_docs = R"pbdoc(
    Reduce the number of RNS limbs (levels) in a ciphertext, in place.

    :param ciphertext: ciphertext to modify
    :type ciphertext: Ciphertext
    :param evalKey: evaluation key (currently unused; kept for API compatibility)
    :type evalKey: EvalKey
    :param levels: number of levels to drop
    :type levels: int
)pbdoc";

const char* cc_LevelReduce_docs = R"pbdoc(
    Reduce the number of RNS limbs (levels) in a ciphertext.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param evalKey: evaluation key (currently unused; kept for API compatibility)
    :type evalKey: EvalKey
    :param levels: number of levels to drop
    :type levels: int
    :return: ciphertext with reduced levels
    :rtype: Ciphertext
)pbdoc";

const char* cc_MultiEvalAutomorphismKeyGen_docs = R"pbdoc(
    Generate joined automorphism keys from the current secret share and prior keys, for threshold FHE.

    :param privateKey: secret key share
    :type privateKey: PrivateKey
    :param evalKeyMap: prior joined automorphism keys
    :type evalKeyMap: EvalKeyMap
    :param indexList: list of automorphism indices
    :type indexList: list[int]
    :param keyTag: secret key tag (optional)
    :type keyTag: str
    :return: map of updated joined automorphism keys
    :rtype: EvalKeyMap
)pbdoc";

const char* cc_RecoverSharedKey_docs = R"pbdoc(
    Recover a secret key from its shares, for threshold FHE with aborts.

    :param privateKey: the secret key
    :type privateKey: PrivateKey
    :param shares: the key shares
    :type shares: dict[int, DCRTPoly]
    :param N: total number of parties
    :type N: int
    :param threshold: threshold number of parties required to reconstruct the key
    :type threshold: int
    :param shareType: type of secret sharing ("additive" or "shamir")
    :type shareType: str
)pbdoc";

const char* cc_SerializeEvalSumKeyByContext_docs = R"pbdoc(
    Serialize to a file the summation keys belonging to the given crypto context.

    :param filename: path of the file
    :type filename: str
    :param sertype: type of serialization
    :type sertype: SERBINARY | SERJSON
    :param cryptoContext: the crypto context
    :type cryptoContext: CryptoContext
    :return: true on success
    :rtype: bool
)pbdoc";

const char* cc_SerializeEvalSumKey_docs = R"pbdoc(
    Serialize to a file all summation keys, or those for the given secret key tag.

    :param filename: path of the file
    :type filename: str
    :param sertype: type of serialization
    :type sertype: SERBINARY | SERJSON
    :param keyTag: secret key tag
    :type keyTag: str
    :return: true on success
    :rtype: bool
)pbdoc";

const char* cc_SerializedObjectName_docs = R"pbdoc(
    Get the name used for this object in serialization.

    :return: the serialized object name
    :rtype: str
)pbdoc";

const char* cc_SerializedVersion_docs = R"pbdoc(
    Get the serialization version of this object.

    :return: the serialization version
    :rtype: int
)pbdoc";

const char* cc_SetBinCCForSchemeSwitch_docs = R"pbdoc(
    Set the BinFHE context used for scheme switching.

    :param binFHEContext: the BinFHE context
    :type binFHEContext: BinFHEContext
)pbdoc";

const char* cc_SetParamsFromCKKSCryptocontext_docs = R"pbdoc(
    Set the scheme switching parameters from this CKKS crypto context.

    :param params: scheme switching parameter object to populate
    :type params: SchSwchParams
)pbdoc";

const char* cc_SetSwkFC_docs = R"pbdoc(
    Set the FHEW-to-CKKS scheme switching key.

    :param switchingKey: the scheme switching key
    :type switchingKey: Ciphertext
)pbdoc";

const char* cc_ShareKeys_docs = R"pbdoc(
    Secret-share a secret key, for threshold FHE with aborts.

    :param privateKey: the secret key
    :type privateKey: PrivateKey
    :param N: total number of parties
    :type N: int
    :param threshold: threshold number of parties required to reconstruct the key
    :type threshold: int
    :param index: index of the current party
    :type index: int
    :param shareType: type of secret sharing ("additive" or "shamir")
    :type shareType: str
    :return: map of secret key shares indexed by party ID
    :rtype: dict[int, DCRTPoly]
)pbdoc";

const char* cc_SparseKeyGen_docs = R"pbdoc(
    Generate a sparse key pair, for special use cases such as ring reduction.

    :return: generated key pair
    :rtype: KeyPair
)pbdoc";

const char* cc_getSchemeId_docs = R"pbdoc(
    Get the identifier of the scheme this crypto context implements.

    :return: the scheme identifier
    :rtype: SCHEME
)pbdoc";

const char* cc_setSchemeId_docs = R"pbdoc(
    Set the identifier of the scheme this crypto context implements.

    :param schemeTag: the scheme identifier
    :type schemeTag: SCHEME
)pbdoc";

const char* cc_EvalAutomorphism_docs = R"pbdoc(
    Apply an automorphism to a ciphertext using the given evaluation keys.

    :param ciphertext: input ciphertext
    :type ciphertext: Ciphertext
    :param i: the automorphism index
    :type i: int
    :param evalKeyMap: the automorphism keys
    :type evalKeyMap: EvalKeyMap
    :return: the transformed ciphertext
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalLinearWSum_docs = R"pbdoc(
    Evaluate a weighted sum of ciphertexts using scalar coefficients.

    :param ciphertextVec: the ciphertexts to combine
    :type ciphertextVec: list[Ciphertext]
    :param constantVec: the scalar weights
    :type constantVec: list[int] | list[float] | list[complex]
    :return: the weighted sum
    :rtype: Ciphertext
)pbdoc";

const char* cc_EvalLinearWSumMutable_docs = R"pbdoc(
    Evaluate a weighted sum of ciphertexts using scalar coefficients, modifying the inputs.

    :param constantsVec: the scalar weights
    :type constantsVec: list[int] | list[float] | list[complex]
    :param ciphertextVec: the ciphertexts to combine
    :type ciphertextVec: list[Ciphertext]
    :return: the weighted sum
    :rtype: Ciphertext
)pbdoc";

const char* utils_EnablePrecomputeCRTTablesAfterDeserializaton_docs = R"pbdoc(
    Enable CRT precomputation after deserialization.
)pbdoc";

const char* utils_DisablePrecomputeCRTTablesAfterDeserializaton_docs = R"pbdoc(
    Disable CRT precomputation after deserialization.
)pbdoc";

#endif // __CRYPTOCONTEXT_DOCS_H__
