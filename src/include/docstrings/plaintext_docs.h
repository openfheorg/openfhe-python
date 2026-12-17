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
#ifndef __PLAINTEXT_DOCS_H__
#define __PLAINTEXT_DOCS_H__

// GetScalingFactor
const char* ptx_GetScalingFactor_docs = R"doc(
    Get the scaling factor of the plaintext for CKKS-based plaintexts.

    :return: The scaling factor of the plaintext.
    :rtype: float
)doc";

// SetScalingFactor
const char* ptx_SetScalingFactor_docs = R"pbdoc(
    Set the scaling factor of the plaintext for CKKS-based plaintexts.

    :param sf: The scaling factor to set.
    :type sf: float
)pbdoc";

// GetLength
const char* ptx_GetLength_docs = R"pbdoc(
    Get method to return the length of the plaintext.

    :return: The length of the plaintext in terms of the number of bits.
    :rtype: int
)pbdoc";

// GetSchemeID
const char* ptx_GetSchemeID_docs = R"pbdoc(
    Get the encryption technique of the plaintext for BFV-based plaintexts.

    :return: The scheme ID of the plaintext.
    :rtype: SCHEME
)pbdoc";

// SetLength
const char* ptx_SetLength_docs = R"pbdoc(
    Resize the plaintext; only works for plaintexts that support a resizable vector (coefpacked).
    
    :param newSize: The new size of the plaintext.
    :type newSize: int
)pbdoc";

// IsEncoded
const char* ptx_IsEncoded_docs = R"pbdoc(
    Check if the plaintext is encoded.

    :return: True if the plaintext is encoded, False otherwise.
    :rtype: bool
)pbdoc";

// GetLogPrecision
const char* ptx_GetLogPrecision_docs = R"pbdoc(
    Get the log of the plaintext precision.

    :return: The log of the plaintext precision.
    :rtype: float
)pbdoc";

// Encode
const char* ptx_Encode_docs = R"pbdoc(
    Encode the plaintext into a polynomial.
    :return: true on success
    :rtype: bool
)pbdoc";

// Decode
const char* ptx_Decode_docs = R"pbdoc(
    Decode the polynomial into a plaintext.
    :return: true on success
    :rtype: bool
)pbdoc";

const char* ptx_DecodeCKKS_docs = R"pbdoc(
    Decode the polynomial into the plaintext for CKKS, i.e., divide by the scaling factor of the
    ciphertext the plaintext was decrypted from (only implemented by CKKS packed encoding).

    :param depth: noise scale degree of the decrypted ciphertext
    :type depth: int
    :param scalingFactor: scaling factor of the decrypted ciphertext
    :type scalingFactor: float
    :param scalTech: scaling technique of the scheme (selects the fixed or the level-specific scaling factor)
    :type scalTech: ScalingTechnique
    :param executionMode: EXEC_NOISE_ESTIMATION to decode only the noise estimate, EXEC_EVALUATION otherwise
    :type executionMode: ExecutionMode
    :return: true on success
    :rtype: bool
)pbdoc";

const char* ptx_LowBound_docs = R"pbdoc(
    Calculate and return lower bound that can be encoded with the plaintext modulus the number to encode MUST be greater than this value

    :return: floor(-p/2)
    :rtype: int
)pbdoc";

const char* ptx_HighBound_docs = R"pbdoc(
    Calculate and return upper bound that can be encoded with the plaintext modulus the number to encode MUST be less than this value

    :return: floor(p/2)
    :rtype: int
)pbdoc";

const char* ptx_SetFormat_docs = R"pbdoc(
    SetFormat - allows format to be changed for openfhe.Plaintext evaluations

    :param fmt:
    :type format: Format
)pbdoc";

// GetCKKSPackedValue
const char* ptx_GetCKKSPackedValue_docs = R"pbdoc(
    Get the packed value of the plaintext for CKKS-based plaintexts.

    :return: The packed value of the plaintext.
    :rtype: List[complex]
)pbdoc";


//GetRealPackedValue
const char* ptx_GetRealPackedValue_docs = R"pbdoc(
    Get the real component of the packed value of the plaintext for CKKS-based plaintexts.

    :return: The real-component of the packed value of the plaintext.
    :rtype: List[double]
)pbdoc";


const char* encparams_GetBatchSize_docs = R"pbdoc(
    Get the plaintext batch size.

    :return: the plaintext batch size
    :rtype: int
)pbdoc";

const char* encparams_GetPlaintextGenerator_docs = R"pbdoc(
    Get the plaintext generator.

    :return: the plaintext generator
    :rtype: int
)pbdoc";

const char* encparams_GetPlaintextModulus_docs = R"pbdoc(
    Get the plaintext modulus.

    :return: the plaintext modulus
    :rtype: int
)pbdoc";

const char* ptx_GetCKKSDataType_docs = R"pbdoc(
    Get the CKKS data type, real or complex.

    :return: CKKS data type with this plaintext
    :rtype: CKKSDataType
)pbdoc";

const char* ptx_GetElementModulus_docs = R"pbdoc(
    Get the modulus of the underlying element.

    :return: modulus on the underlying element
    :rtype: int
)pbdoc";

const char* ptx_GetElementRingDimension_docs = R"pbdoc(
    Get the ring dimension of the underlying element.

    :return: ring dimension on the underlying element
    :rtype: int
)pbdoc";

const char* ptx_GetEncodingParams_docs = R"pbdoc(
    Get the encoding parameters of the plaintext.

    :return: encoding params used with this plaintext
    :rtype: EncodingParams
)pbdoc";

const char* ptx_GetEncodingType_docs = R"pbdoc(
    Get the encoding type of the plaintext.

    :return: encoding type used by this plaintext
    :rtype: PlaintextEncodings
)pbdoc";

const char* ptx_GetScalingFactorInt_docs = R"pbdoc(
    Get the integer scaling factor of the plaintext.

    :return: the integer scaling factor
    :rtype: int
)pbdoc";

const char* ptx_SetCKKSDataType_docs = R"pbdoc(
    Set the CKKS data type, real or complex.

    :param dataType: the CKKS data type
    :type dataType: CKKSDataType
)pbdoc";

const char* ptx_SetScalingFactorInt_docs = R"pbdoc(
    Set the integer scaling factor of the plaintext.

    :param sf: the integer scaling factor
    :type sf: int
)pbdoc";

#endif // __PLAINTEXT_DOCS_H__
