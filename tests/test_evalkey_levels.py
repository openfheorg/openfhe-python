"""Evaluation keys generated with dropped levels (the ``levels`` argument added in OpenFHE v1.6.2)."""
import pytest
import openfhe as fhe

pytestmark = pytest.mark.skipif(fhe.get_native_int() == 32, reason="Doesn't work for NATIVE_INT=32")

LEVELS = 2
BATCH_SIZE = 8
VALUES = [0.5, 1.0, 2.0, 3.0, 0.0, 0.0, 0.0, 0.0]


@pytest.fixture(scope="module")
def cc():
    parameters = fhe.CCParamsCKKSRNS()
    parameters.SetMultiplicativeDepth(5)
    parameters.SetSecurityLevel(fhe.SecurityLevel.HEStd_NotSet)
    parameters.SetRingDim(1 << 11)
    parameters.SetBatchSize(BATCH_SIZE)
    # LevelReduce drops limbs right away only with the FIXED* techniques
    parameters.SetScalingTechnique(fhe.ScalingTechnique.FIXEDMANUAL)
    if fhe.get_native_int() == 128:
        parameters.SetFirstModSize(89)
        parameters.SetScalingModSize(78)
    else:
        parameters.SetFirstModSize(60)
        parameters.SetScalingModSize(50)

    cc = fhe.GenCryptoContext(parameters)
    cc.Enable(fhe.PKESchemeFeature.PKE)
    cc.Enable(fhe.PKESchemeFeature.KEYSWITCH)
    cc.Enable(fhe.PKESchemeFeature.LEVELEDSHE)
    cc.Enable(fhe.PKESchemeFeature.ADVANCEDSHE)
    return cc


def encrypt(cc, keys):
    return cc.Encrypt(keys.publicKey, cc.MakeCKKSPackedPlaintext(VALUES))


def decrypt(cc, ciphertext, secret_key):
    plaintext = cc.Decrypt(ciphertext, secret_key)
    plaintext.SetLength(BATCH_SIZE)
    return plaintext.GetRealPackedValue()


def num_towers(key_tag, index):
    """Number of towers of the automorphism key stored for the index: the largest
    minNumTowers for which the key is not reported as missing."""
    missing = fhe.CryptoContext.GetEvalAutomorphismNoKeyIndices
    assert missing(key_tag, {index}) == set()
    towers = 0
    while missing(key_tag, {index}, minNumTowers=towers + 1) == set():
        towers += 1
    return towers


def rotate_key_gen(cc, keys, levels):
    cc.EvalRotateKeyGen(keys.secretKey, [1], levels=levels)


def at_index_key_gen(cc, keys, levels):
    cc.EvalAtIndexKeyGen(keys.secretKey, [1], levels=levels)


def automorphism_key_gen(cc, keys, levels):
    key_map = cc.EvalAutomorphismKeyGen(keys.secretKey, [cc.FindAutomorphismIndex(1)], levels=levels)
    assert isinstance(key_map, fhe.EvalKeyMap)


@pytest.mark.parametrize("key_gen", [rotate_key_gen, at_index_key_gen, automorphism_key_gen])
def test_rotation_keys_with_dropped_levels(cc, key_gen):
    index = cc.FindAutomorphismIndex(1)
    full, reduced = cc.KeyGen(), cc.KeyGen()
    key_gen(cc, full, 0)
    key_gen(cc, reduced, LEVELS)
    assert num_towers(full.secretKey.GetKeyTag(), index) \
        == num_towers(reduced.secretKey.GetKeyTag(), index) + LEVELS

    ciphertext = encrypt(cc, reduced)
    # the reduced key is too short for a ciphertext at the top level
    with pytest.raises(RuntimeError):
        cc.EvalRotate(ciphertext, 1)
    rotated = cc.EvalRotate(cc.LevelReduce(ciphertext, None, LEVELS), 1)
    assert decrypt(cc, rotated, reduced.secretKey) == pytest.approx(VALUES[1:] + VALUES[:1], abs=1e-3)


@pytest.mark.parametrize("key_gen", ["EvalMultKeyGen", "EvalMultKeysGen"])
def test_mult_keys_with_dropped_levels(cc, key_gen):
    keys = cc.KeyGen()
    getattr(cc, key_gen)(keys.secretKey, levels=LEVELS)

    ciphertext = encrypt(cc, keys)
    with pytest.raises(RuntimeError):
        cc.EvalMult(ciphertext, ciphertext)
    ciphertext = cc.LevelReduce(ciphertext, None, LEVELS)
    squared = cc.EvalMult(ciphertext, ciphertext)
    assert decrypt(cc, squared, keys.secretKey) == pytest.approx([v * v for v in VALUES], abs=1e-3)


def test_sum_keys_with_dropped_levels(cc):
    keys = cc.KeyGen()
    cc.EvalSumKeyGen(keys.secretKey, levels=LEVELS)

    ciphertext = encrypt(cc, keys)
    with pytest.raises(RuntimeError):
        cc.EvalSum(ciphertext, BATCH_SIZE)
    total = cc.EvalSum(cc.LevelReduce(ciphertext, None, LEVELS), BATCH_SIZE)
    assert decrypt(cc, total, keys.secretKey)[0] == pytest.approx(sum(VALUES), abs=1e-3)


def sum_rows_key_gen(cc, keys, levels):
    return cc.EvalSumRowsKeyGen(keys.secretKey, rowSize=BATCH_SIZE // 2, levels=levels)


def sum_cols_key_gen(cc, keys, levels):
    return cc.EvalSumColsKeyGen(keys.secretKey, levels=levels)


@pytest.mark.parametrize("key_gen", [sum_rows_key_gen, sum_cols_key_gen])
def test_sum_rows_cols_keys_with_dropped_levels(cc, key_gen):
    towers = []
    for levels in (0, LEVELS):
        keys = cc.KeyGen()
        key_map = key_gen(cc, keys, levels)
        key_tag = keys.secretKey.GetKeyTag()
        fhe.CryptoContext.InsertEvalAutomorphismKey(key_map, key_tag)
        index = cc.GetExistingEvalAutomorphismKeyIndices(key_tag)[0]
        towers.append(num_towers(key_tag, index))
    assert towers[0] == towers[1] + LEVELS


def test_key_switch_gen_with_dropped_levels(cc):
    old, new = cc.KeyGen(), cc.KeyGen()
    ciphertext = encrypt(cc, old)

    switched = cc.KeySwitch(ciphertext, cc.KeySwitchGen(old.secretKey, new.secretKey))
    assert decrypt(cc, switched, new.secretKey) == pytest.approx(VALUES, abs=1e-3)

    reduced_key = cc.KeySwitchGen(old.secretKey, new.secretKey, levels=LEVELS)
    with pytest.raises(RuntimeError):
        cc.KeySwitch(ciphertext, reduced_key)
    switched = cc.KeySwitch(cc.LevelReduce(ciphertext, None, LEVELS), reduced_key)
    assert decrypt(cc, switched, new.secretKey) == pytest.approx(VALUES, abs=1e-3)


def test_key_gen_level_is_a_deprecated_no_op(cc):
    cc.SetKeyGenLevel(3)
    assert cc.GetKeyGenLevel() == 0


def test_compress_eval_key(cc):
    old, new = cc.KeyGen(), cc.KeyGen()
    ciphertext = encrypt(cc, old)

    compressed_key = cc.CompressEvalKey(cc.KeySwitchGen(old.secretKey, new.secretKey), LEVELS)
    # the compressed key is too short for a ciphertext at the top level
    with pytest.raises(RuntimeError):
        cc.KeySwitch(ciphertext, compressed_key)
    switched = cc.KeySwitch(cc.LevelReduce(ciphertext, None, LEVELS), compressed_key)
    assert decrypt(cc, switched, new.secretKey) == pytest.approx(VALUES, abs=1e-3)


def test_key_switch_and_mod_reduce(cc):
    old, new = cc.KeyGen(), cc.KeyGen()
    cc.EvalMultKeyGen(old.secretKey)
    ciphertext = encrypt(cc, old)
    squared = cc.EvalMult(ciphertext, ciphertext)
    switch_key = cc.KeySwitchGen(old.secretKey, new.secretKey)
    expected = [v * v for v in VALUES]

    separate = cc.ModReduce(cc.KeySwitch(squared, switch_key))
    fused = cc.KeySwitchAndModReduce(squared, switch_key, 1)
    assert fused.GetLevel() == separate.GetLevel() == squared.GetLevel() + 1
    assert decrypt(cc, fused, new.secretKey) == pytest.approx(expected, abs=1e-3)
    assert decrypt(cc, separate, new.secretKey) == pytest.approx(expected, abs=1e-3)

    in_place = squared.Clone()
    cc.KeySwitchAndModReduceInPlace(in_place, switch_key, 1)
    assert in_place.GetLevel() == fused.GetLevel()
    assert decrypt(cc, in_place, new.secretKey) == pytest.approx(expected, abs=1e-3)


def test_key_switch_down_and_mod_reduce(cc):
    keys = cc.KeyGen()
    cc.EvalMultKeyGen(keys.secretKey)
    cc.EvalRotateKeyGen(keys.secretKey, [1])
    ciphertext = encrypt(cc, keys)
    squared = cc.EvalMult(ciphertext, ciphertext)
    extended = cc.EvalFastRotationExt(squared, 1, cc.EvalFastRotationPrecompute(squared), True)
    expected = [v * v for v in VALUES[1:] + VALUES[:1]]

    separate = cc.ModReduce(cc.KeySwitchDown(extended))
    fused = cc.KeySwitchDownAndModReduce(extended, 1)
    assert fused.GetLevel() == separate.GetLevel() == squared.GetLevel() + 1
    assert decrypt(cc, fused, keys.secretKey) == pytest.approx(expected, abs=1e-3)
    assert decrypt(cc, separate, keys.secretKey) == pytest.approx(expected, abs=1e-3)
