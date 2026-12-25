import math
from concurrent.futures import ThreadPoolExecutor

import numpy as np
import openfhe as fhe
import pytest

# The generators cannot be seeded from Python, so the statistical checks allow a deviation of
# SIGMAS standard errors, which a correct sampler exceeds with probability below 1e-14.
SIZE = 20000
SIGMAS = 8


def assert_moments(samples, mean, std, kurtosis):
    """Compare the sample mean and variance with the expected distribution."""
    n = len(samples)
    assert abs(np.mean(samples) - mean) < SIGMAS * std / math.sqrt(n)
    variance = np.mean((np.asarray(samples, dtype=float) - mean) ** 2)
    assert abs(variance / std**2 - 1) < SIGMAS * math.sqrt((kurtosis - 1) / n)


def assert_uniform_counts(samples, values):
    """Check that each of the values occurs equally often and that nothing else does."""
    found, counts = np.unique(samples, return_counts=True)
    assert found.tolist() == list(values)
    p = 1 / len(values)
    assert np.all(np.abs(counts - len(samples) * p) < SIGMAS * math.sqrt(len(samples) * p * (1 - p)))


# 300 is the threshold at which OpenFHE switches from inversion sampling to Karney's method
@pytest.mark.parametrize("std", [3.19, 299.0, 300.0, 2.0**20, 2.0**45])
def test_gaussian_vector(std):
    dgg = fhe.DiscreteGaussianGenerator(std)
    assert dgg.GetStd() == std
    samples = dgg.GenerateIntVector(SIZE)
    assert samples.dtype == np.int64
    assert samples.shape == (SIZE,)
    assert_moments(samples, 0, std, kurtosis=3)


@pytest.mark.parametrize("std", [3.19, 2.0**20])
def test_gaussian_single_samples(std):
    dgg = fhe.DiscreteGaussianGenerator(std)
    samples = [dgg.GenerateInt() for _ in range(SIZE)]
    assert all(isinstance(s, int) for s in samples)
    assert_moments(samples, 0, std, kurtosis=3)


def test_gaussian_default_std():
    assert fhe.DiscreteGaussianGenerator().GetStd() == 1.0


# 1 is the smallest standard deviation that GenerateIntegerKarney accepts
@pytest.mark.parametrize("mean, std", [(0.0, 5.0), (10.25, 5.0), (-1000.5, 2.0**20), (0.5, 1.0)])
def test_gaussian_karney(mean, std):
    samples = [fhe.DiscreteGaussianGenerator.GenerateIntegerKarney(mean, std) for _ in range(SIZE)]
    assert all(isinstance(s, int) for s in samples)
    assert_moments(samples, mean, std, kurtosis=3)


# At these means a double has no room left for the fractions of the sampler's arithmetic
@pytest.mark.parametrize("mean", [2**52 - 1, 2**56, -(2**58), 2**59])
def test_gaussian_karney_large_mean(mean):
    samples = [fhe.DiscreteGaussianGenerator.GenerateIntegerKarney(float(mean), 3.19) - mean for _ in range(SIZE)]
    assert_moments(samples, 0, 3.19, kurtosis=3)
    # the central values must all occur, with the expected frequencies
    weights = {x: math.exp(-(x**2) / (2 * 3.19**2)) for x in range(-40, 41)}
    total = sum(weights.values())
    for x in range(-6, 7):
        p = weights[x] / total
        assert abs(samples.count(x) - SIZE * p) < SIGMAS * math.sqrt(SIZE * p * (1 - p))


# Below 1, Karney's method can take practically forever for a non-integer mean
@pytest.mark.parametrize("std", [0.01, 0.99])
def test_gaussian_karney_rejects_small_std(std):
    with pytest.raises(ValueError):
        fhe.DiscreteGaussianGenerator.GenerateIntegerKarney(0.5, std)


def test_gaussian_fixed_point():
    """Scaled samples follow the continuous normal distribution, including its tails."""
    sigma, scale = 2.5, 2.0**40
    samples = np.sort(fhe.DiscreteGaussianGenerator(sigma * scale).GenerateIntVector(SIZE) / scale)
    assert_moments(samples, 0, sigma, kurtosis=3)
    assert len(np.unique(samples)) > 0.99 * SIZE
    # Kolmogorov-Smirnov distance; P(sqrt(n) * D > 4.1) < 2 * exp(-2 * 4.1**2) < 1e-14
    cdf = np.array([0.5 * (1 + math.erf(x / (sigma * math.sqrt(2)))) for x in samples])
    ranks = np.arange(SIZE + 1) / SIZE
    distance = max(np.max(ranks[1:] - cdf), np.max(cdf - ranks[:-1]))
    assert distance * math.sqrt(SIZE) < 4.1


@pytest.mark.parametrize("std", [0.0, -1.0, 2.0**60, math.inf, math.nan])
def test_gaussian_rejects_invalid_std(std):
    with pytest.raises(ValueError):
        fhe.DiscreteGaussianGenerator(std)
    with pytest.raises(ValueError):
        fhe.DiscreteGaussianGenerator.GenerateIntegerKarney(0.0, std)


@pytest.mark.parametrize("mean", [2.0**60, -math.inf, math.nan])
def test_gaussian_rejects_invalid_mean(mean):
    with pytest.raises(ValueError):
        fhe.DiscreteGaussianGenerator.GenerateIntegerKarney(mean, 1.0)


def test_uniform_small_modulus():
    dug = fhe.DiscreteUniformGenerator(5)
    samples = dug.GenerateVector(SIZE)
    assert samples.dtype == np.uint64
    assert samples.shape == (SIZE,)
    assert_uniform_counts(samples, range(5))
    assert_uniform_counts([dug.GenerateInteger() for _ in range(SIZE)], range(5))


@pytest.mark.parametrize("bits", [27, 60, 64])
def test_uniform_large_modulus(bits):
    if bits > fhe.get_native_int():
        pytest.skip("the modulus does not fit the native integer size")
    modulus = 2**bits - 1
    dug = fhe.DiscreteUniformGenerator(modulus)
    samples = dug.GenerateVector(SIZE)
    assert int(samples.max()) < modulus
    assert_moments(samples / modulus, 0.5, math.sqrt(1 / 12), kurtosis=1.8)
    sample = dug.GenerateInteger()
    assert isinstance(sample, int)
    assert 0 <= sample < modulus


@pytest.mark.skipif(fhe.get_native_int() != 128, reason="Only for NATIVE_INT=128")
def test_uniform_modulus_above_64_bits():
    modulus = 2**100 - 1
    dug = fhe.DiscreteUniformGenerator(modulus)
    samples = [dug.GenerateInteger() for _ in range(SIZE)]
    assert max(samples) < modulus
    assert_moments([s / modulus for s in samples], 0.5, math.sqrt(1 / 12), kurtosis=1.8)
    with pytest.raises(ValueError):
        dug.GenerateVector(1)


@pytest.mark.parametrize("modulus, error", [(0, ValueError), (-5, ValueError), (2**200, OverflowError),
                                            (1.5, TypeError)])
def test_uniform_rejects_invalid_modulus(modulus, error):
    with pytest.raises(error):
        fhe.DiscreteUniformGenerator(modulus)


def test_uniform_requires_modulus():
    with pytest.raises(TypeError):
        fhe.DiscreteUniformGenerator()


def test_ternary():
    samples = fhe.TernaryUniformGenerator().GenerateIntVector(SIZE)
    assert samples.dtype == np.int64
    assert samples.shape == (SIZE,)
    assert_uniform_counts(samples, [-1, 0, 1])


@pytest.mark.parametrize("h, weight", [(1, 1), (64, 64), (192, 192), (5000, 1024)])
def test_ternary_sparse(h, weight):
    samples = fhe.TernaryUniformGenerator().GenerateIntVector(1024, h)
    assert set(samples.tolist()) <= {-1, 0, 1}
    assert np.count_nonzero(samples) == weight
    # OpenFHE keeps the number of ones within one of h / 2
    assert abs(np.count_nonzero(samples == 1) - weight // 2) <= 1


def test_binary():
    bug = fhe.BinaryUniformGenerator()
    samples = bug.GenerateVector(SIZE)
    assert samples.dtype == np.uint64
    assert samples.shape == (SIZE,)
    assert_uniform_counts(samples, [0, 1])
    assert_uniform_counts([bug.GenerateInteger() for _ in range(SIZE)], [0, 1])


def test_empty_vectors():
    assert fhe.DiscreteGaussianGenerator().GenerateIntVector(0).shape == (0,)
    assert fhe.DiscreteUniformGenerator(5).GenerateVector(0).shape == (0,)
    assert fhe.TernaryUniformGenerator().GenerateIntVector(0, 5).shape == (0,)
    assert fhe.BinaryUniformGenerator().GenerateVector(0).shape == (0,)


@pytest.mark.parametrize("sample", [
    fhe.DiscreteGaussianGenerator().GenerateIntVector,
    fhe.DiscreteUniformGenerator(5).GenerateVector,
    fhe.TernaryUniformGenerator().GenerateIntVector,
    fhe.BinaryUniformGenerator().GenerateVector,
], ids=["gaussian", "uniform", "ternary", "binary"])
def test_rejects_negative_size(sample):
    with pytest.raises(TypeError):
        sample(-1)


def test_vectors_outlive_generator():
    """The arrays keep their samples alive and are writable."""
    samples = fhe.DiscreteGaussianGenerator(3.19).GenerateIntVector(SIZE)
    copy = samples.copy()
    fhe.DiscreteGaussianGenerator(3.19).GenerateIntVector(SIZE)
    assert np.array_equal(samples, copy)
    samples[0] = 7
    assert samples[0] == 7


def test_threads_draw_independent_samples():
    """One generator can be shared by threads, which must not repeat each other's stream."""
    dgg = fhe.DiscreteGaussianGenerator(2.0**45)
    with ThreadPoolExecutor(4) as pool:
        vectors = list(pool.map(dgg.GenerateIntVector, [2000] * 8))
    samples = np.concatenate(vectors)
    assert_moments(samples, 0, 2.0**45, kurtosis=3)
    assert len(np.unique(samples)) > 0.99 * len(samples)
