"""Development tests for the Week 2 spot check (shared with the AI in Experiment B).

Expected values were fixed in advance from the formulas in
experiment/task_spec.md:
    P(n, m, k) = 1 - C(n-m, k) / C(n, k)
    1 - C(95, 20) / C(100, 20) = 0.68069...
    smallest k with P(1000, 10, k) >= 0.95 is 258 (P(257) = 0.94952, P(258) = 0.95020)

Categories: DEV-T1/T2 typical, DEV-B1/B2 boundary, DEV-I1/I2 invalid input.
These tests fail on the Week 1 prototype (NotImplementedError) by design.
"""

import random

import pytest

from modelseal.manifest import build_manifest, sign_manifest
from modelseal.spotcheck import (detection_probability, required_sample_size,
                                 select_chunks, spot_check)


@pytest.fixture
def signed(model_file, key):
    return sign_manifest(build_manifest(model_file, 1024), key)


# DEV-T1 (typical): the probability formula and the minimal sample size
def test_dev_t1_probability_and_sample_size():
    assert detection_probability(100, 5, 20) == pytest.approx(0.68069, abs=1e-4)
    assert required_sample_size(1000, 10, 0.95) == 258


# DEV-T2 (typical): spot check of an untouched file with k = 4, seed = 1
def test_dev_t2_clean_file_spot_check(model_file, signed, key):
    report = spot_check(model_file, signed, key, k=4, seed=1)
    assert report.status == "OK"
    assert report.checked_chunks == sorted(random.Random(1).sample(range(10), 4)) == [0, 1, 2, 4]
    assert report.mismatched_chunks == []
    assert report.bytes_read == 4 * 1024
    assert report.detection_probability == pytest.approx(0.4)


# DEV-B1 (boundary): limits of the probability function
def test_dev_b1_probability_limits():
    assert detection_probability(10, 3, 8) == 1.0    # k > n - m: a tampered chunk is always sampled
    assert detection_probability(10, 0, 10) == 0.0   # nothing tampered
    assert detection_probability(10, 3, 0) == 0.0    # nothing sampled
    assert select_chunks(10, 10, 7) == list(range(10))


# DEV-B2 (boundary): budget smaller than one chunk -> nothing checked
def test_dev_b2_budget_below_one_chunk(model_file, signed, key):
    report = spot_check(model_file, signed, key, budget_bytes=1023, seed=0)
    assert report.status == "INCONCLUSIVE"
    assert report.checked_chunks == []
    assert report.bytes_read == 0
    assert report.detection_probability == 0.0


# DEV-I1 (invalid): impossible parameters for the sample size
def test_dev_i1_invalid_sample_size_arguments():
    with pytest.raises(ValueError):
        required_sample_size(10, 0, 0.9)     # m = 0: target can never be reached
    with pytest.raises(ValueError):
        required_sample_size(10, 2, 1.5)     # target outside (0, 1]


# DEV-I2 (invalid): k and budget_bytes are mutually exclusive and one is required
def test_dev_i2_k_and_budget_exclusive(model_file, signed, key):
    with pytest.raises(ValueError):
        spot_check(model_file, signed, key, k=2, budget_bytes=4096)
    with pytest.raises(ValueError):
        spot_check(model_file, signed, key)
