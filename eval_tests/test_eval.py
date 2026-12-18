"""Evaluation tests for the spot check. Written by: <your name>, <date>.

Expected values (computed by hand before the experiment):
    EVAL-T1 ...
    EVAL-T2 ...
    EVAL-B1 ...
    EVAL-B2 ...
    EVAL-I1 ...
    EVAL-I2 ...
"""

import pytest

from modelseal.manifest import build_manifest, sign_manifest
from modelseal.spotcheck import (chunks_for_budget, detection_probability,
                                 required_sample_size, select_chunks, spot_check)
from tests.conftest import flip


@pytest.fixture
def signed(model_file, key):
    return sign_manifest(build_manifest(model_file, 1024), key)


# EVAL-T1 (typical): 8 of 120 chunks tampered, 30 checked -> P = 0.90775
def test_eval_t1():
    assert detection_probability(120, 8, 30) == pytest.approx(0.90775, abs=1e-4)


# EVAL-T2 (typical): clean file, k=5, seed=29 -> OK, chunks [1,4,5,6,8], 5120 bytes
def test_eval_t2(model_file, signed, key):
    report = spot_check(model_file, signed, key, k=5, seed=29)
    assert report.status == "OK"
    assert report.checked_chunks == [1, 4, 5, 6, 8]
    assert report.mismatched_chunks == []
    assert report.bytes_read == 5120
    assert report.detection_probability == pytest.approx(0.5)


# EVAL-B1 (boundary): n=38, m=5 -> k=34 gives exactly 1.0, k=33 gives 1 - 1/501942 (< 1)
def test_eval_b1():
    assert detection_probability(38, 5, 34) == pytest.approx(1.0)
    p33 = detection_probability(38, 5, 33)
    assert p33 == pytest.approx(1 - 1/501942, abs=1e-12)
    assert p33 < 1.0


# EVAL-B2 (boundary): budget 26000 > file size -> capped at 10 chunks, all checked, 10000 bytes
def test_eval_b2(model_file, signed, key):
    report = spot_check(model_file, signed, key, budget_bytes=26000)
    assert report.status == "OK"
    assert report.checked_chunks == list(range(10))
    assert report.mismatched_chunks == []
    assert report.bytes_read == 10000
    assert report.detection_probability == pytest.approx(1.0)


# EVAL-I1 (invalid input): n=17 -> m=18 > n and k=18 > n must both raise ValueError
def test_eval_i1():
    with pytest.raises(ValueError):
        detection_probability(17, 18, 5)
    with pytest.raises(ValueError):
        detection_probability(17, 3, 18)


# EVAL-I2 (invalid input): k=25 > 10 chunks and budget_bytes=-1150 < 0 must both raise ValueError
def test_eval_i2(model_file, signed, key):
    with pytest.raises(ValueError):
        spot_check(model_file, signed, key, k=25)
    with pytest.raises(ValueError):
        spot_check(model_file, signed, key, budget_bytes=-1150)
