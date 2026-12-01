"""Regression tests for the escalated ML-DSA verification complaints."""

from __future__ import annotations

import pytest

from mldsaver import (
    challenge_digest,
    decode_pk,
    decode_signature,
    encode_signature,
    keygen,
    parameters,
    sign,
    verify,
)

SEED = bytes(range(32))
MESSAGE = b"alpha beta gamma"
NAMES = ("ML-DSA-44", "ML-DSA-65")


def craft(name, public_key, message, rows, indices=(), counts=None):
    table = parameters(name)
    width = table["c_tilde_len"]
    z_bytes = table["l"] * 32 * table["z_bits"]
    dummy = encode_signature(name, bytes(width), rows, indices, counts)
    raw = dummy[width : width + z_bytes]
    challenge = challenge_digest(public_key, message, raw)
    return encode_signature(name, challenge, rows, indices, counts)


@pytest.mark.parametrize("name", NAMES)
def test_exact_public_key_framing(name) -> None:
    keys = keygen(SEED, name)
    table = parameters(name)
    assert decode_pk(keys["pk"])["name"] == name
    assert len(keys["pk"]) == table["pk_len"]
    for tampered in (keys["pk"] + b"\x00", keys["pk"][:-1]):
        result = verify(tampered, MESSAGE, sign(keys["sk"], MESSAGE, name))
        assert result["valid"] is False
        assert result["stage"] == "parse_pk"
        assert result["reason"] == "malformed_public_key"


@pytest.mark.parametrize("name", NAMES)
def test_exact_signature_framing_rejects_padding(name) -> None:
    keys = keygen(SEED, name)
    signature = sign(keys["sk"], MESSAGE, name)
    assert len(signature) == parameters(name)["sig_len"]
    for tampered in (signature + b"\x00", signature[:-1]):
        result = verify(keys["pk"], MESSAGE, tampered)
        assert result["valid"] is False
        assert result["stage"] == "parse_sig"
        assert result["reason"] == "malformed_signature"


@pytest.mark.parametrize("name", NAMES)
def test_parameter_sets_cannot_substitute_each_other(name) -> None:
    other = "ML-DSA-65" if name == "ML-DSA-44" else "ML-DSA-44"
    keys = keygen(SEED, name)
    foreign = keygen(SEED, other)
    signature = sign(keys["sk"], MESSAGE, name)
    assert verify(foreign["pk"], MESSAGE, signature)["valid"] is False
    with pytest.raises(ValueError):
        decode_signature(signature, other)


@pytest.mark.parametrize("name", NAMES)
def test_norm_bound_is_strict_gamma1_minus_beta(name) -> None:
    keys = keygen(SEED, name)
    table = parameters(name)
    bound = table["gamma1"] - table["beta"]
    flat = [[0] * 256 for _ in range(table["l"])]
    for offending in (bound, -bound):
        rows = [row[:] for row in flat]
        rows[0][0] = offending
        result = verify(keys["pk"], MESSAGE, craft(name, keys["pk"], MESSAGE, rows))
        assert result["valid"] is False
        assert result["stage"] == "norm"
        assert result["reason"] == "z_range"


@pytest.mark.parametrize("name", NAMES)
def test_hint_weight_omega_is_legal_but_above_is_not(name) -> None:
    keys = keygen(SEED, name)
    table = parameters(name)
    flat = [[0] * 256 for _ in range(table["l"])]
    full = craft(name, keys["pk"], MESSAGE, flat, indices=tuple(range(table["omega"])))
    assert verify(keys["pk"], MESSAGE, full)["valid"] is True


@pytest.mark.parametrize("name", NAMES)
def test_hint_prefix_counts_last_must_match_hint_count(name) -> None:
    keys = keygen(SEED, name)
    table = parameters(name)
    flat = [[0] * 256 for _ in range(table["l"])]
    hinted = craft(name, keys["pk"], MESSAGE, flat, indices=(3, 9))
    blob = bytearray(hinted)
    blob[-1] = 3
    result = verify(keys["pk"], MESSAGE, bytes(blob))
    assert result["valid"] is False
    assert result["stage"] == "hint"
    assert result["reason"] == "hint_counts"


@pytest.mark.parametrize("name", NAMES)
def test_challenge_is_compared_in_full(name) -> None:
    keys = keygen(SEED, name)
    table = parameters(name)
    signature = sign(keys["sk"], MESSAGE, name)
    for offset in (4, table["c_tilde_len"] - 1):
        blob = bytearray(signature)
        blob[offset] ^= 0x01
        result = verify(keys["pk"], MESSAGE, bytes(blob))
        assert result["valid"] is False
        assert result["stage"] == "expand"
        assert result["reason"] == "challenge_mismatch"


@pytest.mark.parametrize("name", NAMES)
def test_message_digest_binds_public_key_hash(name) -> None:
    keys = keygen(SEED, name)
    alt = keygen(bytes([7]) * 32, name)
    signature = sign(keys["sk"], MESSAGE, name)
    result = verify(alt["pk"], MESSAGE, signature)
    assert result["valid"] is False
    assert result["stage"] == "expand"


@pytest.mark.parametrize("name", NAMES)
def test_verification_is_deterministic(name) -> None:
    keys = keygen(SEED, name)
    signature = sign(keys["sk"], MESSAGE, name)
    first = verify(keys["pk"], MESSAGE, signature)
    second = verify(keys["pk"], MESSAGE, signature)
    assert first == second
    assert sign(keys["sk"], MESSAGE, name) == signature
