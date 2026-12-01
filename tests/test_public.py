"""Public smoke tests for ML-DSA verification."""

from __future__ import annotations

import pytest

from mldsaver import (
    challenge_digest,
    decode_pk,
    decode_signature,
    encode_signature,
    keygen,
    open_signature_session,
    parameters,
    sign,
    verify,
)

SEED = bytes(range(32))
MESSAGE = b"alpha beta gamma"


def craft(name, public_key, message, rows, indices=(), counts=None):
    """Assemble a signature whose challenge matches the given z block."""
    table = parameters(name)
    width = table["c_tilde_len"]
    z_bytes = table["l"] * 32 * table["z_bits"]
    dummy = encode_signature(name, bytes(width), rows, indices, counts)
    raw = dummy[width : width + z_bytes]
    challenge = challenge_digest(public_key, message, raw)
    return encode_signature(name, challenge, rows, indices, counts)


def test_parameter_sets_and_signature_sizes() -> None:
    expected = {"ML-DSA-44": (1312, 2420, 32), "ML-DSA-65": (1952, 3309, 48)}
    for name, (pk_len, sig_len, c_len) in expected.items():
        table = parameters(name)
        assert (table["pk_len"], table["sig_len"], table["c_tilde_len"]) == (
            pk_len,
            sig_len,
            c_len,
        )
        keys = keygen(SEED, name)
        assert len(keys["pk"]) == pk_len
        signature = sign(keys["sk"], MESSAGE, name)
        assert len(signature) == sig_len
        parsed = decode_signature(signature, name)
        assert len(parsed["c_tilde"]) == c_len
        assert len(parsed["z_raw"]) == table["l"] * 32 * table["z_bits"]
        assert len(parsed["z"]) == table["l"]
    with pytest.raises(ValueError):
        parameters("ML-DSA-99")


def test_valid_signature_is_accepted() -> None:
    for name in ("ML-DSA-44", "ML-DSA-65"):
        keys = keygen(SEED, name)
        signature = sign(keys["sk"], MESSAGE, name)
        result = verify(keys["pk"], MESSAGE, signature)
        assert result["state"] == "accepted"
        assert result["valid"] is True
        assert result["stage"] == "settle"
        assert result["name"] == name
        assert verify(keys["pk"], MESSAGE + b"!", signature)["valid"] is False


def test_signature_and_key_framing_are_exact() -> None:
    keys = keygen(SEED)
    signature = sign(keys["sk"], MESSAGE)
    long_signature = verify(keys["pk"], MESSAGE, signature + b"\x00")
    assert long_signature["valid"] is False
    assert long_signature["stage"] == "parse_sig"
    assert long_signature["reason"] == "malformed_signature"
    long_key = verify(keys["pk"] + b"\x00", MESSAGE, signature)
    assert long_key["valid"] is False
    assert long_key["stage"] == "parse_pk"
    assert long_key["reason"] == "malformed_public_key"
    assert decode_pk(keys["pk"])["name"] == "ML-DSA-44"


def test_z_coefficients_respect_the_norm_bound() -> None:
    keys = keygen(SEED)
    table = parameters()
    bound = table["gamma1"] - table["beta"]
    inside = [[0] * 256 for _ in range(table["l"])]
    inside[0][0] = bound - 1
    inside[1][255] = -(bound - 1)
    assert verify(keys["pk"], MESSAGE, craft("ML-DSA-44", keys["pk"], MESSAGE, inside))[
        "valid"
    ]
    outside = [[0] * 256 for _ in range(table["l"])]
    outside[2][7] = bound
    refused = verify(
        keys["pk"], MESSAGE, craft("ML-DSA-44", keys["pk"], MESSAGE, outside)
    )
    assert refused["valid"] is False
    assert refused["stage"] == "norm"
    assert refused["reason"] == "z_range"


def test_hint_rules_and_strict_policy() -> None:
    keys = keygen(SEED)
    flat = [[0] * 256 for _ in range(4)]
    clean = craft("ML-DSA-44", keys["pk"], MESSAGE, flat)
    assert verify(keys["pk"], MESSAGE, clean, policy="strict")["valid"] is True
    hinted = craft("ML-DSA-44", keys["pk"], MESSAGE, flat, indices=(3, 9))
    assert verify(keys["pk"], MESSAGE, hinted)["valid"] is True
    strict = verify(keys["pk"], MESSAGE, hinted, policy="strict")
    assert strict["valid"] is False
    assert strict["stage"] == "policy"
    assert strict["reason"] == "hint_not_allowed"
    duplicated = list(hinted)
    duplicate_hint = bytes([4, 4]) + bytes(78) + bytes(4)
    duplicated[32 + 2304 :] = duplicate_hint
    bad = verify(keys["pk"], MESSAGE, bytes(duplicated))
    assert bad["valid"] is False
    assert bad["stage"] == "hint"
    assert bad["reason"] == "hint_order"
    session = open_signature_session(keys["pk"], MESSAGE, clean)
    assert session["stage"] == "settle"
    assert session["stages"][0] == "parse_pk"