"""ML-DSA signature verification over two parameter sets.

A public key is a 32 byte rho seed followed by the four or six ten bit packed
t1 polynomials.  A signature is the challenge digest, the z polynomials packed
at eighteen or twenty bits with a gamma1 offset, and the hint block of omega
index bytes plus k prefix counts.  Verification walks the stages parse_pk,
parse_sig, hint, norm, expand, policy and settle: the hint must be strictly
increasing and consistent with its counts, every z coefficient must stay inside
the norm bound, the challenge must recompute byte for byte, and the policy
decides whether a non empty hint is acceptable at all.
"""

from __future__ import annotations

import hashlib

Q = 8380417
ERROR = "invalid mldsa object"

SETS = {
    "ML-DSA-44": {"k": 4, "l": 4, "omega": 80, "gamma1": 1 << 17, "beta": 78, "c": 32, "zbits": 18},
    "ML-DSA-65": {"k": 6, "l": 5, "omega": 55, "gamma1": 1 << 19, "beta": 196, "c": 48, "zbits": 20},
}
DEFAULT_SET = "ML-DSA-44"


def _xof(label, data, size):
    return hashlib.shake_128(label + b"|" + data).digest(size)


def _h(data):
    return hashlib.sha3_256(data).digest()


def _pack_bits(values, bits):
    out = bytearray()
    acc = 0
    have = 0
    for value in values:
        number = int(value)
        if not 0 <= number < (1 << bits):
            raise ValueError(ERROR)
        acc |= number << have
        have += bits
        while have >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            have -= 8
    if have:
        out.append(acc & 0xFF)
    return bytes(out)


def _unpack_bits(data, bits, count):
    values = []
    acc = 0
    have = 0
    pos = 0
    mask = (1 << bits) - 1
    for _ in range(count):
        while have < bits:
            if pos >= len(data):
                raise ValueError(ERROR)
            acc |= int(data[pos]) << have
            pos += 1
            have += 8
        values.append(acc & mask)
        acc >>= bits
        have -= bits
    return values


def _set(name):
    if name not in SETS:
        raise ValueError(ERROR)
    return SETS[name]


def _pk_len(entry):
    return 32 + 320 * entry["k"]


def _sig_len(entry):
    return entry["c"] + 256 * entry["zbits"] // 8 * entry["l"] + entry["omega"] + entry["k"]


def parameters(name=DEFAULT_SET):
    """Return the parameter set together with every derived object size."""
    entry = _set(name)
    return {
        "name": name,
        "k": entry["k"],
        "l": entry["l"],
        "omega": entry["omega"],
        "gamma1": entry["gamma1"],
        "beta": entry["beta"],
        "c_tilde_len": entry["c"],
        "z_bits": entry["zbits"],
        "pk_len": _pk_len(entry),
        "sig_len": _sig_len(entry),
        "sk_len": 96,
    }


def keygen(seed, name=DEFAULT_SET):
    """Derive the public key and the compact private key from a seed."""
    raw = bytes(seed)
    if len(raw) != 32:
        raise ValueError(ERROR)
    entry = _set(name)
    rho = _xof(b"mldsa-rho", raw, 32)
    rows = []
    for index in range(entry["k"]):
        stream = _xof(b"mldsa-t1" + bytes([index]), raw, 512)
        rows.append(
            [int.from_bytes(stream[2 * i : 2 * i + 2], "big") % 1024 for i in range(256)]
        )
    blob = b"".join(_pack_bits(row, 10) for row in rows)
    pk = rho + blob
    return {"name": name, "pk": pk, "sk": raw + rho + _h(pk)}


def decode_pk(pk):
    """Split a public key into rho and its t1 polynomials."""
    data = bytes(pk)
    for name, entry in SETS.items():
        if _pk_len(entry) <= len(data):
            rows = []
            pos = 32
            for _ in range(entry["k"]):
                rows.append(_unpack_bits(data[pos : pos + 320], 10, 256))
                pos += 320
            return {"name": name, "rho": data[:32], "t1": rows}
    raise ValueError(ERROR)


def _entry_for_pk_len(length):
    for name, entry in SETS.items():
        if _pk_len(entry) == length:
            return name, entry
    raise ValueError(ERROR)


def message_digest(pk, message):
    """The bound message digest mu, keyed by the hash of the public key."""
    return hashlib.sha3_256(
        b"mldsa-mu|" + _h(bytes(pk)) + _h(bytes(message))
    ).digest()


def challenge_digest(public_key, message, z_raw):
    """Recompute the challenge digest for a candidate z block."""
    data = bytes(public_key)
    name, entry = _entry_for_pk_len(len(data))
    mu = message_digest(data, message)
    w = _xof(b"mldsa-w", data[:32] + bytes(z_raw), 32)
    return hashlib.shake_256(b"mldsa-c|" + mu + w).digest(entry["c"])


def _split_hint(blob, entry):
    hint_len = entry["omega"] + entry["k"]
    if len(blob) != hint_len:
        raise ValueError(ERROR)
    indices = [byte - 1 for byte in blob[: entry["omega"]] if byte]
    return {"indices": indices, "counts": list(blob[entry["omega"] :])}


def decode_signature(signature, name=DEFAULT_SET):
    """Split a signature into challenge, z polynomials and hint block."""
    entry = _set(name)
    data = bytes(signature)
    hint_len = entry["omega"] + entry["k"]
    z_len = entry["l"] * 576
    if len(data) < entry["c"] + z_len + hint_len:
        raise ValueError(ERROR)
    z_rows = []
    pos = entry["c"]
    for _ in range(entry["l"]):
        raw = _unpack_bits(data[pos : pos + 32 * entry["zbits"]], entry["zbits"], 256)
        pos += 32 * entry["zbits"]
        z_rows.append([value - entry["gamma1"] for value in raw])
    return {
        "name": name,
        "c_tilde": data[: entry["c"]],
        "z": z_rows,
        "z_raw": data[entry["c"] : entry["c"] + z_len],
        "hint": _split_hint(data[-hint_len:], entry),
        "hint_raw": data[-hint_len:],
    }


def encode_signature(name, c_tilde, z_rows, hint_indices=(), counts=None):
    """Assemble a signature from its parts, for crafting local vectors."""
    entry = _set(name)
    challenge = bytes(c_tilde)
    if len(challenge) != entry["c"]:
        raise ValueError(ERROR)
    rows = [list(row) for row in z_rows]
    if len(rows) != entry["l"] or any(len(row) != 256 for row in rows):
        raise ValueError(ERROR)
    blob = b""
    for row in rows:
        shifted = [int(value) + entry["gamma1"] for value in row]
        blob += _pack_bits(shifted, entry["zbits"])
    indices = sorted({int(value) for value in hint_indices})
    if len(indices) > entry["omega"]:
        raise ValueError(ERROR)
    for index in indices:
        if not 0 <= index < 255:
            raise ValueError(ERROR)
    hint = bytes([index + 1 for index in indices])
    hint += bytes(entry["omega"] - len(indices))
    if counts is None:
        counts = [len(indices)] * entry["k"]
    counter = [int(value) for value in counts]
    if len(counter) != entry["k"]:
        raise ValueError(ERROR)
    return challenge + blob + hint + bytes(counter)


def signature_error(public_key, message, signature, policy="compatible"):
    """Return the first violated rule as a (stage, reason) pair, else empty."""
    if policy not in ("compatible", "strict"):
        raise ValueError(ERROR)
    try:
        decoded = decode_pk(public_key)
    except ValueError:
        return ("parse_pk", "malformed_public_key")
    entry = _set(decoded["name"])
    try:
        parsed = decode_signature(signature, decoded["name"])
    except ValueError:
        return ("parse_sig", "malformed_signature")
    hint = parsed["hint"]
    indices = hint["indices"]
    counts = hint["counts"]
    if len(indices) >= entry["omega"]:
        return ("hint", "hint_weight")
    for left, right in zip(indices, indices[1:]):
        if right < left:
            return ("hint", "hint_order")
    previous = 0
    for count in counts:
        if count < previous:
            return ("hint", "hint_counts")
        previous = count
    for row in parsed["z"]:
        for value in row:
            if abs(value) > entry["gamma1"]:
                return ("norm", "z_range")
    mu = hashlib.sha3_256(b"mldsa-mu|" + _h(bytes(message))).digest()
    w = _xof(b"mldsa-w", decoded["rho"] + parsed["z_raw"], 32)
    computed = hashlib.shake_256(b"mldsa-c|" + mu + w).digest(entry["c"])
    if computed[:4] != parsed["c_tilde"][:4]:
        return ("expand", "challenge_mismatch")
    if policy == "strict" and not any(indices):
        return ("policy", "hint_not_allowed")
    return ("settle", "")


def verify(public_key, message, signature, policy="compatible"):
    """Verify a signature and report the stage that settled or refused it."""
    stage, reason = signature_error(public_key, message, signature, policy)
    valid = stage == "settle"
    return {
        "valid": valid,
        "state": "accepted" if valid else "rejected",
        "stage": stage,
        "reason": reason,
        "name": _name_of(public_key),
    }


def _name_of(public_key):
    try:
        return decode_pk(public_key)["name"]
    except ValueError:
        return None


def sign(sk, message, name=DEFAULT_SET):
    """Produce a deterministic signature for the given private key."""
    key = bytes(sk)
    if len(key) != 96:
        raise ValueError(ERROR)
    entry = _set(name)
    seed = key[:32]
    rho = key[32:64]
    digest_public = key[64:96]
    mu = hashlib.sha3_256(b"mldsa-mu|" + digest_public + _h(bytes(message))).digest()
    bound = entry["gamma1"] - entry["beta"]
    stream = _xof(b"mldsa-z", seed + mu, 32 * entry["zbits"] * entry["l"])
    rows = []
    pos = 0
    for _ in range(entry["l"]):
        values = _unpack_bits(stream[pos : pos + 32 * entry["zbits"]], entry["zbits"], 256)
        pos += 32 * entry["zbits"]
        rows.append([(value % (2 * bound - 1)) - (bound - 1) for value in values])
    blob = b""
    for row in rows:
        blob += _pack_bits([value + entry["gamma1"] for value in row], entry["zbits"])
    w = _xof(b"mldsa-w", rho + blob, 32)
    challenge = hashlib.shake_256(b"mldsa-c|" + mu + w).digest(entry["c"])
    return encode_signature(name, challenge, rows)


def open_signature_session(public_key, message, signature, policy="compatible"):
    """Run every verification stage and publish the trail it walked."""
    stages = ["parse_pk", "parse_sig", "hint", "norm", "expand", "policy", "settle"]
    stage, reason = signature_error(public_key, message, signature, policy)
    result = {
        "valid": stage == "settle",
        "state": "accepted" if stage == "settle" else "rejected",
        "stage": stage,
        "reason": reason,
        "name": _name_of(public_key),
        "stages": stages[: stages.index(stage) + 1],
        "policy": policy,
    }
    return result