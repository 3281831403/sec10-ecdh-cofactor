"""ECDH over a toy short Weierstrass curve with cofactor four.

The curve is y^2 = x^3 + x + 2 over the small prime field 1009, of order
1008 = 4 * 252.  The base point has order 252, so the cofactor four admits
small torsion points that must be refused as peer keys.

A session walks five ordered stages -- parse, curve, subgroup, shared,
verdict -- and stops at the first refusal.  The shared point is cleared of
its cofactor on both sides, the family key binds the peer encoding and the
caller context, and the verdict stage alone records the peer.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid ecdh exchange"

P = 1009
A = 1
B_COEFF = 2
H = 4
ORDER = 252
GX = 4
GY = 227
BASE = (GX, GY)
PREFIX = 0x04
POINT_LEN = 5
STAGES = ["parse", "curve", "subgroup", "shared", "verdict"]
MAX_CONTEXT = 32


def parameters():
    """Curve constants, encodings and the stage list."""
    return {
        "p": P,
        "a": A,
        "b": B_COEFF,
        "cofactor": H,
        "order": ORDER,
        "base": BASE,
        "prefix": PREFIX,
        "point_len": POINT_LEN,
        "max_context": MAX_CONTEXT,
        "stages": list(STAGES),
    }


def on_curve(point):
    """True when the point solves the curve equation over the field."""
    if not isinstance(point, tuple) or len(point) != 2:
        return False
    x, y = point
    if not isinstance(x, int) or not isinstance(y, int):
        return False
    if isinstance(x, bool) or isinstance(y, bool):
        return False
    if not 0 <= x < P or not 0 <= y < P:
        return False
    left = (y * y) % P
    right = (x * x * x + A * x + B_COEFF) % P
    return left == right


def add(point_one, point_two):
    """Affine group law; None is the identity."""
    if point_one is None:
        return point_two
    if point_two is None:
        return point_one
    x1, y1 = point_one
    x2, y2 = point_two
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if point_one == point_two:
        if y1 == 0:
            return None
        slope = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    return (x3, (slope * (x1 - x3) - y1) % P)


def mul(scalar, point):
    """Double and add; a zero scalar yields the identity."""
    if not isinstance(scalar, int) or isinstance(scalar, bool):
        raise ValueError(ERROR)
    if scalar < 0:
        raise ValueError(ERROR)
    if point is not None and not on_curve(point):
        raise ValueError(ERROR)
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = add(result, addend)
        addend = add(addend, addend)
        scalar >>= 1
    return result


def _cofactor(point):
    """Multiply by the cofactor, mapping torsion into the identity."""
    return mul(H, point)


def encode_point(point):
    """Five byte encoding: prefix, then x and y as big endian words."""
    if point is None or not on_curve(point):
        raise ValueError(ERROR)
    x, y = point
    return bytes([PREFIX]) + x.to_bytes(2, "big") + y.to_bytes(2, "big")


def decode_point(blob):
    """Strict decode with canonical coordinates."""
    if not isinstance(blob, (bytes, bytearray)):
        raise ValueError(ERROR)
    raw = bytes(blob)
    if len(raw) != POINT_LEN:
        raise ValueError(ERROR)
    if raw[0] != PREFIX:
        raise ValueError(ERROR)
    x = int.from_bytes(raw[1:3], "big")
    y = int.from_bytes(raw[3:5], "big")
    if x >= P or y >= P:
        raise ValueError(ERROR)
    return (x, y)


def public_key(private):
    """Public point for a private scalar in the open interval."""
    if not isinstance(private, int) or isinstance(private, bool):
        raise ValueError(ERROR)
    if not 1 <= private < ORDER:
        raise ValueError(ERROR)
    return mul(private, BASE)


def new_state():
    """Peers already seen and the number of completed sessions."""
    return {"peers": [], "count": 0}


def establish(state, peer_blob, private, context):
    """One full session, staged and side effect free until the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "bad_encoding",
        "stages": ["parse"],
        "point": None,
        "shared": None,
        "session": None,
        "digest": None,
    }
    if not isinstance(state, dict) or not isinstance(state.get("peers"), list):
        raise ValueError(ERROR)
    try:
        point = decode_point(peer_blob)
    except ValueError:
        return result

    result["stage"] = "curve"
    if not on_curve(point):
        result["stages"] = STAGES[:2]
        result["reason"] = "bad_point"
        return result

    result["stage"] = "subgroup"
    cleared = _cofactor(point)
    if cleared is None:
        result["stages"] = STAGES[:3]
        result["reason"] = "small_subgroup"
        return result
    result["point"] = point

    result["stage"] = "shared"
    if not isinstance(private, int) or isinstance(private, bool):
        result["stages"] = STAGES[:4]
        result["reason"] = "bad_private"
        return result
    if not 1 <= private < ORDER:
        result["stages"] = STAGES[:4]
        result["reason"] = "bad_private"
        return result
    shared = _cofactor(mul(private, point))
    if shared is None:
        result["stages"] = STAGES[:4]
        result["reason"] = "bad_shared"
        return result
    x_bytes = shared[0].to_bytes(2, "big")

    result["stage"] = "verdict"
    if not isinstance(context, (bytes, bytearray)) or not 1 <= len(context) <= MAX_CONTEXT:
        result["stages"] = STAGES[:5]
        result["reason"] = "bad_context"
        return result
    peer_digest = hashlib.sha256(bytes(peer_blob)).digest()[:8]
    if peer_digest in state["peers"]:
        result["stages"] = STAGES[:5]
        result["reason"] = "replay_peer"
        return result
    session = hashlib.sha256(b"shared|" + x_bytes + bytes(context)).digest()
    state["peers"].append(peer_digest)
    state["count"] = state.get("count", 0) + 1
    result["state"] = "accepted"
    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    result["shared"] = shared
    result["session"] = session
    result["digest"] = hashlib.sha256(session + bytes(context) + bytes(peer_blob)).digest()
    return result
