"""Public smoke tests for the cofactor ECDH session."""

from __future__ import annotations

import pytest

from ecdhcofactor import (
    A,
    B_COEFF,
    BASE,
    H,
    ORDER,
    P,
    POINT_LEN,
    PREFIX,
    STAGES,
    add,
    decode_point,
    encode_point,
    establish,
    mul,
    new_state,
    on_curve,
    parameters,
    public_key,
)

G = BASE
TWO_G = (833, 957)
THREE_G = (858, 770)
FIVE_G = (680, 78)
TOR4 = (1, 2)
CONTEXT = b"session-seven"


def test_curve_arithmetic() -> None:
    assert parameters()["order"] == ORDER == 252
    assert parameters()["cofactor"] == H == 4
    assert parameters()["p"] == P == 1009
    assert on_curve(G) and on_curve(TWO_G) and not on_curve((4, 228))
    assert on_curve((0, 0)) is False
    assert add(None, G) == G and add(G, None) == G
    assert add(G, (4, P - 227)) is None
    assert add(G, G) == TWO_G == mul(2, G)
    assert mul(3, G) == THREE_G and mul(5, G) == FIVE_G
    assert mul(ORDER, G) is None and mul(0, G) is None and mul(1, G) == G
    assert mul(ORDER - 1, G) == (4, P - 227)


def test_point_encoding() -> None:
    assert parameters()["point_len"] == POINT_LEN == 5
    assert parameters()["prefix"] == PREFIX == 4
    for point in (G, TWO_G, THREE_G, FIVE_G):
        blob = encode_point(point)
        assert isinstance(blob, bytes) and len(blob) == POINT_LEN
        assert blob[0] == PREFIX
        assert blob[1:3] == point[0].to_bytes(2, "big")
        assert blob[3:5] == point[1].to_bytes(2, "big")
        assert decode_point(blob) == point
    with pytest.raises(ValueError):
        decode_point(b"\x02" + G[0].to_bytes(2, "big") + G[1].to_bytes(2, "big"))
    with pytest.raises(ValueError):
        decode_point(encode_point(G)[:-1])
    with pytest.raises(ValueError):
        decode_point(bytes([PREFIX]) + P.to_bytes(2, "big") + bytes(2))
    with pytest.raises(ValueError):
        decode_point(bytes([PREFIX]) + bytes(2) + P.to_bytes(2, "big"))
    with pytest.raises(ValueError):
        encode_point(None)


def test_subgroup_rejection() -> None:
    assert add(add(TOR4, TOR4), add(TOR4, TOR4)) is None
    state = new_state()
    refused = establish(state, encode_point(TOR4), 7, CONTEXT)
    assert (refused["stage"], refused["reason"]) == ("subgroup", "small_subgroup")
    assert refused["stages"] == STAGES[:3] and refused["session"] is None
    assert state == {"peers": [], "count": 0}
    accepted = establish(state, encode_point(G), 7, CONTEXT)
    assert accepted["state"] == "accepted" and accepted["stage"] == "verdict"
    assert accepted["stages"] == STAGES


def test_shared_agreement() -> None:
    alice = public_key(7)
    bob = public_key(11)
    left_state = new_state()
    right_state = new_state()
    left = establish(left_state, encode_point(bob), 7, CONTEXT)
    right = establish(right_state, encode_point(alice), 11, CONTEXT)
    assert left["state"] == right["state"] == "accepted"
    assert left["shared"] == right["shared"]
    assert left["shared"] == mul(H, mul(7, bob))
    assert left["session"] == right["session"] and len(left["session"]) == 32
    other = establish(new_state(), encode_point(bob), 7, b"session-eight")
    assert other["session"] != left["session"]
    third = establish(new_state(), encode_point(bob), 8, CONTEXT)
    assert third["session"] != left["session"]


def test_staged_flow_and_rollback() -> None:
    state = new_state()
    peer = encode_point(public_key(11))
    with pytest.raises(ValueError):
        public_key(0)
    with pytest.raises(ValueError):
        public_key(ORDER)
    with pytest.raises(ValueError):
        public_key(ORDER + 3)

    refused = establish(state, peer, 7, b"")
    assert (refused["stage"], refused["reason"]) == ("verdict", "bad_context")
    assert state == {"peers": [], "count": 0}
    accepted = establish(state, peer, 7, CONTEXT)
    assert accepted["state"] == "accepted" and state["count"] == 1
    replay = establish(state, peer, 7, CONTEXT)
    assert (replay["stage"], replay["reason"]) == ("verdict", "replay_peer")
    assert replay["session"] is None and state["count"] == 1
    other_peer = encode_point(public_key(13))
    assert establish(state, other_peer, 7, CONTEXT)["state"] == "accepted"
    assert state["count"] == 2
    bad_private = establish(new_state(), peer, 0, CONTEXT)
    assert (bad_private["stage"], bad_private["reason"]) == ("shared", "bad_private")