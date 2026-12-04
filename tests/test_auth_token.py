"""Auth tokens: Ed25519 over "header.payload" with a MeshCore/orlp 64-byte private key."""

import asyncio
import time

from meshcoredecoder.decoder.packet_decoder import MeshCorePacketDecoder as D
from meshcoredecoder.types.enums import PayloadType
from meshcoredecoder.utils.auth_token import (
    base64url_encode, create_auth_token, decode_auth_token_payload,
    sign_with_expanded_key, verify_auth_token,
)

from test_decoder_bugs import make_node
from test_firmware_formats import packet


def run(coro):
    return asyncio.run(coro)


def test_round_trip():
    pub, priv = make_node()
    token = run(create_auth_token({'aud': 'mqtt.example', 'client': 'bot'}, priv, pub))
    claims = run(verify_auth_token(token, pub))
    assert claims is not None
    assert claims.public_key == pub
    assert claims.aud == 'mqtt.example'
    assert claims.client == 'bot'
    assert token.split('.')[2] == token.split('.')[2].upper() and len(token.split('.')[2]) == 128


def test_forged_signature_rejected():
    pub, priv = make_node()
    header, payload, _sig = run(create_auth_token({}, priv, pub)).split('.')
    assert run(verify_auth_token(f'{header}.{payload}.{"00" * 64}')) is None


def test_tampered_payload_rejected():
    pub, priv = make_node()
    header, _payload, sig = run(create_auth_token({'role': 'user'}, priv, pub)).split('.')
    forged = base64url_encode(f'{{"role":"admin","publicKey":"{pub}","iat":{int(time.time())}}}'.encode())
    assert run(verify_auth_token(f'{header}.{forged}.{sig}')) is None


def test_other_key_rejected():
    pub, priv = make_node()
    other_pub, _ = make_node()
    token = run(create_auth_token({}, priv, pub))
    assert run(verify_auth_token(token, other_pub)) is None
    # Claiming another node's key in the payload breaks the signature
    token2 = run(create_auth_token({'publicKey': other_pub}, priv, pub))
    assert run(verify_auth_token(token2)) is None


def test_expired_rejected():
    pub, priv = make_node()
    token = run(create_auth_token({'exp': int(time.time()) - 5}, priv, pub))
    assert run(verify_auth_token(token)) is None


def test_caller_payload_not_mutated():
    pub, priv = make_node()
    claims = {'aud': 'x'}
    run(create_auth_token(claims, priv, pub))
    assert claims == {'aud': 'x'}
    assert decode_auth_token_payload(run(create_auth_token(claims, priv, pub)))['publicKey'] == pub


def test_signer_produces_adverts_the_decoder_verifies():
    """Same signing algorithm as firmware LocalIdentity::sign (orlp ed25519_sign)."""
    pub_hex, priv_hex = make_node()
    pub, priv = bytes.fromhex(pub_hex), bytes.fromhex(priv_hex)
    ts = (1700000000).to_bytes(4, 'little')
    app_data = bytes([0x82]) + b'Signed Node'
    sig = sign_with_expanded_key(pub + ts + app_data, priv, pub)
    p = D.decode_with_verification(packet(PayloadType.Advert.value, pub + ts + sig + app_data))
    assert p.payload['decoded'].signature_valid is True


def test_derive_and_validate_key_pair():
    from meshcoredecoder.crypto import derive_public_key, validate_key_pair
    pub, priv = make_node()
    assert derive_public_key(priv) == pub
    assert validate_key_pair(priv, pub.lower())
    assert not validate_key_pair(priv, make_node()[0])
    assert not validate_key_pair('abcd', pub)
