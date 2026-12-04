"""Regression tests for decoder bugs (options handling, input parsing, path validation, keys)."""

import hashlib
import logging
import os

import pytest
from nacl.bindings import crypto_scalarmult_ed25519_base_noclamp

from meshcoredecoder.crypto.channel_crypto import ChannelCrypto
from meshcoredecoder.crypto.key_manager import MeshCoreKeyStore
from meshcoredecoder.decoder.packet_decoder import MeshCorePacketDecoder as D
from meshcoredecoder.types.crypto import DecryptionOptions
from meshcoredecoder.types.enums import DeviceRole, PayloadType
from meshcoredecoder.utils.enum_names import get_device_role_name

from test_firmware_formats import (
    CHANNEL_KEY, ROUTE_DIRECT, channel_hash, channel_opts, channel_secret,
    encrypt_then_mac, packet, text_message_plaintext,
)


def group_text_hex(key=CHANNEL_KEY, text='alice: hi there') -> str:
    plaintext = (1700000000).to_bytes(4, 'little') + b'\x00' + text.encode() + b'\x00'
    payload = channel_hash(key) + encrypt_then_mac(channel_secret(key), plaintext)
    return packet(PayloadType.GroupText.value, payload)


def make_node():
    """MeshCore-format identity: 64-byte expanded private key (clamped scalar + prefix)."""
    h = bytearray(hashlib.sha512(os.urandom(32)).digest())
    h[0] &= 248
    h[31] &= 63
    h[31] |= 64
    pub = crypto_scalarmult_ed25519_base_noclamp(bytes(h[:32]))
    return pub.hex().upper(), bytes(h).hex()


# --- options plumbing -------------------------------------------------------------

def test_structure_segments_with_and_without_keys():
    hx = group_text_hex()
    for opts in (None, channel_opts(CHANNEL_KEY)):
        names = [s.name for s in D.analyze_structure(hx, opts).payload['segments']]
        assert names == ['Channel Hash', 'Cipher MAC', 'Ciphertext']


@pytest.mark.parametrize('payload_type', [
    PayloadType.Request, PayloadType.Response, PayloadType.TextMessage, PayloadType.Path,
])
def test_structure_segments_for_peer_payloads(payload_type):
    hx = packet(payload_type.value, b'\x11\x22\xAA\xBB' + os.urandom(16), ROUTE_DIRECT)
    opts = DecryptionOptions(key_store=MeshCoreKeyStore())
    for o in (None, opts):
        names = [s.name for s in D.analyze_structure(hx, o).payload['segments']]
        assert 'Cipher MAC' in names, (payload_type, o, names)


def test_options_object_not_mutated():
    opts = channel_opts(CHANNEL_KEY)
    before = dict(opts.__dict__)
    D.analyze_structure(group_text_hex(), opts)
    D.decode(group_text_hex(), opts)
    assert opts.__dict__ == before


def test_decryption_with_key_still_works():
    decoded = D.decode(group_text_hex(), channel_opts(CHANNEL_KEY)).payload['decoded']
    assert decoded.decrypted['message'] == 'hi there'


# --- hex input --------------------------------------------------------------------

@pytest.mark.parametrize('fmt', ['{}', '0x{}', '0X{}', '{}\n', ' {} ', '\t{}'])
def test_hex_input_forms(fmt):
    hx = group_text_hex()
    p = D.decode(fmt.format(hx))
    assert p.is_valid
    assert D.analyze_structure(fmt.format(hx)).raw_hex == hx.upper()


@pytest.mark.parametrize('bad', ['zz', 'abc', '0x'])
def test_bad_hex_returns_error_packet(bad):
    p = D.decode(bad)
    assert not p.is_valid and p.errors
    assert not D.validate(bad).is_valid


# --- path length validation (firmware Packet::readFrom) ---------------------------

@pytest.mark.parametrize('raw,reason', [
    (bytes([0x09, 0xC1, 1]) + bytes(8), 'reserved hash size'),
    (bytes([0x09, 0x42, 1, 2, 3]), 'Packet too short for path data'),
    (bytes([0x09, 0x96]) + bytes(80), 'exceeds maximum'),  # 22 hops x 3 bytes = 66
    (bytes([0x09, 0x02, 1, 2]), 'No payload'),
])
def test_invalid_paths_rejected(raw, reason):
    p = D.decode(raw.hex())
    assert not p.is_valid
    assert reason in p.errors[0]
    v = D.validate(raw.hex())
    assert not v.is_valid


def test_max_valid_path_accepted():
    raw = bytes([0x09, 0x80 | 21]) + bytes(63) + b'\x01'  # 21 hops x 3 bytes = 63
    p = D.decode(raw.hex())
    assert p.is_valid and len(p.path) == 21
    assert D.validate(raw.hex()).is_valid


# --- firmware packet hash ---------------------------------------------------------

def test_packet_hash_matches_firmware_formula():
    payload = bytes.fromhex('DEADBEEF0599')
    p = D.decode(packet(PayloadType.Ack.value, payload, path=b'\x01\x02'))
    assert p.packet_hash == hashlib.sha256(bytes([3]) + payload).digest()[:8].hex().upper()
    assert p.to_dict()['packetHash'] == p.packet_hash


def test_packet_hash_trace_includes_path_len():
    payload = bytes(9)
    p = D.decode(packet(PayloadType.Trace.value, payload, ROUTE_DIRECT, path=b'\x10\x20'))
    assert p.packet_hash == hashlib.sha256(bytes([9, 2]) + payload).digest()[:8].hex().upper()


# --- adverts ----------------------------------------------------------------------

def advert_hex(flags: int, timestamp: int = 1700000000) -> str:
    payload = os.urandom(32) + timestamp.to_bytes(4, 'little') + os.urandom(64) + bytes([flags])
    return packet(PayloadType.Advert.value, payload)


@pytest.mark.parametrize('role,name', [(0, 'None'), (1, 'Chat Node'), (4, 'Sensor'), (7, 'Unknown (7)')])
def test_advert_roles(role, name):
    adv = D.decode(advert_hex(role)).payload['decoded']
    assert get_device_role_name(adv.app_data['device_role']) == name
    assert adv.to_dict()['appData']['deviceRole'] == role


def test_advert_timestamp_segment_is_utc():
    seg = next(s for s in D.analyze_structure(advert_hex(1, 0)).payload['segments'] if s.name == 'Timestamp')
    assert seg.description == '0 (1970-01-01T00:00:00Z)'


def test_bad_signature_verification_logs_not_prints(capsys):
    p = D.decode_with_verification(advert_hex(1))
    assert p.payload['decoded'].signature_valid is False
    assert capsys.readouterr().out == ''


# --- direct messages: both directions, decryption errors --------------------------

def dm_hex(sender, recipient, text='hello'):
    secret = ChannelCrypto.calculate_shared_secret(recipient[0], sender[1])
    dest, src = bytes.fromhex(recipient[0])[:1], bytes.fromhex(sender[0])[:1]
    payload = dest + src + encrypt_then_mac(secret, text_message_plaintext(text, 0))
    return packet(PayloadType.TextMessage.value, payload, ROUTE_DIRECT)


def ecdh_opts(me, peer):
    return DecryptionOptions(key_store=MeshCoreKeyStore({
        'node_keys': {me[0]: me[1]}, 'peer_public_keys': [peer[0]],
    }))


def test_dm_decrypts_as_recipient_and_as_sender():
    alice, bob = make_node(), make_node()
    hx = dm_hex(alice, bob)
    as_recipient = D.decode(hx, ecdh_opts(bob, alice)).payload['decoded']
    as_sender = D.decode(hx, ecdh_opts(alice, bob)).payload['decoded']
    assert as_recipient.decrypted['message'] == 'hello'
    assert as_sender.decrypted['message'] == 'hello'


def test_dm_second_node_key_with_same_first_byte():
    alice, bob = make_node(), make_node()
    decoy_priv = os.urandom(64).hex()
    decoy_pub = bob[0][:2] + os.urandom(31).hex().upper()  # same first byte as bob
    ks = MeshCoreKeyStore({'node_keys': {decoy_pub: decoy_priv, bob[0]: bob[1]}, 'peer_public_keys': [alice[0]]})
    decoded = D.decode(dm_hex(alice, bob), DecryptionOptions(key_store=ks)).payload['decoded']
    assert decoded.decrypted['message'] == 'hello'


def test_dm_no_matching_key_reports_error():
    alice, bob, carol = make_node(), make_node(), make_node()
    decoded = D.decode(dm_hex(alice, bob), ecdh_opts(carol, alice)).payload['decoded']
    assert decoded.decrypted is None
    assert decoded.decryption_error
    assert decoded.to_dict()['decryptionError'] == decoded.decryption_error


def test_path_payload_decrypts_both_directions():
    alice, bob = make_node(), make_node()
    secret = ChannelCrypto.calculate_shared_secret(bob[0], alice[1])
    plaintext = bytes([0x42]) + bytes.fromhex('A1A2B1B2') + bytes([PayloadType.Ack.value]) + bytes.fromhex('01020304')
    payload = bytes.fromhex(bob[0])[:1] + bytes.fromhex(alice[0])[:1] + encrypt_then_mac(secret, plaintext)
    hx = packet(PayloadType.Path.value, payload, ROUTE_DIRECT)
    for me, peer in ((bob, alice), (alice, bob)):
        decoded = D.decode(hx, ecdh_opts(me, peer)).payload['decoded']
        assert decoded.path_hashes == ['A1A2', 'B1B2']
        assert decoded.extra_type == PayloadType.Ack.value


# --- GitHub issue: advert payload without header/path decoded as TRACE ------------

ISSUE_ADVERT_PAYLOAD = (
    '2546465B24091B48E8639C10D5D6B64AE407A88151267DE214A51B3A603EC4F6E6A0E069A8501D1A'
    'AF27E9D77FA72B236A8343315A6A811C20B8A41F4D4B777E36BE895EDEEFFC431203EC5269CC46A5'
    'A66F44CEF81DF491FD8834E20A95CA9E5D0ECA0B92207BBC02D08883004C61676F204D616767696F'
    '7265206D687A2E6C696665'
)


def test_bare_payload_read_as_flood_trace_warns():
    p = D.decode(ISSUE_ADVERT_PAYLOAD)
    assert p.payload_type == PayloadType.Trace
    assert p.warnings and 'flood route' in p.warnings[0]
    assert p.to_dict()['warnings'] == p.warnings


def test_issue_payload_is_a_valid_advert_when_wrapped():
    p = D.decode_with_verification('1100' + ISSUE_ADVERT_PAYLOAD)
    adv = p.payload['decoded']
    assert adv.signature_valid
    assert adv.app_data['name'] == 'Lago Maggiore mhz.life'
    assert adv.app_data['device_role'] == DeviceRole.Repeater
    assert not p.warnings


def test_direct_trace_has_no_warning():
    p = D.decode(packet(PayloadType.Trace.value, bytes(9), ROUTE_DIRECT))
    assert not p.warnings


# --- JSON output includes every payload's fields -----------------------------------

def test_json_includes_decrypted_group_text():
    import json
    out = json.loads(D.decode_to_json(group_text_hex(), channel_opts(CHANNEL_KEY)))
    decoded = out['payload']['decoded']
    assert decoded['channelHash'] == channel_hash(CHANNEL_KEY).hex().upper()
    assert decoded['decrypted']['message'] == 'hi there'


def test_json_includes_decrypted_group_data_bytes_as_hex():
    import json
    from test_firmware_formats import group_data_packet
    out = json.loads(D.decode_to_json(group_data_packet(CHANNEL_KEY, 0x0100, b'\x01\x02'), channel_opts(CHANNEL_KEY)))
    assert out['payload']['decoded']['decrypted']['data'] == '0102'


def test_json_includes_dm_fields():
    import json
    alice, bob = make_node(), make_node()
    out = json.loads(D.decode_to_json(dm_hex(alice, bob), ecdh_opts(bob, alice)))
    decoded = out['payload']['decoded']
    assert decoded['sourceHash'] == alice[0][:2]
    assert decoded['decrypted']['message'] == 'hello'


# --- RESPONSE ---------------------------------------------------------------------

def response_hex(sender, recipient, tag: int, content: bytes) -> str:
    secret = ChannelCrypto.calculate_shared_secret(recipient[0], sender[1])
    dest, src = bytes.fromhex(recipient[0])[:1], bytes.fromhex(sender[0])[:1]
    payload = dest + src + encrypt_then_mac(secret, tag.to_bytes(4, 'little') + content)
    return packet(PayloadType.Response.value, payload, ROUTE_DIRECT)


def test_response_decrypts_both_directions():
    repeater, client = make_node(), make_node()
    hx = response_hex(repeater, client, 0x11223344, b'\x00' * 8)
    for me, peer in ((client, repeater), (repeater, client)):
        r = D.decode(hx, ecdh_opts(me, peer)).payload['decoded']
        assert r.decrypted['tag'] == 0x11223344, r.decrypted
        assert r.decryption_error is None


def test_response_wrong_keys_reports_error():
    repeater, client, other = make_node(), make_node(), make_node()
    r = D.decode(response_hex(repeater, client, 1, b'x'), ecdh_opts(other, repeater)).payload['decoded']
    assert 'error' in r.decrypted and 'tag' not in r.decrypted
    assert r.decryption_error


def test_structure_to_dict_is_plain_json():
    import json
    s = D.analyze_structure(group_text_hex(), channel_opts(CHANNEL_KEY)).to_dict()
    text = json.dumps(s)  # must not need default=str
    assert 'object at 0x' not in text
    assert [seg['name'] for seg in s['payload']['segments']] == ['Channel Hash', 'Cipher MAC', 'Ciphertext']
    assert s['segments'][0]['name'] == 'Header'
