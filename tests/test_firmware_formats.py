"""
Round-trip tests: build packets the way MeshCore firmware does, then decode them.

Firmware references (MeshCore repo):
  - Mesh::createGroupDatagram / BaseChatMesh::sendGroupData   (GRP_DATA)
  - Mesh::createMultiAck                                       (MULTIPART)
  - Mesh::onRecvPacket TRACE branch                            (TRACE hash size in flags)
  - BaseChatMesh::onPeerDataRecv                               (6-byte ACK)
  - BaseChatMesh::composeMsgPacket                             (TXT_MSG extended attempt)
  - simple_repeater MyMesh::onAnonDataRecv                     (ANON_REQ sub-types)
"""

import hashlib
import hmac
import os

import pytest
from Crypto.Cipher import AES

from meshcoredecoder.crypto.channel_crypto import ChannelCrypto
from meshcoredecoder.crypto.key_manager import MeshCoreKeyStore
from meshcoredecoder.decoder.packet_decoder import MeshCorePacketDecoder as D
from meshcoredecoder.types.crypto import DecryptionOptions
from meshcoredecoder.types.enums import PayloadType, RequestType

ROUTE_FLOOD = 0x01
ROUTE_DIRECT = 0x02


# --- firmware-equivalent helpers -------------------------------------------------

def header(payload_type: int, route: int = ROUTE_FLOOD) -> int:
    return (payload_type << 2) | route


def encrypt_then_mac(secret32: bytes, plaintext: bytes) -> bytes:
    """Utils::encryptThenMAC: AES-128-ECB (zero padded) with secret[:16], then 2-byte HMAC-SHA256(secret)."""
    padded = plaintext + bytes(-len(plaintext) % 16)
    ct = AES.new(secret32[:16], AES.MODE_ECB).encrypt(padded)
    mac = hmac.new(secret32, ct, hashlib.sha256).digest()[:2]
    return mac + ct


def channel_secret(key16: bytes) -> bytes:
    return key16 + bytes(16)


def channel_hash(key: bytes) -> bytes:
    return hashlib.sha256(key).digest()[:1]


def packet(payload_type: int, payload: bytes, route: int = ROUTE_FLOOD, path: bytes = b'') -> str:
    return bytes([header(payload_type, route), len(path)]).hex() + path.hex() + payload.hex()


def channel_opts(key: bytes) -> DecryptionOptions:
    return DecryptionOptions(key_store=MeshCoreKeyStore({'channel_secrets': [key.hex()]}))


def shared_secret_opts(secret32: bytes) -> DecryptionOptions:
    return DecryptionOptions(key_store=MeshCoreKeyStore({'shared_secrets': {'AA' * 32: secret32.hex()}}))


CHANNEL_KEY = bytes.fromhex('8b3387e9c5cdea6ac9e5edbaa115cd72')


# --- GRP_DATA ---------------------------------------------------------------------

def group_data_packet(key: bytes, data_type: int, data: bytes) -> str:
    plaintext = bytes([data_type & 0xFF, data_type >> 8, len(data)]) + data
    payload = channel_hash(key) + encrypt_then_mac(channel_secret(key[:16]), plaintext)
    return packet(PayloadType.GroupData.value, payload)


def test_group_data_new_layout():
    hx = group_data_packet(CHANNEL_KEY, 0x0112, b'hello datagram')
    d = D.decode(hx, channel_opts(CHANNEL_KEY)).payload['decoded'].decrypted
    assert d['data_type'] == 0x0112
    assert d['data_type_name'] == 'Ripple'
    assert d['data_len'] == 14
    assert d['data'] == b'hello datagram'  # AES padding stripped via data_len
    assert 'error' not in d


def test_group_data_32_byte_key():
    key32 = CHANNEL_KEY + os.urandom(16)
    plaintext = bytes([0x00, 0xFF, 3]) + b'abc'
    payload = channel_hash(key32) + encrypt_then_mac(channel_secret(key32[:16]), plaintext)
    hx = packet(PayloadType.GroupData.value, payload)
    gd = D.decode(hx, channel_opts(key32)).payload['decoded']
    assert gd.decrypted is not None, gd.decryption_error
    assert gd.decrypted['data_type_name'] == 'Testing/dev'
    assert gd.decrypted['data'] == b'abc'


def test_group_data_wrong_key_reports_error():
    hx = group_data_packet(CHANNEL_KEY, 0x0100, b'x')
    # Force a channel-hash match but wrong key material: reuse the hash with a different key list.
    ks = MeshCoreKeyStore()
    ks._channel_hash_to_keys[channel_hash(CHANNEL_KEY).hex()] = [os.urandom(16).hex()]
    gd = D.decode(hx, DecryptionOptions(key_store=ks)).payload['decoded']
    assert gd.decrypted is None
    assert gd.decryption_error == 'MAC verification failed'


# --- MULTIPART --------------------------------------------------------------------

def test_multipart_ack():
    ack = bytes.fromhex('11223344') + bytes([0, 0x5A])
    payload = bytes([(2 << 4) | PayloadType.Ack.value]) + ack  # createMultiAck
    p = D.decode(packet(PayloadType.Multipart.value, payload, ROUTE_DIRECT, path=b'\x01'))
    mp = p.payload['decoded']
    assert mp.is_valid
    assert mp.remaining == 2
    assert mp.inner_type == PayloadType.Ack.value
    assert mp.inner_decoded.checksum == '11223344'
    assert mp.inner_decoded.random_byte == 0x5A
    assert p.to_dict()['payload']['decoded']['innerDecoded']['checksum'] == '11223344'


def test_multipart_structure_segments():
    payload = bytes([(1 << 4) | PayloadType.Ack.value]) + bytes.fromhex('AABBCCDD0001')
    s = D.analyze_structure(packet(PayloadType.Multipart.value, payload))
    names = [seg.name for seg in s.payload['segments']]
    assert names[:2] == ['Multipart Header', 'Checksum']


def test_multipart_too_short():
    mp = D.decode(packet(PayloadType.Multipart.value, b'\x13\x01')).payload['decoded']
    assert not mp.is_valid


# --- TRACE ------------------------------------------------------------------------

@pytest.mark.parametrize('size_bits,hash_size', [(0, 1), (1, 2), (2, 4), (3, 8)])
def test_trace_hash_size_from_flags(size_bits, hash_size):
    hops = [os.urandom(hash_size) for _ in range(3)]
    payload = (0x01020304).to_bytes(4, 'little') + (7).to_bytes(4, 'little') + bytes([size_bits]) + b''.join(hops)
    snrs = bytes([40, 0xF0])  # 10.0 dB, -4.0 dB collected so far
    tr = D.decode(packet(PayloadType.Trace.value, payload, ROUTE_DIRECT, path=snrs)).payload['decoded']
    assert tr.path_hash_size == hash_size
    assert tr.path_hashes == [h.hex().upper() for h in hops]
    assert tr.snr_values == [10.0, -4.0]
    assert not tr.errors


def test_trace_partial_hash_flagged():
    payload = bytes(8) + bytes([1]) + b'\x01\x02\x03'  # 2-byte hashes, 3 bytes
    tr = D.decode(packet(PayloadType.Trace.value, payload, ROUTE_DIRECT)).payload['decoded']
    assert tr.path_hashes == ['0102', '03']
    assert tr.errors


# --- ACK --------------------------------------------------------------------------

def test_ack_six_bytes():
    ack = D.decode(packet(PayloadType.Ack.value, bytes.fromhex('DEADBEEF') + bytes([5, 0x99]))).payload['decoded']
    assert ack.checksum == 'DEADBEEF'
    assert ack.extended_attempt == 5
    assert ack.random_byte == 0x99
    assert ack.extra_data is None


def test_ack_legacy_four_bytes():
    ack = D.decode(packet(PayloadType.Ack.value, bytes.fromhex('DEADBEEF'))).payload['decoded']
    assert ack.extended_attempt is None and ack.random_byte is None


# --- REQ --------------------------------------------------------------------------

def request_packet(secret: bytes, req_type: int, body: bytes) -> str:
    plaintext = (1700000000).to_bytes(4, 'little') + bytes([req_type]) + body
    payload = b'\x11\x22' + encrypt_then_mac(secret, plaintext)
    return packet(PayloadType.Request.value, payload, ROUTE_DIRECT)


def test_request_subscribe_telemetry():
    secret = os.urandom(32)
    body = (0xCAFEBABE).to_bytes(4, 'little') + (300).to_bytes(2, 'little') + b'\x00' + b'\x02' + b'\x67\x01'
    req = D.decode(request_packet(secret, 0x08, body), shared_secret_opts(secret)).payload['decoded']
    assert req.request_type == RequestType.SubscribeTelemetry
    rd = req.decrypted['request_data']
    assert rd['push_tag'] == 0xCAFEBABE
    assert rd['timeout_secs'] == 300
    assert rd['min_deltas'] == '6701'


def test_request_unsubscribe_telemetry():
    secret = os.urandom(32)
    req = D.decode(request_packet(secret, 0x09, b''), shared_secret_opts(secret)).payload['decoded']
    assert req.request_type == RequestType.UnsubscribeTelemetry


def test_request_unknown_type_is_not_relabelled():
    secret = os.urandom(32)
    req = D.decode(request_packet(secret, 0x42, b'\x01'), shared_secret_opts(secret)).payload['decoded']
    assert req.request_type.value == 0x42
    assert req.decrypted['request_type_name'] == 'Unknown_0x42'
    assert req.to_dict()['requestType'] == 0x42


# --- TXT_MSG ----------------------------------------------------------------------

def text_message_plaintext(text: str, attempt: int, txt_type: int = 0) -> bytes:
    """composeMsgPacket (txt_type in upper 6 bits as the receiver reads it)."""
    data = (1700000000).to_bytes(4, 'little') + bytes([(txt_type << 2) | (attempt & 3)]) + text.encode()
    if attempt > 3:
        data += b'\x00' + bytes([attempt])
    return data


@pytest.mark.parametrize('attempt', [0, 2, 7])
def test_text_message_attempt(attempt):
    secret = os.urandom(32)
    r = ChannelCrypto.decrypt_text_message_payload(
        encrypt_then_mac(secret, text_message_plaintext('hi there', attempt))[2:].hex(),
        encrypt_then_mac(secret, text_message_plaintext('hi there', attempt))[:2].hex(),
        secret,
    )
    assert r.success, r.error
    assert r.data['message'] == 'hi there'
    assert r.data['attempt'] == attempt


def test_text_message_cli_command_type():
    secret = os.urandom(32)
    blob = encrypt_then_mac(secret, text_message_plaintext('ver', 0, txt_type=3))
    r = ChannelCrypto.decrypt_text_message_payload(blob[2:].hex(), blob[:2].hex(), secret)
    assert r.data['txt_type'] == 3
    assert r.data['txt_type_name'] == 'cli_command'


# --- ANON_REQ ---------------------------------------------------------------------

def decrypt_anon(secret: bytes, body: bytes):
    plaintext = (1700000000).to_bytes(4, 'little') + body
    blob = encrypt_then_mac(secret, plaintext)
    r = ChannelCrypto.decrypt_anon_request_payload(blob[2:].hex(), blob[:2].hex(), secret)
    assert r.success, r.error
    return r.data


def test_anon_login():
    d = decrypt_anon(os.urandom(32), b'password123\x00')
    assert d['type'] == 'repeater_sensor_login'
    assert d['password'] == 'password123'


def test_anon_login_empty_password():
    d = decrypt_anon(os.urandom(32), b'\x00')
    assert d['type'] == 'repeater_sensor_login'
    assert d['password'] == ''


@pytest.mark.parametrize('sub_type,name', [(1, 'regions'), (2, 'owner_info'), (3, 'basic')])
def test_anon_sub_requests_with_reply_path(sub_type, name):
    reply_path_len = (1 << 6) | 2  # 2 hops x 2-byte hashes
    d = decrypt_anon(os.urandom(32), bytes([sub_type, reply_path_len]) + bytes.fromhex('A1A2B1B2'))
    assert d['type'] == 'anon_request'
    assert d['anon_request_name'] == name
    assert d['reply_path'] == ['A1A2', 'B1B2']
    assert 'error' not in d


def test_anon_sub_request_empty_reply_path():
    d = decrypt_anon(os.urandom(32), bytes([3, 0]))
    assert d['reply_path'] == []


def test_anon_unknown_sub_type():
    d = decrypt_anon(os.urandom(32), bytes([0x07, 0x00]))
    assert d['type'] == 'unknown'


# --- ADVERT feature fields --------------------------------------------------------

def test_advert_feature_fields_are_raw():
    flags = 0x02 | 0x20 | 0x40 | 0x80  # repeater, feat1, feat2, name
    app = bytes([flags]) + (3700).to_bytes(2, 'little') + (9).to_bytes(2, 'little') + b'Node'
    payload = os.urandom(32) + (1700000000).to_bytes(4, 'little') + os.urandom(64) + app
    adv = D.decode(packet(PayloadType.Advert.value, payload)).payload['decoded']
    assert adv.app_data['feature1'] == 3700
    assert adv.app_data['feature2'] == 9
    assert adv.app_data['name'] == 'Node'
    assert 'battery_voltage' not in adv.app_data


# --- CONTROL (simple_repeater MyMesh::onControlDataRecv / sendNodeDiscoverReq) ------

def test_discover_req_with_and_without_since():
    tag = (0xA1B2C3D4).to_bytes(4, 'little')
    for since, expect_since in ((b'', None), ((1700000000).to_bytes(4, 'little'), 1700000000)):
        payload = bytes([0x80, 1 << 2]) + tag + since
        c = D.decode(packet(PayloadType.Control.value, payload, ROUTE_DIRECT)).payload['decoded']
        assert c.parsed['tag'] == 0xA1B2C3D4
        assert c.parsed.get('since') == expect_since


@pytest.mark.parametrize('key_len', [8, 32])
def test_discover_resp_pubkey_length(key_len):
    pubkey = os.urandom(32)
    payload = bytes([0x90 | 2, 40]) + (0x01020304).to_bytes(4, 'little') + pubkey[:key_len]
    c = D.decode(packet(PayloadType.Control.value, payload, ROUTE_DIRECT)).payload['decoded']
    assert c.parsed['snr_db'] == 10.0
    assert c.parsed['tag'] == 0x01020304
    assert c.parsed['pubkey_len'] == key_len
    assert c.parsed['pubkey'] == pubkey[:key_len].hex().upper()
