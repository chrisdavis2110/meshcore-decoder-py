"""
Payload type definitions.
Reference: docs/payloads.md
"""

from enum import Enum
from typing import Dict, Optional, List, Any
from .enums import PayloadType, PayloadVersion, DeviceRole, RequestType


def json_safe(value: Any) -> Any:
    """Make decoded values JSON-serializable: bytes -> uppercase hex, enums -> their value."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex().upper()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {k: json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if hasattr(value, 'to_dict'):
        return value.to_dict()
    return value


class BasePayload:
    """Base payload interface"""
    def __init__(
        self,
        payload_type: PayloadType,
        version: PayloadVersion,
        is_valid: bool,
        errors: Optional[List[str]] = None
    ):
        self.type = payload_type
        self.version = version
        self.is_valid = is_valid
        self.errors = errors or []
        # Set by decoders of encrypted payloads when a key was available but decryption failed
        self.decryption_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = {
            'type': self.type.value,
            'version': self.version.value,
            'isValid': self.is_valid
        }
        if self.errors:
            result['errors'] = self.errors
        if self.decryption_error:
            result['decryptionError'] = self.decryption_error
        return result


class AdvertPayload(BasePayload):
    """Advertisement payload"""
    def __init__(
        self,
        public_key: str,
        timestamp: int,
        signature: str,
        app_data: Dict[str, Any],
        signature_valid: Optional[bool] = None,
        signature_error: Optional[str] = None,
        hash_mode: Optional[int] = None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.public_key = public_key
        self.timestamp = timestamp
        self.signature = signature
        self.signature_valid = signature_valid
        self.signature_error = signature_error
        self.app_data = app_data
        self.hash_mode = hash_mode

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = super().to_dict()
        result.update({
            'publicKey': self.public_key,
            'timestamp': self.timestamp,
            'signature': self.signature,
            'appData': {
                'flags': self.app_data.get('flags'),
                'deviceRole': self.app_data.get('device_role').value if isinstance(self.app_data.get('device_role'), DeviceRole) else self.app_data.get('device_role'),
                'hasLocation': self.app_data.get('has_location', False),
                'hasName': self.app_data.get('has_name', False)
            }
        })
        if self.signature_valid is not None:
            result['signatureValid'] = self.signature_valid
        if self.signature_error:
            result['signatureError'] = self.signature_error
        if self.hash_mode is not None:
            result['hashMode'] = self.hash_mode

        # Add location if present
        if self.app_data.get('location'):
            result['appData']['location'] = self.app_data['location']

        # Add reserved feature fields if present
        if self.app_data.get('feature1') is not None:
            result['appData']['feature1'] = self.app_data['feature1']
        if self.app_data.get('feature2') is not None:
            result['appData']['feature2'] = self.app_data['feature2']

        # Add name if present
        if self.app_data.get('name'):
            result['appData']['name'] = self.app_data['name']

        return result


class TracePayload(BasePayload):
    """Trace payload"""
    def __init__(
        self,
        trace_tag: str,
        auth_code: int,
        flags: int,
        path_hashes: List[str],
        snr_values: Optional[List[float]] = None,
        path_hash_size: int = 1,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.trace_tag = trace_tag
        self.auth_code = auth_code
        self.flags = flags
        self.path_hashes = path_hashes
        self.snr_values = snr_values or []
        self.path_hash_size = path_hash_size  # bytes per hop hash: 1 << (flags & 0x03)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = super().to_dict()
        result.update({
            'traceTag': self.trace_tag,
            'authCode': self.auth_code,
            'flags': self.flags,
            'pathHashSize': self.path_hash_size,
            'pathHashes': self.path_hashes
        })

        # Include SNR values if available
        if self.snr_values:
            result['snrValues'] = self.snr_values

            # Create path with SNR per hop for easier analysis
            path_with_snr = []
            for i, path_hash in enumerate(self.path_hashes):
                hop_info = {'nodeHash': path_hash}
                if i < len(self.snr_values):
                    hop_info['snr'] = self.snr_values[i]
                path_with_snr.append(hop_info)
            result['path'] = path_with_snr

        return result

    def get_path_with_snr(self) -> List[Dict[str, Any]]:
        """Get path with SNR values per hop"""
        path_with_snr = []
        for i, path_hash in enumerate(self.path_hashes):
            hop_info = {'nodeHash': path_hash, 'hop': i + 1}
            if i < len(self.snr_values):
                hop_info['snr'] = self.snr_values[i]
            path_with_snr.append(hop_info)
        return path_with_snr


class GroupTextPayload(BasePayload):
    """Group text message payload"""
    def __init__(
        self,
        channel_hash: str,
        cipher_mac: str,
        ciphertext: str,
        ciphertext_length: int,
        decrypted: Optional[Dict[str, Any]] = None,
        decryption_error: Optional[str] = None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.channel_hash = channel_hash
        self.cipher_mac = cipher_mac
        self.ciphertext = ciphertext
        self.ciphertext_length = ciphertext_length
        self.decrypted = decrypted
        self.decryption_error = decryption_error

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = super().to_dict()
        result.update({
            'channelHash': self.channel_hash,
            'cipherMac': self.cipher_mac,
            'ciphertext': self.ciphertext,
            'ciphertextLength': self.ciphertext_length,
        })
        if self.decrypted:
            result['decrypted'] = json_safe(self.decrypted)
        return result


class GroupDataPayload(BasePayload):
    """Group datagram payload"""
    def __init__(
        self,
        channel_hash: str,
        cipher_mac: str,
        ciphertext: str,
        ciphertext_length: int,
        decrypted: Optional[Dict[str, Any]] = None,
        decryption_error: Optional[str] = None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.channel_hash = channel_hash
        self.cipher_mac = cipher_mac
        self.ciphertext = ciphertext
        self.ciphertext_length = ciphertext_length
        self.decrypted = decrypted
        self.decryption_error = decryption_error

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = super().to_dict()
        result.update({
            'channelHash': self.channel_hash,
            'cipherMac': self.cipher_mac,
            'ciphertext': self.ciphertext,
            'ciphertextLength': self.ciphertext_length,
        })
        if self.decrypted:
            result['decrypted'] = json_safe(self.decrypted)
        return result


class RequestPayload(BasePayload):
    """Request payload"""
    def __init__(
        self,
        destination_hash: str,
        source_hash: str,
        cipher_mac: str,
        ciphertext: str,
        timestamp: int,
        request_type: RequestType,
        request_data: Optional[str] = None,
        decrypted: Optional[Dict[str, Any]] = None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.destination_hash = destination_hash
        self.source_hash = source_hash
        self.cipher_mac = cipher_mac
        self.ciphertext = ciphertext
        self.timestamp = timestamp
        self.request_type = request_type
        self.request_data = request_data
        self.decrypted = decrypted

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = super().to_dict()
        result.update({
            'destinationHash': self.destination_hash,
            'sourceHash': self.source_hash,
            'cipherMac': self.cipher_mac,
            'ciphertext': self.ciphertext,
            'timestamp': self.timestamp,
            'requestType': self.request_type.value,
            'requestTypeName': self.request_type.name
        })
        if self.request_data:
            result['requestData'] = self.request_data
        if self.decrypted:
            result['decrypted'] = json_safe(self.decrypted)
        return result


class TextMessagePayload(BasePayload):
    """Text message payload"""
    def __init__(
        self,
        destination_hash: str,
        source_hash: str,
        cipher_mac: str,
        ciphertext: str,
        ciphertext_length: int,
        decrypted: Optional[Dict[str, Any]] = None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.destination_hash = destination_hash
        self.source_hash = source_hash
        self.cipher_mac = cipher_mac
        self.ciphertext = ciphertext
        self.ciphertext_length = ciphertext_length
        self.decrypted = decrypted

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = super().to_dict()
        result.update({
            'destinationHash': self.destination_hash,
            'sourceHash': self.source_hash,
            'cipherMac': self.cipher_mac,
            'ciphertext': self.ciphertext,
            'ciphertextLength': self.ciphertext_length,
        })
        if self.decrypted:
            result['decrypted'] = json_safe(self.decrypted)
        return result


class AnonRequestPayload(BasePayload):
    """Anonymous request payload"""
    def __init__(
        self,
        destination_hash: str,
        sender_public_key: str,
        cipher_mac: str,
        ciphertext: str,
        ciphertext_length: int,
        decrypted: Optional[Dict[str, Any]] = None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.destination_hash = destination_hash
        self.sender_public_key = sender_public_key
        self.cipher_mac = cipher_mac
        self.ciphertext = ciphertext
        self.ciphertext_length = ciphertext_length
        self.decrypted = decrypted

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = super().to_dict()
        result.update({
            'destinationHash': self.destination_hash,
            'senderPublicKey': self.sender_public_key,
            'cipherMac': self.cipher_mac,
            'ciphertext': self.ciphertext,
            'ciphertextLength': self.ciphertext_length,
        })
        if self.decrypted:
            result['decrypted'] = json_safe(self.decrypted)
        return result


class AckPayload(BasePayload):
    """Acknowledgment payload.

    Firmware v1.13+ sends 6 bytes: checksum(4) + extended attempt(1) + random(1).
    Older firmware sends just the 4-byte checksum.
    """
    def __init__(
        self,
        checksum: str,
        extended_attempt: Optional[int] = None,
        random_byte: Optional[int] = None,
        extra_data: Optional[str] = None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.checksum = checksum
        self.extended_attempt = extended_attempt
        self.random_byte = random_byte
        self.extra_data = extra_data

    def to_dict(self) -> Dict[str, Any]:
        result = super().to_dict()
        result['checksum'] = self.checksum
        if self.extended_attempt is not None:
            result['extendedAttempt'] = self.extended_attempt
        if self.random_byte is not None:
            result['randomByte'] = self.random_byte
        if self.extra_data:
            result['extraData'] = self.extra_data
        return result


class MultipartPayload(BasePayload):
    """Multipart payload: header(1) = remaining(upper 4 bits) | inner_type(lower 4 bits), then inner payload."""
    def __init__(
        self,
        remaining: int,
        inner_type: int,
        inner_payload_hex: str,
        inner_decoded: Optional[BasePayload] = None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.remaining = remaining
        self.inner_type = inner_type
        self.inner_payload_hex = inner_payload_hex
        self.inner_decoded = inner_decoded

    def to_dict(self) -> Dict[str, Any]:
        result = super().to_dict()
        result.update({
            'remaining': self.remaining,
            'innerType': self.inner_type,
            'innerPayload': self.inner_payload_hex,
        })
        if self.inner_decoded is not None and hasattr(self.inner_decoded, 'to_dict'):
            result['innerDecoded'] = self.inner_decoded.to_dict()
        return result


class PathPayload(BasePayload):
    """Path payload"""
    def __init__(
        self,
        path_length: int,
        path_hashes: List[str],
        extra_type: int,
        extra_data: str,
        destination_hash: Optional[str] = None,
        source_hash: Optional[str] = None,
        cipher_mac: Optional[str] = None,
        ciphertext: Optional[str] = None,
        decrypted: Optional[Dict[str, Any]] = None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.path_length = path_length
        self.path_hashes = path_hashes
        self.extra_type = extra_type
        self.extra_data = extra_data
        self.destination_hash = destination_hash
        self.source_hash = source_hash
        self.cipher_mac = cipher_mac
        self.ciphertext = ciphertext
        self.decrypted = decrypted

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = super().to_dict()
        result.update({
            'destinationHash': self.destination_hash,
            'sourceHash': self.source_hash,
            'cipherMac': self.cipher_mac,
            'ciphertext': self.ciphertext,
        })
        if self.decrypted:
            result.update({
                'pathLength': self.path_length,
                'pathHashes': self.path_hashes,
                'extraType': self.extra_type,
                'extraData': self.extra_data,
            })
        if self.decrypted:
            result['decrypted'] = json_safe(self.decrypted)
        return result


class NeighborEntry:
    """Neighbor table entry with SNR data"""
    def __init__(
        self,
        node_id: str,  # 32-byte Ed25519 public key (hex)
        advert_timestamp: int,  # Unix timestamp from advertisement
        heard_timestamp: int,  # Local time when advertisement was received
        snr: float  # SNR in dB (converted from int8_t * 4)
    ):
        self.node_id = node_id
        self.advert_timestamp = advert_timestamp
        self.heard_timestamp = heard_timestamp
        self.snr = snr

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        return {
            'nodeId': self.node_id,
            'advertTimestamp': self.advert_timestamp,
            'heardTimestamp': self.heard_timestamp,
            'snr': self.snr
        }


class ControlPayload(BasePayload):
    """Control packet payload (unencrypted). See payloads.md Control data."""
    def __init__(
        self,
        flags: int,
        sub_type: int,
        data_hex: str,
        parsed: Optional[Dict[str, Any]] = None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.flags = flags
        self.sub_type = sub_type
        self.data_hex = data_hex
        self.parsed = parsed or {}

    def to_dict(self) -> Dict[str, Any]:
        result = super().to_dict()
        result.update({
            'flags': self.flags,
            'subType': self.sub_type,
            'dataHex': self.data_hex,
        })
        if self.parsed:
            result['parsed'] = self.parsed
        return result


class ResponsePayload(BasePayload):
    """Response payload"""
    def __init__(
        self,
        destination_hash: str,
        source_hash: str,
        cipher_mac: str,
        ciphertext: str,
        ciphertext_length: int,
        decrypted: Optional[Dict[str, Any]] = None,
        tag: Optional[int] = None,
        neighbors: Optional[List[NeighborEntry]] = None,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.destination_hash = destination_hash
        self.source_hash = source_hash
        self.cipher_mac = cipher_mac
        self.ciphertext = ciphertext
        self.ciphertext_length = ciphertext_length
        self.decrypted = decrypted
        self.tag = tag  # Response tag (4 bytes, little-endian)
        self.neighbors = neighbors or []  # Neighbor table entries (for GetStats responses)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = super().to_dict()
        result.update({
            'destinationHash': self.destination_hash,
            'sourceHash': self.source_hash,
            'cipherMac': self.cipher_mac,
            'ciphertext': self.ciphertext,
            'ciphertextLength': self.ciphertext_length
        })

        if self.tag is not None:
            result['tag'] = self.tag

        if self.decrypted:
            result['decrypted'] = json_safe(self.decrypted)

        if self.neighbors:
            result['neighbors'] = [neighbor.to_dict() for neighbor in self.neighbors]
            result['neighborCount'] = len(self.neighbors)

        return result


# Union type for all payload types
PayloadData = (
    AdvertPayload | TracePayload | GroupTextPayload | GroupDataPayload | RequestPayload |
    TextMessagePayload | AnonRequestPayload | AckPayload | PathPayload | ResponsePayload |
    ControlPayload
)
