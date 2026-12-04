"""
Packet-related type definitions
"""

from typing import List, Optional, Dict, Any
from .enums import RouteType, PayloadType, PayloadVersion


class DecodedPacket:
    """Main decoded packet structure"""
    def __init__(
        self,
        message_hash: str,
        route_type: RouteType,
        payload_type: PayloadType,
        payload_version: PayloadVersion,
        path_length: int,
        payload: Dict[str, Any],
        total_bytes: int,
        is_valid: bool,
        transport_codes: Optional[List[int]] = None,
        path: Optional[List[str]] = None,
        errors: Optional[List[str]] = None,
        path_byte_length: Optional[int] = None,
        path_hash_size: Optional[int] = None,
        transport_scope_matches: Optional[List[str]] = None,
        packet_hash: Optional[str] = None,
        warnings: Optional[List[str]] = None,
    ):
        # Packet metadata
        self.message_hash = message_hash
        # Firmware-compatible hash (Packet::calculatePacketHash), 8 bytes hex
        self.packet_hash = packet_hash

        # Header information
        self.route_type = route_type
        self.payload_type = payload_type
        self.payload_version = payload_version

        # Transport and routing (path_length = hop count; path_byte_length = total path bytes)
        self.transport_codes = transport_codes
        self.path_length = path_length
        self.path = path
        self.path_byte_length = path_byte_length if path_byte_length is not None else path_length
        self.path_hash_size = path_hash_size  # 1, 2, or 3 bytes per hop

        # When ``DecryptionOptions.transport_scope_names`` was set and the packet
        # carried transport codes: names from that list that verify for this payload.
        self.transport_scope_matches = transport_scope_matches

        # Payload data
        self.payload = payload

        # Metadata
        self.total_bytes = total_bytes
        self.is_valid = is_valid
        self.errors = errors or []
        # Non-fatal oddities (packet decodes, but looks wrong or incomplete)
        self.warnings = warnings or []

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = {
            'messageHash': self.message_hash,
            'routeType': self.route_type.value,
            'payloadType': self.payload_type.value,
            'payloadVersion': self.payload_version.value,
            'pathLength': self.path_length,
            'path': self.path,
            'payload': {
                'raw': self.payload.get('raw', ''),
                'decoded': self.payload.get('decoded')
            },
            'totalBytes': self.total_bytes,
            'isValid': self.is_valid
        }

        if self.packet_hash:
            result['packetHash'] = self.packet_hash
        if self.transport_codes:
            result['transportCodes'] = list(self.transport_codes)
        if self.transport_scope_matches is not None:
            result['transportScopeMatches'] = list(self.transport_scope_matches)
        if getattr(self, 'path_byte_length', None) is not None and self.path_byte_length != self.path_length:
            result['pathByteLength'] = self.path_byte_length
        if getattr(self, 'path_hash_size', None) is not None:
            result['pathHashSize'] = self.path_hash_size

        if self.errors:
            result['errors'] = self.errors
        if self.warnings:
            result['warnings'] = self.warnings

        # Recursively convert decoded payload if it exists
        if self.payload.get('decoded') and hasattr(self.payload['decoded'], 'to_dict'):
            result['payload']['decoded'] = self.payload['decoded'].to_dict()

        return result


class PacketSegment:
    """Segment of packet structure"""
    def __init__(
        self,
        name: str,
        description: str,
        start_byte: int,
        end_byte: int,
        value: str,
        header_breakdown: Optional[Dict[str, Any]] = None
    ):
        self.name = name
        self.description = description
        self.start_byte = start_byte
        self.end_byte = end_byte
        self.value = value
        self.header_breakdown = header_breakdown

    def to_dict(self) -> Dict[str, Any]:
        result = {
            'name': self.name,
            'description': self.description,
            'startByte': self.start_byte,
            'endByte': self.end_byte,
            'value': self.value,
        }
        if self.header_breakdown:
            result['headerBreakdown'] = self.header_breakdown
        return result


class PayloadSegment:
    """Segment of payload structure"""
    def __init__(
        self,
        name: str,
        description: str,
        start_byte: int,
        end_byte: int,
        value: str,
        decrypted_message: Optional[str] = None
    ):
        self.name = name
        self.description = description
        self.start_byte = start_byte
        self.end_byte = end_byte
        self.value = value
        self.decrypted_message = decrypted_message

    def to_dict(self) -> Dict[str, Any]:
        result = {
            'name': self.name,
            'description': self.description,
            'startByte': self.start_byte,
            'endByte': self.end_byte,
            'value': self.value,
        }
        if self.decrypted_message:
            result['decryptedMessage'] = self.decrypted_message
        return result


class HeaderBreakdown:
    """Detailed header breakdown with bit-level fields"""
    def __init__(
        self,
        full_binary: str,
        fields: List[Dict[str, str]]
    ):
        self.full_binary = full_binary
        self.fields = fields


class PacketStructure:
    """Interface for detailed structure analysis"""
    def __init__(
        self,
        segments: List[PacketSegment],
        total_bytes: int,
        raw_hex: str,
        message_hash: str,
        payload: Dict[str, Any]
    ):
        self.segments = segments
        self.total_bytes = total_bytes
        self.raw_hex = raw_hex
        self.message_hash = message_hash
        self.payload = payload

    def to_dict(self) -> Dict[str, Any]:
        payload = dict(self.payload or {})
        payload['segments'] = [seg.to_dict() for seg in payload.get('segments', [])]
        if 'start_byte' in payload:
            payload['startByte'] = payload.pop('start_byte')
        return {
            'segments': [seg.to_dict() for seg in self.segments],
            'totalBytes': self.total_bytes,
            'rawHex': self.raw_hex,
            'messageHash': self.message_hash,
            'payload': payload,
        }
