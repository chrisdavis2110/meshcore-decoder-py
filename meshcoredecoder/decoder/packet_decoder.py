"""
Copyright (c) 2025 Michael Hart: https://github.com/michaelhart/meshcore-decoder
MIT License

Main packet decoder - orchestrates all payload decoders.
Packet layout: docs/packet_format.md. Payload formats: docs/payloads.md.
"""

import hashlib
from typing import Optional, Dict, Any, List, Tuple
from ..types.packet import DecodedPacket, PacketStructure, PacketSegment, PayloadSegment, HeaderBreakdown
from ..types.enums import RouteType, PayloadType, PayloadVersion
from ..utils.hex import hex_to_bytes, byte_to_hex, bytes_to_hex, number_to_hex
from ..utils.enum_names import get_route_type_name, get_payload_type_name
from ..types.crypto import DecryptionOptions, ValidationResult, CryptoKeyStore
from ..crypto.key_manager import MeshCoreKeyStore
from ..transport_scope import match_transport_scopes

from .payload_decoders.ack import AckPayloadDecoder
from .payload_decoders.trace import TracePayloadDecoder
from .payload_decoders.path import PathPayloadDecoder
from .payload_decoders.advert import AdvertPayloadDecoder
from .payload_decoders.group_text import GroupTextPayloadDecoder
from .payload_decoders.group_data import GroupDataPayloadDecoder
from .payload_decoders.request import RequestPayloadDecoder
from .payload_decoders.response import ResponsePayloadDecoder
from .payload_decoders.anon_request import AnonRequestPayloadDecoder
from .payload_decoders.text_message import TextMessagePayloadDecoder
from .payload_decoders.control import ControlPayloadDecoder
from .payload_decoders.multipart import MultipartPayloadDecoder


class MeshCorePacketDecoder:
    """Main packet decoder for MeshCore packets"""

    # Payload decoders that take (payload_bytes, options). TRACE also needs the packet path.
    # Reserved types (0x0C-0x0E) and RAW_CUSTOM have no decoder: raw bytes only.
    _PAYLOAD_DECODERS = {
        PayloadType.Advert: AdvertPayloadDecoder,
        PayloadType.GroupText: GroupTextPayloadDecoder,
        PayloadType.GroupData: GroupDataPayloadDecoder,
        PayloadType.Request: RequestPayloadDecoder,
        PayloadType.Response: ResponsePayloadDecoder,
        PayloadType.AnonRequest: AnonRequestPayloadDecoder,
        PayloadType.Ack: AckPayloadDecoder,
        PayloadType.Path: PathPayloadDecoder,
        PayloadType.TextMessage: TextMessagePayloadDecoder,
        PayloadType.Control: ControlPayloadDecoder,
        PayloadType.Multipart: MultipartPayloadDecoder,
    }

    @staticmethod
    def decode(hex_data: str, options: Optional[DecryptionOptions] = None) -> DecodedPacket:
        """Decode a raw packet from hex string"""
        result = MeshCorePacketDecoder._parse_internal(hex_data, False, options)
        return result['packet']

    @staticmethod
    def decode_with_verification(hex_data: str, options: Optional[DecryptionOptions] = None) -> DecodedPacket:
        """Decode a raw packet from hex string with signature verification for advertisements"""
        result = MeshCorePacketDecoder._parse_internal_with_verification(hex_data, False, options)
        return result['packet']

    @staticmethod
    def analyze_structure(hex_data: str, options: Optional[DecryptionOptions] = None) -> PacketStructure:
        """Analyze packet structure for detailed breakdown"""
        result = MeshCorePacketDecoder._parse_internal(hex_data, True, options)
        return result['structure']

    @staticmethod
    def analyze_structure_with_verification(hex_data: str, options: Optional[DecryptionOptions] = None) -> PacketStructure:
        """Analyze packet structure with signature verification for advertisements"""
        result = MeshCorePacketDecoder._parse_internal_with_verification(hex_data, True, options)
        return result['structure']

    @staticmethod
    def _parse_internal(hex_data: str, include_structure: bool, options: Optional[DecryptionOptions]) -> Dict[str, Any]:
        """Internal unified parsing method"""
        try:
            bytes_data = hex_to_bytes(hex_data)
        except ValueError as error:
            return MeshCorePacketDecoder._error_result(hex_data, 0, str(error))

        if len(bytes_data) < 2:
            return MeshCorePacketDecoder._error_result(
                hex_data, len(bytes_data), 'Packet too short (minimum 2 bytes required)'
            )

        segments: List[PacketSegment] = []
        try:
            offset = 0

            # Parse header
            header = bytes_data[0]
            route_type = RouteType(header & 0x03)
            payload_type = PayloadType((header >> 2) & 0x0F)
            payload_version = PayloadVersion((header >> 6) & 0x03)

            if include_structure:
                segments.append(PacketSegment(
                    name='Header',
                    description='Header byte breakdown',
                    start_byte=0,
                    end_byte=0,
                    value=f'0x{header:02x}',
                    header_breakdown={
                        'full_binary': f'{header:08b}',
                        'fields': [
                            {
                                'bits': '0-1',
                                'field': 'Route Type',
                                'value': get_route_type_name(route_type),
                                'binary': f'{header & 0x03:02b}'
                            },
                            {
                                'bits': '2-5',
                                'field': 'Payload Type',
                                'value': get_payload_type_name(payload_type),
                                'binary': f'{(header >> 2) & 0x0F:04b}'
                            },
                            {
                                'bits': '6-7',
                                'field': 'Version',
                                'value': str(payload_version.value),
                                'binary': f'{(header >> 6) & 0x03:02b}'
                            }
                        ]
                    }
                ))
            offset = 1

            # Handle transport codes
            transport_codes: Optional[Tuple[int, int]] = None
            if route_type in (RouteType.TransportFlood, RouteType.TransportDirect):
                if len(bytes_data) < offset + 4:
                    raise ValueError('Packet too short for transport codes')
                code1 = bytes_data[offset] | (bytes_data[offset + 1] << 8)
                code2 = bytes_data[offset + 2] | (bytes_data[offset + 3] << 8)
                transport_codes = (code1, code2)

                if include_structure:
                    transport_code_1 = bytes_data[offset] | (bytes_data[offset + 1] << 8)
                    transport_code_2 = bytes_data[offset + 2] | (bytes_data[offset + 3] << 8)
                    segments.append(PacketSegment(
                        name='Transport Codes',
                        description='2× uint16: transport_code_1 (region scope), transport_code_2 (reserved). See packet_format.md.',
                        start_byte=offset,
                        end_byte=offset + 3,
                        value=f'0x{transport_code_1:04x} 0x{transport_code_2:04x}'
                    ))
                offset += 4

            # Parse path (multi-byte path encoding per meshcore-decoder PR #8 / Packet.h)
            # Bits 7:6 = hash size selector: (path_len_byte >> 6) + 1 = 1, 2, or 3 bytes per hop
            # Bits 5:0 = hop count (0-63). path_byte_length = hop_count * hash_size
            if len(bytes_data) < offset + 1:
                raise ValueError('Packet too short for path length')
            path_length_byte = bytes_data[offset]
            path_hash_size, path_hop_count, path_byte_length = MeshCorePacketDecoder._decode_path_len_byte(path_length_byte)

            # Same rules as firmware Packet::readFrom / Packet::isValidPathLen
            path_error = MeshCorePacketDecoder._path_len_error(path_hash_size, path_byte_length)
            if path_error:
                raise ValueError(path_error)

            if include_structure:
                hash_desc = f' × {path_hash_size}-byte hashes' if path_hash_size > 1 else ''
                if path_hop_count == 0:
                    path_length_description = f'No path data{hash_desc}' if path_hash_size > 1 else 'No path data'
                elif route_type in (RouteType.Direct, RouteType.TransportDirect):
                    path_length_description = f'{path_hop_count} hop(s){hash_desc} of routing instructions (decreases as packet travels)'
                elif route_type in (RouteType.Flood, RouteType.TransportFlood):
                    path_length_description = f'{path_hop_count} hop(s){hash_desc} showing route taken (increases as packet floods)'
                else:
                    path_length_description = f'Path: {path_hop_count} hop(s){hash_desc}'

                segments.append(PacketSegment(
                    name='Path Length',
                    description=path_length_description,
                    start_byte=offset,
                    end_byte=offset,
                    value=f'0x{path_length_byte:02x}'
                ))
            offset += 1

            if len(bytes_data) < offset + path_byte_length:
                raise ValueError('Packet too short for path data')
            if len(bytes_data) <= offset + path_byte_length:
                raise ValueError('No payload data found')

            # Convert path data to list of hex strings (one per hop, hash_size bytes each)
            path: Optional[List[str]] = None
            if path_hop_count > 0 and path_byte_length > 0:
                path = []
                for i in range(path_hop_count):
                    hop_start = offset + i * path_hash_size
                    hop_bytes = bytes_data[hop_start:hop_start + path_hash_size]
                    path.append(bytes_to_hex(hop_bytes))

            if include_structure and path_byte_length > 0:
                if payload_type == PayloadType.Trace:
                    # TRACE packets: path holds SNR values (single-byte entries)
                    snr_values = []
                    for i in range(path_byte_length):
                        snr_raw = bytes_data[offset + i]
                        snr_signed = snr_raw - 256 if snr_raw > 127 else snr_raw
                        snr_db = snr_signed / 4.0
                        snr_values.append(f'{snr_db:.2f}dB (0x{snr_raw:02x})')
                    segments.append(PacketSegment(
                        name='Path SNR Data',
                        description=f'SNR values collected during trace: {", ".join(snr_values)}',
                        start_byte=offset,
                        end_byte=offset + path_byte_length - 1,
                        value=bytes_to_hex(bytes_data[offset:offset + path_byte_length])
                    ))
                else:
                    path_description = f'Routing path ({path_hash_size}-byte hash per hop)' if path_hash_size > 1 else 'Routing path information'
                    if route_type in (RouteType.Direct, RouteType.TransportDirect):
                        path_description = f'Routing instructions ({path_hash_size}-byte hashes stripped at each hop)'
                    elif route_type in (RouteType.Flood, RouteType.TransportFlood):
                        path_description = f'Historical route taken ({path_hash_size}-byte hashes per hop)'

                    segments.append(PacketSegment(
                        name='Path Data',
                        description=path_description,
                        start_byte=offset,
                        end_byte=offset + path_byte_length - 1,
                        value=bytes_to_hex(bytes_data[offset:offset + path_byte_length])
                    ))
            offset += path_byte_length

            # Extract payload
            payload_bytes = bytes_data[offset:]
            payload_hex = bytes_to_hex(payload_bytes)

            if include_structure and len(bytes_data) > offset:
                segments.append(PacketSegment(
                    name='Payload',
                    description=f'{get_payload_type_name(payload_type)} payload data',
                    start_byte=offset,
                    end_byte=len(bytes_data) - 1,
                    value=bytes_to_hex(bytes_data[offset:])
                ))

            # Decode payload based on type. One per-call options dict: the caller's
            # DecryptionOptions object is passed through untouched (never mutated).
            decoded_payload = None
            payload_segments: List[PayloadSegment] = []
            decoder_options: Dict[str, Any] = {
                'include_segments': include_structure,
                'segment_offset': 0,
                'decryption_options': options,
            }

            if payload_type == PayloadType.Trace:
                decoded_payload = TracePayloadDecoder.decode(payload_bytes, path, decoder_options)
            else:
                decoder = MeshCorePacketDecoder._PAYLOAD_DECODERS.get(payload_type)
                if decoder is not None:
                    decoded_payload = decoder.decode(payload_bytes, decoder_options)

            if payload_type == PayloadType.Advert and decoded_payload is not None:
                decoded_payload.hash_mode = path_hash_size

            if decoded_payload is not None and getattr(decoded_payload, 'segments', None):
                payload_segments.extend(decoded_payload.segments)

            # If no segments were generated and we need structure, show basic payload info
            if include_structure and len(payload_segments) == 0 and len(bytes_data) > offset:
                payload_segments.append(PayloadSegment(
                    name=f'{get_payload_type_name(payload_type)} Payload',
                    description=f'Raw {get_payload_type_name(payload_type)} payload data ({len(payload_bytes)} bytes)',
                    start_byte=0,
                    end_byte=len(payload_bytes) - 1,
                    value=bytes_to_hex(payload_bytes)
                ))

            # Calculate message hash (use same path_byte_length we used for decoding)
            message_hash = MeshCorePacketDecoder._calculate_message_hash(
                bytes_data, route_type, payload_type, payload_version, path_byte_length_override=path_byte_length
            )
            packet_hash = MeshCorePacketDecoder.calculate_packet_hash(
                payload_type, path_length_byte, payload_bytes
            )

            transport_scope_matches = None
            if (
                options
                and options.transport_scope_names
                and transport_codes is not None
            ):
                transport_scope_matches = match_transport_scopes(
                    transport_codes[0],
                    payload_type.value,
                    payload_bytes,
                    options.transport_scope_names,
                )

            warnings = MeshCorePacketDecoder._sanity_warnings(route_type, payload_type)

            packet = DecodedPacket(
                message_hash=message_hash,
                route_type=route_type,
                payload_type=payload_type,
                payload_version=payload_version,
                transport_codes=transport_codes,
                path_length=path_hop_count,
                path=path,
                payload={'raw': payload_hex, 'decoded': decoded_payload},
                total_bytes=len(bytes_data),
                is_valid=True,
                path_byte_length=path_byte_length,
                path_hash_size=path_hash_size if path_hash_size != 1 else None,
                transport_scope_matches=transport_scope_matches,
                packet_hash=packet_hash,
                warnings=warnings,
            )

            structure = PacketStructure(
                segments=segments,
                total_bytes=len(bytes_data),
                raw_hex=bytes_to_hex(bytes_data),
                message_hash=message_hash,
                payload={
                    'segments': payload_segments,
                    'hex': payload_hex,
                    'start_byte': offset,
                    'type': get_payload_type_name(payload_type)
                }
            )

            return {'packet': packet, 'structure': structure}

        except Exception as error:
            return MeshCorePacketDecoder._error_result(hex_data, len(bytes_data), str(error))

    @staticmethod
    def _error_result(hex_data: str, total_bytes: int, error: str) -> Dict[str, Any]:
        """Packet + structure pair for input that could not be decoded."""
        error_packet = DecodedPacket(
            message_hash='',
            route_type=RouteType.Flood,
            payload_type=PayloadType.RawCustom,
            payload_version=PayloadVersion.Version1,
            path_length=0,
            path=None,
            payload={'raw': '', 'decoded': None},
            total_bytes=total_bytes,
            is_valid=False,
            errors=[error]
        )
        error_structure = PacketStructure(
            segments=[],
            total_bytes=total_bytes,
            raw_hex=hex_data.upper(),
            message_hash='',
            payload={
                'segments': [],
                'hex': '',
                'start_byte': 0,
                'type': 'Unknown'
            }
        )
        return {'packet': error_packet, 'structure': error_structure}

    @staticmethod
    def _parse_internal_with_verification(hex_data: str, include_structure: bool, options: Optional[DecryptionOptions]) -> Dict[str, Any]:
        """Internal unified parsing method with signature verification for advertisements"""
        # First do the regular parsing
        result = MeshCorePacketDecoder._parse_internal(hex_data, include_structure, options)

        # If it's an advertisement, verify the signature
        if result['packet'].payload_type == PayloadType.Advert and result['packet'].payload['decoded']:
            try:
                advert_payload = result['packet'].payload['decoded']
                bytes_data = hex_to_bytes(hex_data)

                # Calculate payload start offset (use same path_length as decoded packet, which may use fallback)
                offset = 1  # Skip header

                # Skip transport codes if present
                route_type = result['packet'].route_type
                if route_type in (RouteType.TransportFlood, RouteType.TransportDirect):
                    offset += 4

                # Skip path data: use the packet's path_byte_length (total path bytes after path_len byte)
                path_byte_length = getattr(result['packet'], 'path_byte_length', result['packet'].path_length) or 0
                offset += 1 + path_byte_length

                # Get the payload bytes
                payload_bytes = bytes_data[offset:]

                # Decode with verification
                verified_advert = AdvertPayloadDecoder.decode_with_verification(
                    payload_bytes,
                    {'include_segments': include_structure, 'segment_offset': 0}
                )

                if verified_advert:
                    verified_advert.hash_mode = getattr(advert_payload, 'hash_mode', None)
                    # Update the payload with verification results
                    result['packet'].payload['decoded'] = verified_advert
                    # Do not mark the whole packet invalid when only the advert signature fails;
                    # packet stays valid so decoded advert and signature_valid/errors are visible.

                    # Update structure segments if needed
                    if include_structure and hasattr(verified_advert, 'segments') and verified_advert.segments:
                        result['structure'].payload['segments'] = verified_advert.segments
            except Exception as error:
                # Library code: record the failure on the advert instead of printing
                advert_payload = result['packet'].payload['decoded']
                advert_payload.signature_valid = False
                advert_payload.signature_error = str(error)
                advert_payload.errors = list(advert_payload.errors or []) + [
                    f'Signature verification failed: {error}'
                ]

        return result

    @staticmethod
    def validate(hex_data: str) -> ValidationResult:
        """Validate packet format without full decoding"""
        errors: List[str] = []
        try:
            bytes_data = hex_to_bytes(hex_data)
        except ValueError as error:
            return ValidationResult(is_valid=False, errors=[str(error)])

        if len(bytes_data) < 2:
            errors.append('Packet too short (minimum 2 bytes required)')
            return ValidationResult(is_valid=False, errors=errors)

        try:
            offset = 1  # Skip header

            # Check transport codes
            header = bytes_data[0]
            route_type = RouteType(header & 0x03)
            if route_type in (RouteType.TransportFlood, RouteType.TransportDirect):
                if len(bytes_data) < offset + 4:
                    errors.append('Packet too short for transport codes')
                    return ValidationResult(is_valid=False, errors=errors)
                offset += 4

            # Check path (multi-byte encoding)
            if len(bytes_data) < offset + 1:
                errors.append('Packet too short for path length')
            else:
                path_len_byte = bytes_data[offset]
                offset += 1
                hash_size, hop_count, byte_length = MeshCorePacketDecoder._decode_path_len_byte(path_len_byte)
                path_error = MeshCorePacketDecoder._path_len_error(hash_size, byte_length)
                if path_error:
                    errors.append(path_error)
                if len(bytes_data) < offset + byte_length:
                    errors.append('Packet too short for path data')
                offset += byte_length

            # Check if we have payload data
            if offset >= len(bytes_data):
                errors.append('No payload data found')

        except Exception as error:
            errors.append(str(error))

        return ValidationResult(is_valid=len(errors) == 0, errors=errors if errors else None)

    @staticmethod
    def _decode_path_len_byte(path_len_byte: int) -> tuple:
        """
        Decode path length byte per meshcore-decoder PR #8 / Packet.h.
        Bits 7:6 = hash size selector: (path_len_byte >> 6) + 1 = 1, 2, or 3 bytes per hop.
        Bits 5:0 = hop count (0-63).
        Returns (hash_size, hop_count, byte_length). hash_size 4 = reserved.
        """
        hash_size = (path_len_byte >> 6) + 1  # 1, 2, or 3; 4 if bits 7:6 = 11 (reserved)
        hop_count = path_len_byte & 63
        byte_length = hop_count * hash_size
        return (hash_size, hop_count, byte_length)

    MAX_PATH_SIZE = 64  # firmware MAX_PATH_SIZE

    @staticmethod
    def _sanity_warnings(route_type: RouteType, payload_type: PayloadType) -> List[str]:
        """Warnings for packets that parse but that firmware never sends this way."""
        warnings: List[str] = []
        if payload_type == PayloadType.Trace and route_type in (RouteType.Flood, RouteType.TransportFlood):
            # Mesh::onRecvPacket only handles TRACE when direct-routed; it is never flooded.
            warnings.append(
                'TRACE packet on a flood route: firmware only sends TRACE direct-routed. '
                'Is this a complete packet (header + path length + path + payload), '
                'not just a payload?'
            )
        return warnings

    @staticmethod
    def _path_len_error(hash_size: int, byte_length: int) -> Optional[str]:
        """Error message if the path length byte is invalid (firmware Packet::isValidPathLen), else None."""
        if hash_size == 4:
            return 'Invalid path length byte: reserved hash size (bits 7:6 = 11)'
        if byte_length > MeshCorePacketDecoder.MAX_PATH_SIZE:
            return (
                f'Invalid path length byte: {byte_length} path bytes exceeds '
                f'maximum of {MeshCorePacketDecoder.MAX_PATH_SIZE}'
            )
        return None

    @staticmethod
    def calculate_packet_hash(payload_type: PayloadType, path_len_byte: int, payload: bytes) -> str:
        """
        Firmware-compatible packet hash (Packet::calculatePacketHash): first 8 bytes of
        SHA256(payload_type [+ path_len byte for TRACE] + payload), as uppercase hex.
        This is what repeaters use for duplicate detection.
        """
        sha = hashlib.sha256()
        sha.update(bytes([payload_type.value]))
        if payload_type == PayloadType.Trace:
            sha.update(bytes([path_len_byte]))
        sha.update(payload)
        return sha.digest()[:8].hex().upper()

    @staticmethod
    def _calculate_message_hash(
        bytes_data: bytes,
        route_type: RouteType,
        payload_type: PayloadType,
        payload_version: PayloadVersion,
        path_byte_length_override: Optional[int] = None,
    ) -> str:
        """Calculate message hash for a packet"""
        def skip_path(off: int) -> int:
            if path_byte_length_override is not None:
                return off + 1 + path_byte_length_override
            if len(bytes_data) <= off:
                return off
            _, _, path_byte_len = MeshCorePacketDecoder._decode_path_len_byte(bytes_data[off])
            return off + 1 + path_byte_len

        # For TRACE packets, use the trace tag as hash
        if payload_type == PayloadType.Trace and len(bytes_data) >= 13:
            offset = 1
            if route_type in (RouteType.TransportFlood, RouteType.TransportDirect):
                offset += 4
            offset = skip_path(offset)

            # Extract trace tag
            if len(bytes_data) >= offset + 4:
                trace_tag = (bytes_data[offset] |
                           (bytes_data[offset + 1] << 8) |
                           (bytes_data[offset + 2] << 16) |
                           (bytes_data[offset + 3] << 24))
                return number_to_hex(trace_tag, 8)

        # For other packets, create hash from constant parts
        constant_header = (payload_type.value << 2) | (payload_version.value << 6)
        offset = 1
        if route_type in (RouteType.TransportFlood, RouteType.TransportDirect):
            offset += 4
        offset = skip_path(offset)

        payload_data = bytes_data[offset:]
        hash_input = [constant_header] + list(payload_data)

        # Generate hash
        hash_value = 0
        for byte in hash_input:
            hash_value = ((hash_value << 5) - hash_value + byte) & 0xffffffff

        return number_to_hex(hash_value, 8)

    @staticmethod
    def create_key_store(initial_keys: Optional[Dict[str, Any]] = None) -> CryptoKeyStore:
        """Create a key store for decryption"""
        return MeshCoreKeyStore(initial_keys)

    @staticmethod
    def decode_to_json(hex_data: str, options: Optional[DecryptionOptions] = None) -> str:
        """
        Decode packet and return as JSON string

        Returns:
            JSON string representation of the decoded packet
        """
        import json
        packet = MeshCorePacketDecoder.decode(hex_data, options)
        return json.dumps(packet.to_dict(), indent=2)
