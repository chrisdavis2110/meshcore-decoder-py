"""
Multipart payload decoder.

Firmware (Mesh::createMultiAck / Mesh::onRecvPacket):
  byte 0: upper 4 bits = packets remaining in the sequence, lower 4 bits = inner payload type
  rest:   inner payload (today only PAYLOAD_TYPE_ACK is sent this way)
"""

from typing import Optional, Dict, Any, List
from ...types.payloads import MultipartPayload
from ...types.packet import PayloadSegment
from ...types.enums import PayloadType, PayloadVersion
from ...utils.hex import bytes_to_hex
from ...utils.enum_names import get_payload_type_name
from .ack import AckPayloadDecoder


class MultipartPayloadDecoder:
    @staticmethod
    def decode(
        payload: bytes,
        options: Optional[Dict[str, Any]] = None
    ) -> Optional[MultipartPayload]:
        """Decode a Multipart payload, unwrapping the inner payload where its type is known."""
        if options is None:
            options = {}
        include_segments = options.get('include_segments', False)
        segment_offset = options.get('segment_offset', 0)

        try:
            # Firmware ignores multipart packets with payload_len <= 2
            if len(payload) < 3:
                result = MultipartPayload(
                    payload_type=PayloadType.Multipart,
                    version=PayloadVersion.Version1,
                    is_valid=False,
                    errors=['Multipart payload too short (minimum 3 bytes)'],
                    remaining=0,
                    inner_type=0,
                    inner_payload_hex=bytes_to_hex(payload[1:]) if payload else ''
                )
                if include_segments and payload:
                    result.segments = [PayloadSegment(
                        name='Invalid Multipart Data',
                        description='Multipart payload too short (minimum 3 bytes required)',
                        start_byte=segment_offset,
                        end_byte=segment_offset + len(payload) - 1,
                        value=bytes_to_hex(payload)
                    )]
                return result

            header = payload[0]
            remaining = header >> 4
            inner_type = header & 0x0F
            inner_bytes = payload[1:]
            inner_type_name = get_payload_type_name(PayloadType(inner_type))

            segments: List[PayloadSegment] = []
            if include_segments:
                segments.append(PayloadSegment(
                    name='Multipart Header',
                    description=f'Remaining packets: {remaining} | Inner type: {inner_type_name} (0x{inner_type:x})',
                    start_byte=segment_offset,
                    end_byte=segment_offset,
                    value=f'{header:02X}'
                ))

            inner_decoded = None
            errors: List[str] = []
            if inner_type == PayloadType.Ack.value:
                if len(inner_bytes) < 4:
                    errors.append('Multipart ACK too short (need 4-byte checksum)')
                else:
                    inner_decoded = AckPayloadDecoder.decode(
                        inner_bytes,
                        {'include_segments': include_segments, 'segment_offset': segment_offset + 1}
                    )
                    if include_segments and inner_decoded is not None and getattr(inner_decoded, 'segments', None):
                        segments.extend(inner_decoded.segments)

            if include_segments and inner_decoded is None:
                segments.append(PayloadSegment(
                    name='Inner Payload',
                    description=f'{inner_type_name} payload ({len(inner_bytes)} bytes, not decoded)',
                    start_byte=segment_offset + 1,
                    end_byte=segment_offset + len(payload) - 1,
                    value=bytes_to_hex(inner_bytes)
                ))

            result = MultipartPayload(
                payload_type=PayloadType.Multipart,
                version=PayloadVersion.Version1,
                is_valid=not errors,
                errors=errors or None,
                remaining=remaining,
                inner_type=inner_type,
                inner_payload_hex=bytes_to_hex(inner_bytes),
                inner_decoded=inner_decoded
            )
            if include_segments:
                result.segments = segments
            return result
        except Exception as error:
            return MultipartPayload(
                payload_type=PayloadType.Multipart,
                version=PayloadVersion.Version1,
                is_valid=False,
                errors=[str(error)],
                remaining=0,
                inner_type=0,
                inner_payload_hex=''
            )
