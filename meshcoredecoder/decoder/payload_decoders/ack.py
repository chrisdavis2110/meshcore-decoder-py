"""
Copyright (c) 2025 Michael Hart: https://github.com/michaelhart/meshcore-decoder
MIT License

Ack payload decoder
"""

from typing import Optional, Dict, Any, List
from ...types.payloads import AckPayload
from ...types.packet import PayloadSegment
from ...types.enums import PayloadType, PayloadVersion
from ...utils.hex import bytes_to_hex


class AckPayloadDecoder:
    @staticmethod
    def decode(
        payload: bytes,
        options: Optional[Dict[str, Any]] = None
    ) -> Optional[AckPayload]:
        """Decode an Ack payload"""
        if options is None:
            options = {}

        try:
            # docs/payloads.md: Ack = checksum(4), CRC of message timestamp, text, and sender pubkey.
            # - checksum (4 bytes) - CRC checksum of message timestamp, text, and sender pubkey

            if len(payload) < 4:
                result = AckPayload(
                    payload_type=PayloadType.Ack,
                    version=PayloadVersion.Version1,
                    is_valid=False,
                    errors=['Ack payload too short (minimum 4 bytes for checksum)'],
                    checksum=''
                )

                if options.get('include_segments'):
                    result.segments = [PayloadSegment(
                        name='Invalid Ack Data',
                        description='Ack payload too short (minimum 4 bytes required for checksum)',
                        start_byte=options.get('segment_offset', 0),
                        end_byte=(options.get('segment_offset', 0) + len(payload) - 1),
                        value=bytes_to_hex(payload)
                    )]

                return result

            segments: List[PayloadSegment] = []
            segment_offset = options.get('segment_offset', 0)

            # Parse checksum (4 bytes as hex)
            checksum = bytes_to_hex(payload[0:4])
            if options.get('include_segments'):
                segments.append(PayloadSegment(
                    name='Checksum',
                    description=f'CRC checksum of message timestamp, text, and sender pubkey: 0x{checksum}',
                    start_byte=segment_offset,
                    end_byte=segment_offset + 3,
                    value=checksum
                ))

            # Firmware v1.13+ (BaseChatMesh): byte 4 = extended attempt number (0 unless attempt > 3),
            # byte 5 = random byte to keep the packet hash unique. Anything beyond is unexpected.
            extended_attempt = payload[4] if len(payload) >= 5 else None
            random_byte = payload[5] if len(payload) >= 6 else None
            extra_data = bytes_to_hex(payload[6:]) if len(payload) > 6 else None

            if options.get('include_segments'):
                if extended_attempt is not None:
                    segments.append(PayloadSegment(
                        name='Extended Attempt',
                        description=f'Attempt number when > 3, else 0: {extended_attempt}',
                        start_byte=segment_offset + 4,
                        end_byte=segment_offset + 4,
                        value=f'{extended_attempt:02X}'
                    ))
                if random_byte is not None:
                    segments.append(PayloadSegment(
                        name='Random',
                        description='Random byte so repeated ACKs get unique packet hashes',
                        start_byte=segment_offset + 5,
                        end_byte=segment_offset + 5,
                        value=f'{random_byte:02X}'
                    ))
                if extra_data:
                    segments.append(PayloadSegment(
                        name='Additional Data',
                        description='Unexpected extra data in Ack payload',
                        start_byte=segment_offset + 6,
                        end_byte=segment_offset + len(payload) - 1,
                        value=extra_data
                    ))

            result = AckPayload(
                payload_type=PayloadType.Ack,
                version=PayloadVersion.Version1,
                is_valid=True,
                checksum=checksum,
                extended_attempt=extended_attempt,
                random_byte=random_byte,
                extra_data=extra_data
            )

            if options.get('include_segments'):
                result.segments = segments

            return result
        except Exception as error:
            return AckPayload(
                payload_type=PayloadType.Ack,
                version=PayloadVersion.Version1,
                is_valid=False,
                errors=[str(error)],
                checksum=''
            )
