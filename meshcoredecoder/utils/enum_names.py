"""
Copyright (c) 2025 Michael Hart: https://github.com/michaelhart/meshcore-decoder
MIT License

Utility functions to get human-readable names for enum values
"""

from ..types.enums import RouteType, PayloadType, PayloadVersion, DeviceRole, RequestType


def get_route_type_name(route_type: RouteType) -> str:
    """Get human-readable name for RouteType enum value"""
    try:
        return route_type.name
    except ValueError:
        return f"Unknown ({route_type})"


def get_payload_type_name(payload_type: PayloadType) -> str:
    """Get human-readable name for PayloadType enum value"""
    try:
        return payload_type.name
    except ValueError:
        return f"Unknown ({payload_type})"


def get_payload_version_name(version: PayloadVersion) -> str:
    """Get human-readable name for PayloadVersion enum value"""
    mapping = {
        PayloadVersion.Version1: 'Version 1',
        PayloadVersion.Version2: 'Version 2',
        PayloadVersion.Version3: 'Version 3',
        PayloadVersion.Version4: 'Version 4',
    }
    return mapping.get(version, f"Unknown ({version})")


def get_device_role_name(role: DeviceRole) -> str:
    """Get human-readable name for DeviceRole enum value"""
    mapping = {
        DeviceRole.NoRole: 'None',
        DeviceRole.ChatNode: 'Chat Node',
        DeviceRole.Repeater: 'Repeater',
        DeviceRole.RoomServer: 'Room Server',
        DeviceRole.Sensor: 'Sensor',
    }
    if role in mapping:
        return mapping[role]
    value = role.value if isinstance(role, DeviceRole) else role
    return f"Unknown ({value})"


def get_request_type_name(request_type: RequestType) -> str:
    """Get human-readable name for RequestType enum value"""
    mapping = {
        RequestType.GetStats: 'Get Stats',
        RequestType.Keepalive: 'Keepalive (deprecated)',
        RequestType.GetTelemetryData: 'Get Telemetry Data',
        RequestType.GetMinMaxAvgData: 'Get Min/Max/Avg Data',
        RequestType.GetAccessList: 'Get Access List',
        RequestType.GetNeighbours: 'Get Neighbors',
        RequestType.GetOwnerInfo: 'Get Owner Info',
        RequestType.SubscribeTelemetry: 'Subscribe to Telemetry Push',
        RequestType.UnsubscribeTelemetry: 'Unsubscribe from Telemetry Push',
    }
    return mapping.get(request_type, f"Unknown (0x{request_type.value:02x})")


# GRP_DATA data-type allocations, from MeshCore docs/number_allocations.md.
# (first, last, app name) — inclusive ranges.
_GROUP_DATA_TYPE_RANGES = [
    (0x0000, 0x00FF, 'Reserved (internal)'),
    (0x0100, 0x0100, 'MeshCore Open'),
    (0x0110, 0x011F, 'Ripple'),
    (0x0120, 0x0120, 'MCO Advanced'),
    (0x0130, 0x013F, 'StreamSensor'),
    (0x0140, 0x0140, 'Nelos'),
    (0x0150, 0x0150, 'Road Events'),
    (0x0160, 0x0160, 'Knit'),
    (0x0170, 0x0170, 'MeshTrax'),
    (0xFF00, 0xFFFF, 'Testing/dev'),
]


def get_group_data_type_name(data_type: int) -> str:
    """Name of the app a GRP_DATA data_type is allocated to, or 'Unallocated'."""
    for first, last, name in _GROUP_DATA_TYPE_RANGES:
        if first <= data_type <= last:
            return name
    return 'Unallocated'
