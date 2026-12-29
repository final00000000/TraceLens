//! Schema-aware parsing for the supported Kernel-Network and TCPIP events.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ferrisetw::{
    EventRecord,
    parser::{Parser, Pointer},
    schema_locator::SchemaLocator,
};
use tracelens_network::{
    NetworkDirection, NetworkEndpoint, NetworkEvent, NetworkEventKind, NetworkProtocol,
    NetworkProvider, NetworkTuple, ProcessAttribution, TimeoutKind,
};

use crate::{KERNEL_NETWORK_PROVIDER, TCPIP_PROVIDER};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointOrder {
    LocalSource,
    LocalDestination,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EventShape {
    kind: NetworkEventKind,
    protocol: Option<NetworkProtocol>,
    direction: NetworkDirection,
    endpoint_order: EndpointOrder,
}

/// Errors while decoding a supported Windows network-provider event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkEventParseError {
    message: String,
}

impl NetworkEventParseError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for NetworkEventParseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for NetworkEventParseError {}

/// Decode the supported Kernel-Network v0 and TCPIP event/version pairs.
///
/// Other providers, IDs, and versions return `Ok(None)`. Absent schema fields remain absent.
/// A present field that cannot be decoded returns an error so the collector can count it.
pub fn parse_network_event(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
) -> Result<Option<NetworkEvent>, NetworkEventParseError> {
    match record.provider_id().to_u128() {
        KERNEL_NETWORK_PROVIDER => parse_kernel_network_event(record, schema_locator),
        TCPIP_PROVIDER => parse_tcpip_event(record, schema_locator),
        _ => Ok(None),
    }
}

fn parse_kernel_network_event(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
) -> Result<Option<NetworkEvent>, NetworkEventParseError> {
    let Some(shape) = kernel_network_shape(record.event_id(), record.version()) else {
        if kernel_network_event_id_supported(record.event_id()) {
            return Err(unsupported_version_error("Kernel-Network", record));
        }
        return Ok(None);
    };
    let schema = event_schema(record, schema_locator, "Kernel-Network")?;
    let fields = field_names(&schema, record, "Kernel-Network")?;
    let parser = Parser::create(record, &schema);

    let mut event = new_event(
        NetworkProvider::kernel_network(),
        record,
        shape,
        "Kernel-Network event has not been correlated with a process lifetime",
    )?;
    event.process_id = optional_u32(&parser, &fields, "PID")
        .map_err(|error| field_error("Kernel-Network", record, "PID", error))?;
    event.bytes = optional_u64(&parser, &fields, "size")
        .map_err(|error| field_error("Kernel-Network", record, "size", error))?;
    event.connection_source_key = optional_u64(&parser, &fields, "connid")
        .map_err(|error| field_error("Kernel-Network", record, "connid", error))?;
    event.status = optional_u16(&parser, &fields, "FailureCode")
        .map_err(|error| field_error("Kernel-Network", record, "FailureCode", error))?
        .map(u32::from);

    if event.kind == NetworkEventKind::ConnectFailed {
        event.protocol = optional_u16(&parser, &fields, "Proto")
            .map_err(|error| field_error("Kernel-Network", record, "Proto", error))?
            .and_then(protocol_from_ip_protocol_number);
    }

    let source = optional_ip(&parser, &fields, "saddr")
        .map_err(|error| field_error("Kernel-Network", record, "saddr", error))?;
    let destination = optional_ip(&parser, &fields, "daddr")
        .map_err(|error| field_error("Kernel-Network", record, "daddr", error))?;
    let source_port = optional_u16(&parser, &fields, "sport")
        .map_err(|error| field_error("Kernel-Network", record, "sport", error))?;
    let destination_port = optional_u16(&parser, &fields, "dport")
        .map_err(|error| field_error("Kernel-Network", record, "dport", error))?;
    event.tuple = match (source, destination, source_port, destination_port) {
        (Some(source), Some(destination), Some(source_port), Some(destination_port)) => {
            match shape.endpoint_order {
                EndpointOrder::LocalSource => Some(NetworkTuple {
                    local: NetworkEndpoint {
                        address: source,
                        port: source_port,
                    },
                    remote: NetworkEndpoint {
                        address: destination,
                        port: destination_port,
                    },
                    protocol: shape.protocol.unwrap_or(NetworkProtocol::Tcp),
                }),
                EndpointOrder::LocalDestination => Some(NetworkTuple {
                    local: NetworkEndpoint {
                        address: destination,
                        port: destination_port,
                    },
                    remote: NetworkEndpoint {
                        address: source,
                        port: source_port,
                    },
                    protocol: shape.protocol.unwrap_or(NetworkProtocol::Tcp),
                }),
                EndpointOrder::Unknown => None,
            }
        }
        _ => None,
    };
    Ok(Some(event))
}

fn parse_tcpip_event(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
) -> Result<Option<NetworkEvent>, NetworkEventParseError> {
    let Some(shape) = tcpip_shape(record.event_id(), record.version()) else {
        if tcpip_event_id_supported(record.event_id()) {
            return Err(unsupported_version_error("TCPIP", record));
        }
        return Ok(None);
    };
    let schema = event_schema(record, schema_locator, "TCPIP")?;
    let fields = field_names(&schema, record, "TCPIP")?;
    let parser = Parser::create(record, &schema);
    let mut event = new_event(
        NetworkProvider::tcpip(),
        record,
        shape,
        "TCPIP event has not been correlated with a process lifetime",
    )?;

    event.process_id = optional_u32(&parser, &fields, "ProcessId")
        .map_err(|error| field_error("TCPIP", record, "ProcessId", error))?;
    event.process_start_key = optional_u64(&parser, &fields, "ProcessStartKey")
        .map_err(|error| field_error("TCPIP", record, "ProcessStartKey", error))?;
    event.connection_source_key = optional_pointer(&parser, &fields, "Tcb")
        .map_err(|error| field_error("TCPIP", record, "Tcb", error))?;
    event.connection_state = optional_u32(&parser, &fields, "NewState")
        .map_err(|error| field_error("TCPIP", record, "NewState", error))?;
    event.status = optional_u32(&parser, &fields, "Status")
        .map_err(|error| field_error("TCPIP", record, "Status", error))?;
    event.reported_retransmission_count = optional_u32(&parser, &fields, "RexmitCount")
        .map_err(|error| field_error("TCPIP", record, "RexmitCount", error))?
        .map(u64::from);
    event.timeout_kind = tcpip_timeout_kind(record.event_id(), record.version());

    let local = optional_socket_address(&parser, &fields, "LocalAddress")
        .map_err(|error| field_error("TCPIP", record, "LocalAddress", error))?;
    let remote = optional_socket_address(&parser, &fields, "RemoteAddress")
        .map_err(|error| field_error("TCPIP", record, "RemoteAddress", error))?;
    event.tuple = local.zip(remote).map(|(local, remote)| NetworkTuple {
        local,
        remote,
        protocol: shape.protocol.unwrap_or(NetworkProtocol::Tcp),
    });

    Ok(Some(event))
}

fn kernel_network_shape(event_id: u16, version: u8) -> Option<EventShape> {
    if version != 0 {
        return None;
    }
    let shape = match event_id {
        10 | 26 | 42 | 58 => EventShape {
            kind: NetworkEventKind::Transmit,
            protocol: Some(if matches!(event_id, 42 | 58) {
                NetworkProtocol::Udp
            } else {
                NetworkProtocol::Tcp
            }),
            direction: NetworkDirection::Transmit,
            endpoint_order: EndpointOrder::LocalSource,
        },
        11 | 27 | 43 | 59 => EventShape {
            kind: NetworkEventKind::Receive,
            protocol: Some(if matches!(event_id, 43 | 59) {
                NetworkProtocol::Udp
            } else {
                NetworkProtocol::Tcp
            }),
            direction: NetworkDirection::Receive,
            endpoint_order: EndpointOrder::LocalDestination,
        },
        12 | 28 => EventShape {
            kind: NetworkEventKind::Attempt,
            protocol: Some(NetworkProtocol::Tcp),
            direction: NetworkDirection::Unknown,
            endpoint_order: EndpointOrder::LocalSource,
        },
        13 | 29 => EventShape {
            kind: NetworkEventKind::Closed,
            protocol: Some(NetworkProtocol::Tcp),
            direction: NetworkDirection::Unknown,
            endpoint_order: EndpointOrder::Unknown,
        },
        14 | 30 => EventShape {
            kind: NetworkEventKind::Retransmit,
            protocol: Some(NetworkProtocol::Tcp),
            direction: NetworkDirection::Transmit,
            endpoint_order: EndpointOrder::LocalSource,
        },
        15 | 31 => EventShape {
            kind: NetworkEventKind::Established,
            protocol: Some(NetworkProtocol::Tcp),
            direction: NetworkDirection::Unknown,
            endpoint_order: EndpointOrder::LocalDestination,
        },
        16 | 32 => EventShape {
            kind: NetworkEventKind::Reconnect,
            protocol: Some(NetworkProtocol::Tcp),
            direction: NetworkDirection::Unknown,
            endpoint_order: EndpointOrder::LocalSource,
        },
        // These events report protocol-copy activity and do not establish byte direction.
        18 | 34 => EventShape {
            kind: NetworkEventKind::Other,
            protocol: Some(NetworkProtocol::Tcp),
            direction: NetworkDirection::Unknown,
            endpoint_order: EndpointOrder::Unknown,
        },
        17 | 49 => EventShape {
            kind: NetworkEventKind::ConnectFailed,
            protocol: None,
            direction: NetworkDirection::Unknown,
            endpoint_order: EndpointOrder::Unknown,
        },
        _ => return None,
    };
    Some(shape)
}

fn kernel_network_event_id_supported(event_id: u16) -> bool {
    matches!(
        event_id,
        10 | 11
            | 12
            | 13
            | 14
            | 15
            | 16
            | 17
            | 18
            | 26
            | 27
            | 28
            | 29
            | 30
            | 31
            | 32
            | 34
            | 42
            | 43
            | 49
            | 58
            | 59
    )
}

fn tcpip_shape(event_id: u16, version: u8) -> Option<EventShape> {
    let kind = match (event_id, version) {
        (1033, 0 | 1) => NetworkEventKind::Established,
        (1034, 0 | 1) | (1045, 0 | 1) | (1183, 0) => NetworkEventKind::ConnectFailed,
        (1043, 0..=2) => NetworkEventKind::Closed,
        (1046..=1048, 0 | 1) => NetworkEventKind::Timeout,
        (1184, 0) => NetworkEventKind::Reset,
        (1186 | 1187, 0) => NetworkEventKind::Retransmit,
        _ => return None,
    };
    Some(EventShape {
        kind,
        protocol: Some(NetworkProtocol::Tcp),
        direction: NetworkDirection::Unknown,
        endpoint_order: EndpointOrder::LocalSource,
    })
}

fn tcpip_event_id_supported(event_id: u16) -> bool {
    matches!(
        event_id,
        1033 | 1034 | 1043 | 1045..=1048 | 1183 | 1184 | 1186 | 1187
    )
}

fn unsupported_version_error(provider: &str, record: &EventRecord) -> NetworkEventParseError {
    NetworkEventParseError::new(format!(
        "unsupported {provider} event {} version {}",
        record.event_id(),
        record.version()
    ))
}

fn tcpip_timeout_kind(event_id: u16, version: u8) -> Option<TimeoutKind> {
    match (event_id, version) {
        (1045, 0 | 1) => Some(TimeoutKind::ConnectRequest),
        (1046, 0 | 1) => Some(TimeoutKind::Retransmission),
        (1047, 0 | 1) => Some(TimeoutKind::KeepAlive),
        (1048, 0 | 1) => Some(TimeoutKind::Disconnect),
        _ => None,
    }
}

fn new_event(
    provider: NetworkProvider,
    record: &EventRecord,
    shape: EventShape,
    unknown_attribution_reason: &'static str,
) -> Result<NetworkEvent, NetworkEventParseError> {
    let timestamp = filetime_to_system_time(record.raw_timestamp()).ok_or_else(|| {
        NetworkEventParseError::new(format!(
            "provider {} event {} version {} has invalid FILETIME timestamp {}",
            provider.name,
            record.event_id(),
            record.version(),
            record.raw_timestamp()
        ))
    })?;
    let mut event = NetworkEvent::new(provider, timestamp, shape.kind);
    event.provider_event_id = record.event_id();
    event.provider_event_version = record.version();
    event.protocol = shape.protocol;
    event.direction = shape.direction;
    event.process_attribution = ProcessAttribution::unknown(unknown_attribution_reason);
    Ok(event)
}

fn event_schema(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    provider: &str,
) -> Result<std::sync::Arc<ferrisetw::schema::Schema>, NetworkEventParseError> {
    schema_locator.event_schema(record).map_err(|error| {
        NetworkEventParseError::new(format!(
            "could not resolve {provider} event {} version {} schema: {error}",
            record.event_id(),
            record.version()
        ))
    })
}

fn field_names(
    schema: &ferrisetw::schema::Schema,
    record: &EventRecord,
    provider: &str,
) -> Result<Vec<String>, NetworkEventParseError> {
    schema
        .property_metadata()
        .map_err(|error| {
            NetworkEventParseError::new(format!(
                "could not inspect {provider} event {} version {} fields: {error}",
                record.event_id(),
                record.version()
            ))
        })
        .map(|properties| {
            properties
                .map(|property| property.name().to_owned())
                .collect()
        })
}

fn field_error(
    provider: &str,
    record: &EventRecord,
    field: &str,
    error: String,
) -> NetworkEventParseError {
    NetworkEventParseError::new(format!(
        "{provider} event {} version {} field {field}: {error}",
        record.event_id(),
        record.version()
    ))
}

fn has_field(fields: &[String], name: &str) -> bool {
    fields.iter().any(|field| field == name)
}

fn optional_u16(
    parser: &Parser<'_, '_>,
    fields: &[String],
    name: &str,
) -> Result<Option<u16>, String> {
    if !has_field(fields, name) {
        return Ok(None);
    }
    parser
        .try_parse::<u16>(name)
        .map(Some)
        .map_err(|error| format!("could not parse as u16: {error}"))
}

fn optional_u32(
    parser: &Parser<'_, '_>,
    fields: &[String],
    name: &str,
) -> Result<Option<u32>, String> {
    if !has_field(fields, name) {
        return Ok(None);
    }
    parser
        .try_parse::<u32>(name)
        .map(Some)
        .map_err(|error| format!("could not parse as u32: {error}"))
}

fn optional_u64(
    parser: &Parser<'_, '_>,
    fields: &[String],
    name: &str,
) -> Result<Option<u64>, String> {
    if !has_field(fields, name) {
        return Ok(None);
    }
    parser
        .try_parse::<u64>(name)
        .map(Some)
        .or_else(|_| {
            parser
                .try_parse::<u32>(name)
                .map(|value| Some(u64::from(value)))
        })
        .map_err(|error| format!("could not parse as an unsigned integer: {error}"))
}

fn optional_pointer(
    parser: &Parser<'_, '_>,
    fields: &[String],
    name: &str,
) -> Result<Option<u64>, String> {
    if !has_field(fields, name) {
        return Ok(None);
    }
    parser
        .try_parse::<Pointer>(name)
        .map(|value| Some(*value as u64))
        .map_err(|error| format!("could not parse as a pointer-sized connection key: {error}"))
}

fn optional_ip(
    parser: &Parser<'_, '_>,
    fields: &[String],
    name: &str,
) -> Result<Option<IpAddr>, String> {
    if !has_field(fields, name) {
        return Ok(None);
    }
    parser
        .try_parse::<IpAddr>(name)
        .map(Some)
        .map_err(|error| format!("could not parse as an IPv4/IPv6 address: {error}"))
}

fn optional_socket_address(
    parser: &Parser<'_, '_>,
    fields: &[String],
    name: &str,
) -> Result<Option<NetworkEndpoint>, String> {
    if !has_field(fields, name) {
        return Ok(None);
    }
    let bytes = parser
        .try_parse::<Vec<u8>>(name)
        .map_err(|error| format!("could not read SocketAddress bytes: {error}"))?;
    decode_socket_address(&bytes)
}

fn decode_socket_address(bytes: &[u8]) -> Result<Option<NetworkEndpoint>, String> {
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() < 4 {
        return Err(format!(
            "SocketAddress requires a family and port, got {} bytes",
            bytes.len()
        ));
    }
    let family = u16::from_le_bytes([bytes[0], bytes[1]]);
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let address = match family {
        2 => {
            if bytes.len() < 16 {
                return Err(format!(
                    "IPv4 SocketAddress requires 16 bytes, got {}",
                    bytes.len()
                ));
            }
            let address = bytes
                .get(4..8)
                .ok_or_else(|| "IPv4 SocketAddress has no address bytes".to_owned())?;
            IpAddr::V4(Ipv4Addr::new(
                address[0], address[1], address[2], address[3],
            ))
        }
        23 => {
            if bytes.len() < 28 {
                return Err(format!(
                    "IPv6 SocketAddress requires 28 bytes, got {}",
                    bytes.len()
                ));
            }
            let address = bytes
                .get(8..24)
                .ok_or_else(|| "IPv6 SocketAddress has no address bytes".to_owned())?;
            let address: [u8; 16] = address
                .try_into()
                .map_err(|_| "IPv6 SocketAddress has an invalid address width".to_owned())?;
            IpAddr::V6(Ipv6Addr::from(address))
        }
        other => return Err(format!("unsupported SocketAddress family {other}")),
    };
    Ok(Some(NetworkEndpoint { address, port }))
}

fn protocol_from_ip_protocol_number(number: u16) -> Option<NetworkProtocol> {
    match number {
        6 => Some(NetworkProtocol::Tcp),
        17 => Some(NetworkProtocol::Udp),
        value => u8::try_from(value).ok().map(NetworkProtocol::Other),
    }
}

const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

fn filetime_to_system_time(raw: i64) -> Option<SystemTime> {
    let ticks = u64::try_from(raw).ok()?;
    let unix_ticks = ticks.checked_sub(FILETIME_UNIX_EPOCH_TICKS)?;
    let nanos = unix_ticks.checked_mul(100)?;
    UNIX_EPOCH.checked_add(Duration::from_nanos(nanos))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, UNIX_EPOCH};
    use tracelens_network::{NetworkDirection, NetworkEventKind, NetworkProtocol, TimeoutKind};

    use super::{
        EndpointOrder, decode_socket_address, filetime_to_system_time, kernel_network_shape,
        protocol_from_ip_protocol_number, tcpip_shape, tcpip_timeout_kind,
    };

    #[test]
    fn maps_only_verified_kernel_network_v0_events() {
        assert_eq!(
            kernel_network_shape(10, 0).unwrap().kind,
            NetworkEventKind::Transmit
        );
        assert_eq!(
            kernel_network_shape(11, 0).unwrap().kind,
            NetworkEventKind::Receive
        );
        assert_eq!(
            kernel_network_shape(12, 0).unwrap().kind,
            NetworkEventKind::Attempt
        );
        assert_eq!(
            kernel_network_shape(13, 0).unwrap().kind,
            NetworkEventKind::Closed
        );
        assert_eq!(
            kernel_network_shape(14, 0).unwrap().kind,
            NetworkEventKind::Retransmit
        );
        assert_eq!(
            kernel_network_shape(15, 0).unwrap().kind,
            NetworkEventKind::Established
        );
        assert_eq!(
            kernel_network_shape(16, 0).unwrap().kind,
            NetworkEventKind::Reconnect
        );
        assert_eq!(
            kernel_network_shape(17, 0).unwrap().kind,
            NetworkEventKind::ConnectFailed
        );
        assert_eq!(
            kernel_network_shape(18, 0).unwrap().kind,
            NetworkEventKind::Other
        );
        assert_eq!(
            kernel_network_shape(26, 0).unwrap().protocol,
            Some(NetworkProtocol::Tcp)
        );
        assert_eq!(
            kernel_network_shape(42, 0).unwrap().protocol,
            Some(NetworkProtocol::Udp)
        );
        assert_eq!(kernel_network_shape(49, 0).unwrap().protocol, None);
        assert_eq!(
            kernel_network_shape(58, 0).unwrap().direction,
            NetworkDirection::Transmit
        );
        assert!(kernel_network_shape(99, 0).is_none());
        assert!(kernel_network_shape(10, 1).is_none());
    }

    #[test]
    fn maps_tcpip_only_for_schema_verified_versions() {
        for version in [0, 1] {
            assert_eq!(
                tcpip_shape(1033, version).unwrap().kind,
                NetworkEventKind::Established
            );
            assert_eq!(
                tcpip_shape(1034, version).unwrap().kind,
                NetworkEventKind::ConnectFailed
            );
            assert_eq!(
                tcpip_shape(1045, version).unwrap().kind,
                NetworkEventKind::ConnectFailed
            );
            assert_eq!(
                tcpip_shape(1046, version).unwrap().kind,
                NetworkEventKind::Timeout
            );
            assert_eq!(
                tcpip_shape(1047, version).unwrap().kind,
                NetworkEventKind::Timeout
            );
            assert_eq!(
                tcpip_shape(1048, version).unwrap().kind,
                NetworkEventKind::Timeout
            );
        }
        for version in [0, 1, 2] {
            assert_eq!(
                tcpip_shape(1043, version).unwrap().kind,
                NetworkEventKind::Closed
            );
        }
        assert_eq!(
            tcpip_shape(1183, 0).unwrap().kind,
            NetworkEventKind::ConnectFailed
        );
        assert_eq!(tcpip_shape(1184, 0).unwrap().kind, NetworkEventKind::Reset);
        assert_eq!(
            tcpip_shape(1186, 0).unwrap().kind,
            NetworkEventKind::Retransmit
        );
        assert_eq!(
            tcpip_shape(1187, 0).unwrap().kind,
            NetworkEventKind::Retransmit
        );
        assert!(tcpip_shape(1033, 2).is_none());
        assert!(tcpip_shape(1184, 1).is_none());
        assert_eq!(
            tcpip_timeout_kind(1045, 0),
            Some(TimeoutKind::ConnectRequest)
        );
        assert_eq!(
            tcpip_timeout_kind(1046, 1),
            Some(TimeoutKind::Retransmission)
        );
        assert_eq!(tcpip_timeout_kind(1047, 0), Some(TimeoutKind::KeepAlive));
        assert_eq!(tcpip_timeout_kind(1048, 1), Some(TimeoutKind::Disconnect));
        assert_eq!(tcpip_timeout_kind(1033, 1), None);
    }

    #[test]
    fn endpoint_order_is_only_used_for_known_kernel_network_directions() {
        assert_eq!(
            kernel_network_shape(10, 0).unwrap().endpoint_order,
            EndpointOrder::LocalSource
        );
        assert_eq!(
            kernel_network_shape(11, 0).unwrap().endpoint_order,
            EndpointOrder::LocalDestination
        );
        assert_eq!(
            kernel_network_shape(13, 0).unwrap().endpoint_order,
            EndpointOrder::Unknown
        );
    }

    #[test]
    fn decodes_tcpip_ipv4_socket_address_and_network_order_port() {
        let mut bytes = vec![0_u8; 16];
        bytes[0..2].copy_from_slice(&2_u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&443_u16.to_be_bytes());
        bytes[4..8].copy_from_slice(&[192, 0, 2, 7]);
        let endpoint = decode_socket_address(&bytes).unwrap().unwrap();
        assert_eq!(endpoint.address, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
        assert_eq!(endpoint.port, 443);
    }

    #[test]
    fn decodes_tcpip_ipv6_socket_address_and_preserves_address_bytes() {
        let mut bytes = vec![0_u8; 28];
        bytes[0..2].copy_from_slice(&23_u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&5353_u16.to_be_bytes());
        bytes[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        let endpoint = decode_socket_address(&bytes).unwrap().unwrap();
        assert_eq!(endpoint.address, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(endpoint.port, 5353);
    }

    #[test]
    fn malformed_tcpip_socket_address_is_rejected_and_empty_is_absent() {
        assert_eq!(decode_socket_address(&[]).unwrap(), None);
        assert!(decode_socket_address(&[2, 0, 1]).is_err());
        assert!(decode_socket_address(&[3, 0, 0, 80, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn protocol_failure_codes_preserve_supported_and_unknown_protocols() {
        assert_eq!(
            protocol_from_ip_protocol_number(6),
            Some(NetworkProtocol::Tcp)
        );
        assert_eq!(
            protocol_from_ip_protocol_number(17),
            Some(NetworkProtocol::Udp)
        );
        assert_eq!(
            protocol_from_ip_protocol_number(1),
            Some(NetworkProtocol::Other(1))
        );
        assert_eq!(protocol_from_ip_protocol_number(256), None);
    }

    #[test]
    fn converts_filetime_ticks_to_unix_time() {
        assert_eq!(
            filetime_to_system_time(116_444_736_000_000_000),
            Some(UNIX_EPOCH)
        );
        assert_eq!(
            filetime_to_system_time(116_444_736_000_100_000)
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap(),
            Duration::from_millis(10)
        );
        assert!(filetime_to_system_time(0).is_none());
    }
}
