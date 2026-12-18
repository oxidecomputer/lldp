// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Oxide Computer Company

use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::v1;

#[derive(
    Clone,
    Debug,
    Hash,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Deserialize,
    JsonSchema,
    Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NetworkAddress {
    //  IPv4 or IPv6
    IpAddr(IpAddr),
    // 802 (includes all 802 media plus Ethernet "canonical format")".
    // This suggests that we need to be prepared for any 802 address, not just
    // MAC addresses.
    Ieee802(Vec<u8>),
}

impl From<v1::system_info::NetworkAddress> for NetworkAddress {
    fn from(old: v1::system_info::NetworkAddress) -> Self {
        match old {
            v1::system_info::NetworkAddress::IpAddr(ip) => {
                NetworkAddress::IpAddr(ip)
            }
            v1::system_info::NetworkAddress::IEEE802(addr) => {
                NetworkAddress::Ieee802(addr)
            }
        }
    }
}

impl From<NetworkAddress> for v1::system_info::NetworkAddress {
    fn from(new: NetworkAddress) -> Self {
        match new {
            NetworkAddress::IpAddr(ip) => {
                v1::system_info::NetworkAddress::IpAddr(ip)
            }
            NetworkAddress::Ieee802(addr) => {
                v1::system_info::NetworkAddress::IEEE802(addr)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema, Serialize)]
pub struct ManagementAddress {
    pub addr: NetworkAddress,
    pub interface_num: v1::system_info::InterfaceNum,
    pub oid: Option<Vec<u8>>,
}

impl From<ManagementAddress> for v1::system_info::ManagementAddress {
    fn from(new: ManagementAddress) -> Self {
        v1::system_info::ManagementAddress {
            addr: v1::system_info::NetworkAddress::from(new.addr),
            interface_num: new.interface_num,
            oid: new.oid,
        }
    }
}

#[derive(
    Clone,
    Debug,
    Hash,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Deserialize,
    JsonSchema,
    Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ChassisId {
    ChassisComponent(String), // RFC 6993
    InterfaceAlias(String),   // RFC 2863
    PortComponent(String),    // RFC 6993
    MacAddress(v1::system_info::MacAddr),
    NetworkAddress(NetworkAddress),
    InterfaceName(String), // RFC 2863
    LocallyAssigned(String),
}

impl From<v1::system_info::ChassisId> for ChassisId {
    fn from(old: v1::system_info::ChassisId) -> Self {
        match old {
            v1::system_info::ChassisId::ChassisComponent(s) => {
                ChassisId::ChassisComponent(s)
            }
            v1::system_info::ChassisId::InterfaceAlias(s) => {
                ChassisId::InterfaceAlias(s)
            }
            v1::system_info::ChassisId::PortComponent(s) => {
                ChassisId::PortComponent(s)
            }
            v1::system_info::ChassisId::MacAddress(mac) => {
                ChassisId::MacAddress(mac)
            }
            v1::system_info::ChassisId::NetworkAddress(addr) => {
                ChassisId::NetworkAddress(NetworkAddress::from(addr))
            }
            v1::system_info::ChassisId::InterfaceName(s) => {
                ChassisId::InterfaceName(s)
            }
            v1::system_info::ChassisId::LocallyAssigned(s) => {
                ChassisId::LocallyAssigned(s)
            }
        }
    }
}

impl From<ChassisId> for v1::system_info::ChassisId {
    fn from(new: ChassisId) -> Self {
        match new {
            ChassisId::ChassisComponent(s) => {
                v1::system_info::ChassisId::ChassisComponent(s)
            }
            ChassisId::InterfaceAlias(s) => {
                v1::system_info::ChassisId::InterfaceAlias(s)
            }
            ChassisId::PortComponent(s) => {
                v1::system_info::ChassisId::PortComponent(s)
            }
            ChassisId::MacAddress(mac) => {
                v1::system_info::ChassisId::MacAddress(mac)
            }
            ChassisId::NetworkAddress(addr) => {
                v1::system_info::ChassisId::NetworkAddress(addr.into())
            }
            ChassisId::InterfaceName(s) => {
                v1::system_info::ChassisId::InterfaceName(s)
            }
            ChassisId::LocallyAssigned(s) => {
                v1::system_info::ChassisId::LocallyAssigned(s)
            }
        }
    }
}

#[derive(
    Clone,
    Debug,
    Hash,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Deserialize,
    JsonSchema,
    Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PortId {
    InterfaceAlias(String), // RFC 2863
    PortComponent(String),  //  RFC 6933
    MacAddress(v1::system_info::MacAddr),
    NetworkAddress(NetworkAddress),
    InterfaceName(String),  // RFC 2863
    AgentCircuitId(String), // RFC 3046
    LocallyAssigned(String),
}

impl From<v1::system_info::PortId> for PortId {
    fn from(old: v1::system_info::PortId) -> Self {
        match old {
            v1::system_info::PortId::InterfaceAlias(s) => {
                PortId::InterfaceAlias(s)
            }
            v1::system_info::PortId::PortComponent(s) => {
                PortId::PortComponent(s)
            }
            v1::system_info::PortId::MacAddress(mac) => PortId::MacAddress(mac),
            v1::system_info::PortId::NetworkAddress(addr) => {
                PortId::NetworkAddress(NetworkAddress::from(addr))
            }
            v1::system_info::PortId::InterfaceName(s) => {
                PortId::InterfaceName(s)
            }
            v1::system_info::PortId::AgentCircuitId(s) => {
                PortId::AgentCircuitId(s)
            }
            v1::system_info::PortId::LocallyAssigned(s) => {
                PortId::LocallyAssigned(s)
            }
        }
    }
}

impl From<PortId> for v1::system_info::PortId {
    fn from(new: PortId) -> Self {
        match new {
            PortId::InterfaceAlias(s) => {
                v1::system_info::PortId::InterfaceAlias(s)
            }
            PortId::PortComponent(s) => {
                v1::system_info::PortId::PortComponent(s)
            }
            PortId::MacAddress(mac) => v1::system_info::PortId::MacAddress(mac),
            PortId::NetworkAddress(addr) => {
                v1::system_info::PortId::NetworkAddress(addr.into())
            }
            PortId::InterfaceName(s) => {
                v1::system_info::PortId::InterfaceName(s)
            }
            PortId::AgentCircuitId(s) => {
                v1::system_info::PortId::AgentCircuitId(s)
            }
            PortId::LocallyAssigned(s) => {
                v1::system_info::PortId::LocallyAssigned(s)
            }
        }
    }
}

/// System Capabilities are defined by table 8-4.  In an LLDPDU a
/// system's available and enabled capabilities are represented by bitmasks,
/// with the value below acting as the index into that bitmask.
#[derive(
    Clone,
    Copy,
    Debug,
    Hash,
    Eq,
    PartialEq,
    PartialOrd,
    Ord,
    Deserialize,
    JsonSchema,
    Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SystemCapabilities {
    Other,
    Repeater,
    MacBridgeComponent,
    AccessPoint,
    Router,
    Telephone,
    Docsis,
    StationOnly,
    CVlanComponent,
    SVlanComponent,
    MacRelayComponent,
}

impl From<v1::system_info::SystemCapabilities> for SystemCapabilities {
    fn from(old: v1::system_info::SystemCapabilities) -> Self {
        match old {
            v1::system_info::SystemCapabilities::Other => {
                SystemCapabilities::Other
            }
            v1::system_info::SystemCapabilities::Repeater => {
                SystemCapabilities::Repeater
            }
            v1::system_info::SystemCapabilities::MacBridgeComponent => {
                SystemCapabilities::MacBridgeComponent
            }
            v1::system_info::SystemCapabilities::AccessPoint => {
                SystemCapabilities::AccessPoint
            }
            v1::system_info::SystemCapabilities::Router => {
                SystemCapabilities::Router
            }
            v1::system_info::SystemCapabilities::Telephone => {
                SystemCapabilities::Telephone
            }
            v1::system_info::SystemCapabilities::Docsis => {
                SystemCapabilities::Docsis
            }
            v1::system_info::SystemCapabilities::StationOnly => {
                SystemCapabilities::StationOnly
            }
            v1::system_info::SystemCapabilities::CVlanComponent => {
                SystemCapabilities::CVlanComponent
            }
            v1::system_info::SystemCapabilities::SVlanComponent => {
                SystemCapabilities::SVlanComponent
            }
            v1::system_info::SystemCapabilities::MacRelayComponent => {
                SystemCapabilities::MacRelayComponent
            }
        }
    }
}

impl From<SystemCapabilities> for v1::system_info::SystemCapabilities {
    fn from(new: SystemCapabilities) -> Self {
        match new {
            SystemCapabilities::Other => {
                v1::system_info::SystemCapabilities::Other
            }
            SystemCapabilities::Repeater => {
                v1::system_info::SystemCapabilities::Repeater
            }
            SystemCapabilities::MacBridgeComponent => {
                v1::system_info::SystemCapabilities::MacBridgeComponent
            }
            SystemCapabilities::AccessPoint => {
                v1::system_info::SystemCapabilities::AccessPoint
            }
            SystemCapabilities::Router => {
                v1::system_info::SystemCapabilities::Router
            }
            SystemCapabilities::Telephone => {
                v1::system_info::SystemCapabilities::Telephone
            }
            SystemCapabilities::Docsis => {
                v1::system_info::SystemCapabilities::Docsis
            }
            SystemCapabilities::StationOnly => {
                v1::system_info::SystemCapabilities::StationOnly
            }
            SystemCapabilities::CVlanComponent => {
                v1::system_info::SystemCapabilities::CVlanComponent
            }
            SystemCapabilities::SVlanComponent => {
                v1::system_info::SystemCapabilities::SVlanComponent
            }
            SystemCapabilities::MacRelayComponent => {
                v1::system_info::SystemCapabilities::MacRelayComponent
            }
        }
    }
}

#[derive(Deserialize, Serialize, JsonSchema)]
pub struct SystemCapabilityPathParams {
    pub capability: SystemCapabilities,
}

impl From<v1::system_info::SystemCapabilityPathParams>
    for SystemCapabilityPathParams
{
    fn from(old: v1::system_info::SystemCapabilityPathParams) -> Self {
        SystemCapabilityPathParams {
            capability: SystemCapabilities::from(old.capability),
        }
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct SystemInfo {
    pub chassis_id: ChassisId,
    pub port_id: PortId,
    pub ttl: u16,
    pub port_description: Option<String>,
    pub system_name: Option<String>,
    pub system_description: Option<String>,
    pub capabilities_available: Vec<SystemCapabilities>,
    pub capabilities_enabled: Vec<SystemCapabilities>,
    pub management_addresses: Vec<ManagementAddress>,
    pub organizationally_specific: Vec<String>,
}

impl From<SystemInfo> for v1::system_info::SystemInfo {
    fn from(new: SystemInfo) -> Self {
        v1::system_info::SystemInfo {
            chassis_id: new.chassis_id.into(),
            port_id: new.port_id.into(),
            ttl: new.ttl,
            port_description: new.port_description,
            system_name: new.system_name,
            system_description: new.system_description,
            capabilities_available: new
                .capabilities_available
                .into_iter()
                .map(v1::system_info::SystemCapabilities::from)
                .collect(),
            capabilities_enabled: new
                .capabilities_enabled
                .into_iter()
                .map(v1::system_info::SystemCapabilities::from)
                .collect(),
            management_addresses: new
                .management_addresses
                .into_iter()
                .map(v1::system_info::ManagementAddress::from)
                .collect(),
            organizationally_specific: new.organizationally_specific,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{
        ChassisId, ManagementAddress, NetworkAddress, PortId,
        SystemCapabilities,
    };
    use crate::v1;

    fn mac() -> v1::system_info::MacAddr {
        v1::system_info::MacAddr::from([1, 2, 3, 4, 5, 6])
    }

    fn wire_key<T: serde::Serialize>(value: &T) -> String {
        let json = serde_json::to_value(value).expect("serialized value");
        let object = json.as_object().expect("externally tagged enum");
        assert_eq!(object.len(), 1, "exactly one tag key in {json}");
        object.keys().next().expect("one key").clone()
    }

    #[test]
    fn management_address_converts_to_v1() {
        let new = ManagementAddress {
            addr: NetworkAddress::Ieee802(vec![1, 2, 3, 4, 5, 6]),
            interface_num: v1::system_info::InterfaceNum::PortNumber(2),
            oid: Some(vec![7, 8]),
        };
        assert_eq!(
            v1::system_info::ManagementAddress::from(new),
            v1::system_info::ManagementAddress {
                addr: v1::system_info::NetworkAddress::IEEE802(vec![
                    1, 2, 3, 4, 5, 6
                ]),
                interface_num: v1::system_info::InterfaceNum::PortNumber(2),
                oid: Some(vec![7, 8]),
            },
        );
    }

    #[test]
    fn network_address_conversions_preserve_variant() {
        let all = [
            (
                v1::system_info::NetworkAddress::IpAddr(IpAddr::V4(
                    Ipv4Addr::LOCALHOST,
                )),
                serde_json::json!({ "ip_addr": "127.0.0.1" }),
            ),
            (
                v1::system_info::NetworkAddress::IEEE802(vec![1, 2]),
                serde_json::json!({ "ieee802": [1, 2] }),
            ),
        ];
        for (old, expected) in all {
            let new = NetworkAddress::from(old.clone());
            assert_eq!(
                serde_json::to_value(&new).expect("serialized NetworkAddress"),
                expected,
            );
            assert_eq!(v1::system_info::NetworkAddress::from(new), old);
        }
    }

    #[test]
    fn system_capabilities_conversions_preserve_variant() {
        let all = [
            v1::system_info::SystemCapabilities::Other,
            v1::system_info::SystemCapabilities::Repeater,
            v1::system_info::SystemCapabilities::MacBridgeComponent,
            v1::system_info::SystemCapabilities::AccessPoint,
            v1::system_info::SystemCapabilities::Router,
            v1::system_info::SystemCapabilities::Telephone,
            v1::system_info::SystemCapabilities::Docsis,
            v1::system_info::SystemCapabilities::StationOnly,
            v1::system_info::SystemCapabilities::CVlanComponent,
            v1::system_info::SystemCapabilities::SVlanComponent,
            v1::system_info::SystemCapabilities::MacRelayComponent,
        ];
        for old in all {
            let new = SystemCapabilities::from(old);
            assert_eq!(format!("{new:?}"), format!("{old:?}"));
            assert_eq!(v1::system_info::SystemCapabilities::from(new), old);
        }
    }

    #[test]
    fn chassis_id_conversions_preserve_variant() {
        let all = [
            (
                v1::system_info::ChassisId::ChassisComponent("a".to_string()),
                "chassis_component",
            ),
            (
                v1::system_info::ChassisId::InterfaceAlias("b".to_string()),
                "interface_alias",
            ),
            (
                v1::system_info::ChassisId::PortComponent("c".to_string()),
                "port_component",
            ),
            (v1::system_info::ChassisId::MacAddress(mac()), "mac_address"),
            (
                v1::system_info::ChassisId::NetworkAddress(
                    v1::system_info::NetworkAddress::IEEE802(vec![1, 2, 3]),
                ),
                "network_address",
            ),
            (
                v1::system_info::ChassisId::InterfaceName("d".to_string()),
                "interface_name",
            ),
            (
                v1::system_info::ChassisId::LocallyAssigned("e".to_string()),
                "locally_assigned",
            ),
        ];
        for (old, expected_key) in all {
            let new = ChassisId::from(old.clone());
            assert_eq!(wire_key(&new), expected_key);
            assert_eq!(v1::system_info::ChassisId::from(new), old);
        }
    }

    #[test]
    fn port_id_conversions_preserve_variant() {
        let all = [
            (
                v1::system_info::PortId::InterfaceAlias("a".to_string()),
                "interface_alias",
            ),
            (
                v1::system_info::PortId::PortComponent("b".to_string()),
                "port_component",
            ),
            (v1::system_info::PortId::MacAddress(mac()), "mac_address"),
            (
                v1::system_info::PortId::NetworkAddress(
                    v1::system_info::NetworkAddress::IpAddr(IpAddr::V4(
                        Ipv4Addr::LOCALHOST,
                    )),
                ),
                "network_address",
            ),
            (
                v1::system_info::PortId::InterfaceName("c".to_string()),
                "interface_name",
            ),
            (
                v1::system_info::PortId::AgentCircuitId("d".to_string()),
                "agent_circuit_id",
            ),
            (
                v1::system_info::PortId::LocallyAssigned("e".to_string()),
                "locally_assigned",
            ),
        ];
        for (old, expected_key) in all {
            let new = PortId::from(old.clone());
            assert_eq!(wire_key(&new), expected_key);
            assert_eq!(v1::system_info::PortId::from(new), old);
        }
    }
}
