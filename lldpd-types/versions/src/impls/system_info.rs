// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Oxide Computer Company

use std::fmt;

use protocol::types::Lldpdu;

use crate::latest::system_info::{
    ChassisId, InterfaceNum, MacAddr, ManagementAddress, NetworkAddress,
    PortId, SystemCapabilities, SystemInfo,
};

impl From<[u8; 6]> for MacAddr {
    fn from(a: [u8; 6]) -> Self {
        MacAddr { a }
    }
}

impl From<MacAddr> for [u8; 6] {
    fn from(mac: MacAddr) -> [u8; 6] {
        mac.a
    }
}

impl From<protocol::macaddr::MacAddr> for MacAddr {
    fn from(old: protocol::macaddr::MacAddr) -> Self {
        MacAddr::from(<[u8; 6]>::from(old))
    }
}

impl From<MacAddr> for protocol::macaddr::MacAddr {
    fn from(new: MacAddr) -> Self {
        protocol::macaddr::MacAddr::from(new.a)
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        protocol::macaddr::MacAddr::from(*self).fmt(f)
    }
}

impl From<protocol::types::InterfaceNum> for InterfaceNum {
    fn from(old: protocol::types::InterfaceNum) -> Self {
        match old {
            protocol::types::InterfaceNum::Unknown(n) => {
                InterfaceNum::Unknown(n)
            }
            protocol::types::InterfaceNum::IfIndex(n) => {
                InterfaceNum::IfIndex(n)
            }
            protocol::types::InterfaceNum::PortNumber(n) => {
                InterfaceNum::PortNumber(n)
            }
        }
    }
}

impl From<InterfaceNum> for protocol::types::InterfaceNum {
    fn from(new: InterfaceNum) -> Self {
        match new {
            InterfaceNum::Unknown(n) => {
                protocol::types::InterfaceNum::Unknown(n)
            }
            InterfaceNum::IfIndex(n) => {
                protocol::types::InterfaceNum::IfIndex(n)
            }
            InterfaceNum::PortNumber(n) => {
                protocol::types::InterfaceNum::PortNumber(n)
            }
        }
    }
}

impl fmt::Display for InterfaceNum {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        protocol::types::InterfaceNum::from(self.clone()).fmt(f)
    }
}

impl From<protocol::types::NetworkAddress> for NetworkAddress {
    fn from(old: protocol::types::NetworkAddress) -> Self {
        match old {
            protocol::types::NetworkAddress::IpAddr(ip) => {
                NetworkAddress::IpAddr(ip)
            }
            protocol::types::NetworkAddress::IEEE802(addr) => {
                NetworkAddress::Ieee802(addr)
            }
        }
    }
}

impl From<NetworkAddress> for protocol::types::NetworkAddress {
    fn from(new: NetworkAddress) -> Self {
        match new {
            NetworkAddress::IpAddr(ip) => {
                protocol::types::NetworkAddress::IpAddr(ip)
            }
            NetworkAddress::Ieee802(addr) => {
                protocol::types::NetworkAddress::IEEE802(addr)
            }
        }
    }
}

impl From<protocol::types::ManagementAddress> for ManagementAddress {
    fn from(old: protocol::types::ManagementAddress) -> Self {
        ManagementAddress {
            addr: NetworkAddress::from(old.addr),
            interface_num: InterfaceNum::from(old.interface_num),
            oid: old.oid,
        }
    }
}

impl From<ManagementAddress> for protocol::types::ManagementAddress {
    fn from(new: ManagementAddress) -> Self {
        protocol::types::ManagementAddress {
            addr: protocol::types::NetworkAddress::from(new.addr),
            interface_num: protocol::types::InterfaceNum::from(
                new.interface_num,
            ),
            oid: new.oid,
        }
    }
}

impl From<protocol::types::ChassisId> for ChassisId {
    fn from(old: protocol::types::ChassisId) -> Self {
        match old {
            protocol::types::ChassisId::ChassisComponent(s) => {
                ChassisId::ChassisComponent(s)
            }
            protocol::types::ChassisId::InterfaceAlias(s) => {
                ChassisId::InterfaceAlias(s)
            }
            protocol::types::ChassisId::PortComponent(s) => {
                ChassisId::PortComponent(s)
            }
            protocol::types::ChassisId::MacAddress(mac) => {
                ChassisId::MacAddress(mac.into())
            }
            protocol::types::ChassisId::NetworkAddress(addr) => {
                ChassisId::NetworkAddress(NetworkAddress::from(addr))
            }
            protocol::types::ChassisId::InterfaceName(s) => {
                ChassisId::InterfaceName(s)
            }
            protocol::types::ChassisId::LocallyAssigned(s) => {
                ChassisId::LocallyAssigned(s)
            }
        }
    }
}

impl From<ChassisId> for protocol::types::ChassisId {
    fn from(new: ChassisId) -> Self {
        match new {
            ChassisId::ChassisComponent(s) => {
                protocol::types::ChassisId::ChassisComponent(s)
            }
            ChassisId::InterfaceAlias(s) => {
                protocol::types::ChassisId::InterfaceAlias(s)
            }
            ChassisId::PortComponent(s) => {
                protocol::types::ChassisId::PortComponent(s)
            }
            ChassisId::MacAddress(mac) => {
                protocol::types::ChassisId::MacAddress(mac.into())
            }
            ChassisId::NetworkAddress(addr) => {
                protocol::types::ChassisId::NetworkAddress(addr.into())
            }
            ChassisId::InterfaceName(s) => {
                protocol::types::ChassisId::InterfaceName(s)
            }
            ChassisId::LocallyAssigned(s) => {
                protocol::types::ChassisId::LocallyAssigned(s)
            }
        }
    }
}

impl From<protocol::types::PortId> for PortId {
    fn from(old: protocol::types::PortId) -> Self {
        match old {
            protocol::types::PortId::InterfaceAlias(s) => {
                PortId::InterfaceAlias(s)
            }
            protocol::types::PortId::PortComponent(s) => {
                PortId::PortComponent(s)
            }
            protocol::types::PortId::MacAddress(mac) => {
                PortId::MacAddress(mac.into())
            }
            protocol::types::PortId::NetworkAddress(addr) => {
                PortId::NetworkAddress(NetworkAddress::from(addr))
            }
            protocol::types::PortId::InterfaceName(s) => {
                PortId::InterfaceName(s)
            }
            protocol::types::PortId::AgentCircuitId(s) => {
                PortId::AgentCircuitId(s)
            }
            protocol::types::PortId::LocallyAssigned(s) => {
                PortId::LocallyAssigned(s)
            }
        }
    }
}

impl From<PortId> for protocol::types::PortId {
    fn from(new: PortId) -> Self {
        match new {
            PortId::InterfaceAlias(s) => {
                protocol::types::PortId::InterfaceAlias(s)
            }
            PortId::PortComponent(s) => {
                protocol::types::PortId::PortComponent(s)
            }
            PortId::MacAddress(mac) => {
                protocol::types::PortId::MacAddress(mac.into())
            }
            PortId::NetworkAddress(addr) => {
                protocol::types::PortId::NetworkAddress(addr.into())
            }
            PortId::InterfaceName(s) => {
                protocol::types::PortId::InterfaceName(s)
            }
            PortId::AgentCircuitId(s) => {
                protocol::types::PortId::AgentCircuitId(s)
            }
            PortId::LocallyAssigned(s) => {
                protocol::types::PortId::LocallyAssigned(s)
            }
        }
    }
}

impl From<protocol::types::SystemCapabilities> for SystemCapabilities {
    fn from(old: protocol::types::SystemCapabilities) -> Self {
        match old {
            protocol::types::SystemCapabilities::Other => {
                SystemCapabilities::Other
            }
            protocol::types::SystemCapabilities::Repeater => {
                SystemCapabilities::Repeater
            }
            protocol::types::SystemCapabilities::MacBridgeComponent => {
                SystemCapabilities::MacBridgeComponent
            }
            protocol::types::SystemCapabilities::AccessPoint => {
                SystemCapabilities::AccessPoint
            }
            protocol::types::SystemCapabilities::Router => {
                SystemCapabilities::Router
            }
            protocol::types::SystemCapabilities::Telephone => {
                SystemCapabilities::Telephone
            }
            protocol::types::SystemCapabilities::Docsis => {
                SystemCapabilities::Docsis
            }
            protocol::types::SystemCapabilities::StationOnly => {
                SystemCapabilities::StationOnly
            }
            protocol::types::SystemCapabilities::CVlanComponent => {
                SystemCapabilities::CVlanComponent
            }
            protocol::types::SystemCapabilities::SVlanComponent => {
                SystemCapabilities::SVlanComponent
            }
            protocol::types::SystemCapabilities::MacRelayComponent => {
                SystemCapabilities::MacRelayComponent
            }
        }
    }
}

impl From<SystemCapabilities> for protocol::types::SystemCapabilities {
    fn from(new: SystemCapabilities) -> Self {
        match new {
            SystemCapabilities::Other => {
                protocol::types::SystemCapabilities::Other
            }
            SystemCapabilities::Repeater => {
                protocol::types::SystemCapabilities::Repeater
            }
            SystemCapabilities::MacBridgeComponent => {
                protocol::types::SystemCapabilities::MacBridgeComponent
            }
            SystemCapabilities::AccessPoint => {
                protocol::types::SystemCapabilities::AccessPoint
            }
            SystemCapabilities::Router => {
                protocol::types::SystemCapabilities::Router
            }
            SystemCapabilities::Telephone => {
                protocol::types::SystemCapabilities::Telephone
            }
            SystemCapabilities::Docsis => {
                protocol::types::SystemCapabilities::Docsis
            }
            SystemCapabilities::StationOnly => {
                protocol::types::SystemCapabilities::StationOnly
            }
            SystemCapabilities::CVlanComponent => {
                protocol::types::SystemCapabilities::CVlanComponent
            }
            SystemCapabilities::SVlanComponent => {
                protocol::types::SystemCapabilities::SVlanComponent
            }
            SystemCapabilities::MacRelayComponent => {
                protocol::types::SystemCapabilities::MacRelayComponent
            }
        }
    }
}

impl fmt::Display for ChassisId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        protocol::types::ChassisId::from(self.clone()).fmt(f)
    }
}

impl fmt::Display for NetworkAddress {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        protocol::types::NetworkAddress::from(self.clone()).fmt(f)
    }
}

impl fmt::Display for ManagementAddress {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        protocol::types::ManagementAddress::from(self.clone()).fmt(f)
    }
}

impl fmt::Display for PortId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        protocol::types::PortId::from(self.clone()).fmt(f)
    }
}

impl fmt::Display for SystemInfo {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "Chassis ID: {}", self.chassis_id)?;
        writeln!(f, "Port ID: {}", self.port_id)?;
        writeln!(f, "Time To Live: {} seconds", self.ttl)?;
        if let Some(pd) = &self.port_description {
            writeln!(f, "Port description: {pd}")?;
        }
        if let Some(sn) = &self.system_name {
            writeln!(f, "System name: {sn}")?;
        }
        if let Some(sd) = &self.system_description {
            writeln!(f, "System description: {sd}")?;
        }
        for ma in &self.management_addresses {
            writeln!(f, "Management address: {ma}")?;
        }
        for os in &self.organizationally_specific {
            writeln!(f, "Organizationally Specific: {os}")?;
        }
        Ok(())
    }
}

impl From<&Lldpdu> for SystemInfo {
    fn from(lldpdu: &Lldpdu) -> SystemInfo {
        let (capabilities_available, capabilities_enabled) =
            match &lldpdu.system_capabilities {
                Some((a, e)) => (
                    a.iter().copied().map(SystemCapabilities::from).collect(),
                    e.iter().copied().map(SystemCapabilities::from).collect(),
                ),
                None => (Vec::new(), Vec::new()),
            };

        SystemInfo {
            chassis_id: lldpdu.chassis_id.clone().into(),
            port_id: lldpdu.port_id.clone().into(),
            ttl: lldpdu.ttl,
            port_description: lldpdu.port_description.clone(),
            system_name: lldpdu.system_name.clone(),
            system_description: lldpdu.system_description.clone(),
            capabilities_available,
            capabilities_enabled,
            management_addresses: lldpdu
                .management_addresses
                .iter()
                .cloned()
                .map(ManagementAddress::from)
                .collect(),
            organizationally_specific: lldpdu
                .organizationally_specific
                .iter()
                .map(|os| os.to_string())
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use protocol::macaddr::MacAddr;
    use protocol::types::{InterfaceNum, NetworkAddress};

    use super::{ChassisId, ManagementAddress, PortId, SystemCapabilities};

    #[test]
    fn management_address_conversions_preserve_variant() {
        let all = [
            protocol::types::ManagementAddress {
                addr: NetworkAddress::IpAddr(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                interface_num: InterfaceNum::IfIndex(1),
                oid: None,
            },
            protocol::types::ManagementAddress {
                addr: NetworkAddress::IEEE802(vec![1, 2, 3, 4, 5, 6]),
                interface_num: InterfaceNum::PortNumber(2),
                oid: Some(vec![7, 8]),
            },
            protocol::types::ManagementAddress {
                addr: NetworkAddress::IpAddr(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                interface_num: InterfaceNum::Unknown(3),
                oid: None,
            },
        ];
        for old in all {
            let new = ManagementAddress::from(old.clone());
            assert_eq!(new.to_string(), old.to_string());
            assert_eq!(protocol::types::ManagementAddress::from(new), old);
        }
    }

    #[test]
    fn mac_addr_conversions_preserve_octets() {
        let old = MacAddr::new(0x02, 0x42, 0xac, 0x20, 0x99, 0x6c);
        let new = super::MacAddr::from(old);
        assert_eq!(<[u8; 6]>::from(new), [0x02, 0x42, 0xac, 0x20, 0x99, 0x6c]);
        assert_eq!(new.to_string(), "02:42:ac:20:99:6c");
        assert_eq!(MacAddr::from(new), old);
    }

    #[test]
    fn network_address_wire_keys() {
        let ip = super::NetworkAddress::IpAddr(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let ieee = super::NetworkAddress::Ieee802(vec![1, 2]);
        assert_eq!(
            serde_json::to_value(&ip).expect("serialized NetworkAddress"),
            serde_json::json!({ "ip_addr": "127.0.0.1" }),
        );
        assert_eq!(
            serde_json::to_value(&ieee).expect("serialized NetworkAddress"),
            serde_json::json!({ "ieee802": [1, 2] }),
        );
    }

    #[test]
    fn system_capabilities_conversions_preserve_variant() {
        for raw in 1u16..=11 {
            let old = protocol::types::SystemCapabilities::try_from(raw)
                .expect("capability index is in range");
            let new = SystemCapabilities::from(old);
            assert_eq!(format!("{new:?}"), format!("{old:?}"));
            assert_eq!(protocol::types::SystemCapabilities::from(new), old);
        }
    }

    fn wire_key<T: serde::Serialize>(value: &T) -> String {
        let json = serde_json::to_value(value).expect("serialized value");
        let object = json.as_object().expect("externally tagged enum");
        assert_eq!(object.len(), 1, "exactly one tag key in {json}");
        object.keys().next().expect("one key").clone()
    }

    #[test]
    fn chassis_id_conversions_preserve_variant() {
        let all = [
            (
                protocol::types::ChassisId::ChassisComponent("a".to_string()),
                "chassis_component",
            ),
            (
                protocol::types::ChassisId::InterfaceAlias("b".to_string()),
                "interface_alias",
            ),
            (
                protocol::types::ChassisId::PortComponent("c".to_string()),
                "port_component",
            ),
            (
                protocol::types::ChassisId::MacAddress(MacAddr::new(
                    1, 2, 3, 4, 5, 6,
                )),
                "mac_address",
            ),
            (
                protocol::types::ChassisId::NetworkAddress(
                    NetworkAddress::IEEE802(vec![1, 2, 3]),
                ),
                "network_address",
            ),
            (
                protocol::types::ChassisId::InterfaceName("d".to_string()),
                "interface_name",
            ),
            (
                protocol::types::ChassisId::LocallyAssigned("e".to_string()),
                "locally_assigned",
            ),
        ];
        for (old, expected_key) in all {
            let new = ChassisId::from(old.clone());
            assert_eq!(wire_key(&new), expected_key);
            assert_eq!(protocol::types::ChassisId::from(new), old);
        }
    }

    #[test]
    fn port_id_conversions_preserve_variant() {
        let all = [
            (
                protocol::types::PortId::InterfaceAlias("a".to_string()),
                "interface_alias",
            ),
            (
                protocol::types::PortId::PortComponent("b".to_string()),
                "port_component",
            ),
            (
                protocol::types::PortId::MacAddress(MacAddr::new(
                    1, 2, 3, 4, 5, 6,
                )),
                "mac_address",
            ),
            (
                protocol::types::PortId::NetworkAddress(
                    NetworkAddress::IpAddr(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                ),
                "network_address",
            ),
            (
                protocol::types::PortId::InterfaceName("c".to_string()),
                "interface_name",
            ),
            (
                protocol::types::PortId::AgentCircuitId("d".to_string()),
                "agent_circuit_id",
            ),
            (
                protocol::types::PortId::LocallyAssigned("e".to_string()),
                "locally_assigned",
            ),
        ];
        for (old, expected_key) in all {
            let new = PortId::from(old.clone());
            assert_eq!(wire_key(&new), expected_key);
            assert_eq!(protocol::types::PortId::from(new), old);
        }
    }
}
