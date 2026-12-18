// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Oxide Computer Company

//! Conversions from a received LLDPDU to the published API types.

use lldpd_types::{neighbor::NeighborId, system_info::SystemInfo};

use crate::types::Lldpdu;

impl From<&Lldpdu> for SystemInfo {
    fn from(lldpdu: &Lldpdu) -> SystemInfo {
        let (capabilities_available, capabilities_enabled) =
            match &lldpdu.system_capabilities {
                Some((a, e)) => {
                    (a.iter().copied().collect(), e.iter().copied().collect())
                }
                None => (Vec::new(), Vec::new()),
            };

        SystemInfo {
            chassis_id: lldpdu.chassis_id.clone(),
            port_id: lldpdu.port_id.clone(),
            ttl: lldpdu.ttl,
            port_description: lldpdu.port_description.clone(),
            system_name: lldpdu.system_name.clone(),
            system_description: lldpdu.system_description.clone(),
            capabilities_available,
            capabilities_enabled,
            management_addresses: lldpdu.management_addresses.clone(),
            organizationally_specific: lldpdu
                .organizationally_specific
                .iter()
                .map(|os| os.to_string())
                .collect(),
        }
    }
}

impl From<&Lldpdu> for NeighborId {
    fn from(lldpdu: &Lldpdu) -> Self {
        NeighborId {
            chassis_id: lldpdu.chassis_id.clone().into(),
            port_id: lldpdu.port_id.clone().into(),
        }
    }
}
