// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Oxide Computer Company

use protocol::types::Lldpdu;

use crate::latest::neighbor::NeighborId;
use crate::latest::system_info::{ChassisId, PortId};

impl NeighborId {
    pub fn new(lldpdu: &Lldpdu) -> Self {
        NeighborId {
            chassis_id: ChassisId::from(lldpdu.chassis_id.clone()).into(),
            port_id: PortId::from(lldpdu.port_id.clone()).into(),
        }
    }
}
