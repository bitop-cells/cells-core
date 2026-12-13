use crate::{CellSpec, Resources};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Running,
    Stopped,
    Deleting,
    Deleted,
}

/// A stopped Cell keeps its disk. A deleting Cell retains its previous
/// reservation until the owning host has confirmed absence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cell {
    pub id: String,
    pub generation: u64,
    pub host: String,
    pub spec: CellSpec,
    pub expires_at: i64,
    pub state: State,
    pub reserved: Resources,
}

impl Resources {
    pub fn checked_sub(self, held: Self) -> Option<Self> {
        Some(Self {
            vcpu: self.vcpu.checked_sub(held.vcpu)?,
            memory_mib: self.memory_mib.checked_sub(held.memory_mib)?,
            scratch_gib: self.scratch_gib.checked_sub(held.scratch_gib)?,
        })
    }
}
