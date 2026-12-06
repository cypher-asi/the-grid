//! Machine key capability flags.

use bitflags::bitflags;

bitflags! {
    /// Capability flags for a machine key pair.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct MachineKeyCapabilities: u32 {
        /// Machine may authenticate to the identity service.
        const AUTHENTICATE    = 0x01;
        /// Machine may produce signatures.
        const SIGN            = 0x02;
        /// Machine may encrypt/decapsulate.
        const ENCRYPT         = 0x04;
        /// Machine may unwrap vault keys (zero-vault).
        const SVK_UNWRAP      = 0x08;
        /// Machine may participate in MLS groups.
        const MLS_MESSAGING   = 0x10;
        /// Machine may access zero-vault operations.
        const VAULT_OPERATIONS = 0x20;
        /// Machine may write to storage.
        const STORE           = 0x40;
        /// Machine may read from storage.
        const FETCH           = 0x80;

        /// Full device capabilities (all operations).
        const FULL_DEVICE = Self::AUTHENTICATE.bits()
            | Self::SIGN.bits()
            | Self::ENCRYPT.bits()
            | Self::SVK_UNWRAP.bits()
            | Self::MLS_MESSAGING.bits()
            | Self::VAULT_OPERATIONS.bits()
            | Self::STORE.bits()
            | Self::FETCH.bits();

        /// Service machine capabilities (no MLS).
        const SERVICE_MACHINE = Self::AUTHENTICATE.bits()
            | Self::SIGN.bits()
            | Self::VAULT_OPERATIONS.bits();

        /// Limited device capabilities (no vault access).
        const LIMITED_DEVICE = Self::AUTHENTICATE.bits()
            | Self::SIGN.bits()
            | Self::MLS_MESSAGING.bits();

        /// Service access alias.
        const SERVICE_ACCESS = Self::SERVICE_MACHINE.bits();
    }
}

const NAMED_FLAGS: [(MachineKeyCapabilities, &str); 8] = [
    (MachineKeyCapabilities::AUTHENTICATE, "AUTHENTICATE"),
    (MachineKeyCapabilities::SIGN, "SIGN"),
    (MachineKeyCapabilities::ENCRYPT, "ENCRYPT"),
    (MachineKeyCapabilities::SVK_UNWRAP, "SVK_UNWRAP"),
    (MachineKeyCapabilities::MLS_MESSAGING, "MLS_MESSAGING"),
    (MachineKeyCapabilities::VAULT_OPERATIONS, "VAULT_OPERATIONS"),
    (MachineKeyCapabilities::STORE, "STORE"),
    (MachineKeyCapabilities::FETCH, "FETCH"),
];

impl MachineKeyCapabilities {
    /// Convert capabilities to a vector of string names.
    pub fn to_string_vec(&self) -> Vec<String> {
        NAMED_FLAGS
            .iter()
            .filter(|(flag, _)| self.contains(*flag))
            .map(|(_, name)| (*name).to_string())
            .collect()
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for MachineKeyCapabilities {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.bits().serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for MachineKeyCapabilities {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bits = u32::deserialize(deserializer)?;
        MachineKeyCapabilities::from_bits(bits).ok_or_else(|| {
            serde::de::Error::custom(format!("unknown machine capability bits {bits:#x}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_vec_lists_set_flags() {
        let caps = MachineKeyCapabilities::SIGN | MachineKeyCapabilities::FETCH;
        assert_eq!(caps.to_string_vec(), vec!["SIGN", "FETCH"]);
        assert_eq!(MachineKeyCapabilities::FULL_DEVICE.to_string_vec().len(), 8);
        assert_eq!(MachineKeyCapabilities::FULL_DEVICE.bits(), 0xFF);
    }
}
