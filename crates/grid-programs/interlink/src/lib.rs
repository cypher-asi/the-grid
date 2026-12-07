#![forbid(unsafe_code)]

pub mod channel_keys;
pub mod interlink;

pub use channel_keys::{
    add_members, create_channel_key, open_channel_key, read_machine_public_key,
    sector_id_for_channel_keys, ChannelKeyError, ChannelKeyRecord,
};
pub use interlink::{ChannelId, InterlinkDescriptor, ZMessage};

#[cfg(test)]
mod channel_keys_tests;
#[cfg(test)]
mod tests;
