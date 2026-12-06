#![forbid(unsafe_code)]

mod zid;

pub use crate::zid::{sector_id_for_owner, ZidDescriptor, ZidMessage};

#[cfg(test)]
mod tests;
