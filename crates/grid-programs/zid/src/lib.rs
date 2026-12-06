#![forbid(unsafe_code)]

mod zid;

pub use crate::zid::{ZidDescriptor, ZidMessage};

#[cfg(test)]
mod tests;
