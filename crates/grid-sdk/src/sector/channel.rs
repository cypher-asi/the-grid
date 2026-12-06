//! Key records of encrypted Interlink channels: publishing them and choosing
//! the one to trust.
//!
//! A [`ChannelKeyRecord`] is a public entry in the channel's key sector
//! ([`sector_id_for_channel_keys`]) whose append is signed by the record's
//! creator. A reader accepts a record only when
//!
//! - the entry decodes as a record of the expected channel,
//! - the entry's writer signature verifies in [`ChannelMode::Public`] over
//!   that key sector, and
//! - the writer is the record's own `creator_key`,
//!
//! so nobody can publish a key for the channel under someone else's name.
//!
//! # Which record wins
//!
//! The channel belongs to one creator: the creator of the first accepted
//! record in the log, unless the caller pins a creator it already trusts.
//! Records by anyone else are ignored, so a stranger cannot take over a
//! channel by publishing a record with a higher `key_epoch` and wrapping
//! the new key to themselves. Among the creator's records the highest
//! `key_epoch` wins; on a tie the later record wins, because adding members
//! republishes the record with the same key and epoch and more envelopes.

use grid_core::{
    ChannelMode, ProgramId, SectorAppendRequest, SectorAppendResponse, SectorReadLogResponse,
    WriterSignature,
};
use grid_crypto::{verify_append, AppendSigner};
use grid_programs_interlink::{sector_id_for_channel_keys, ChannelId, ChannelKeyRecord};
use zid::Fingerprint;

use super::append::{public_append_request, send_append};
use super::sector_read_log;
use crate::client::Client;
use crate::error::SdkError;

/// Entries read per ReadLog request by [`read_channel_key_record`].
const READ_PAGE: u32 = 32;
/// Most key-sector entries [`read_channel_key_record`] reads.
const MAX_RECORDS_READ: u64 = 4096;

/// Build the signed public append that publishes `record` in its channel's
/// key sector. `signer` must be the record's creator, or readers ignore it.
pub fn channel_key_record_request(
    signer: &dyn AppendSigner,
    program_id: &ProgramId,
    record: &ChannelKeyRecord,
) -> Result<SectorAppendRequest, SdkError> {
    let entry = record.encode_canonical()?;
    let sector_id = sector_id_for_channel_keys(&record.channel_id);
    public_append_request(signer, program_id, &sector_id, &entry)
}

/// Publish `record` in its channel's key sector via a connected Zode,
/// signed by `signer` (the record's creator).
pub async fn publish_channel_key_record(
    client: &Client,
    signer: &dyn AppendSigner,
    program_id: &ProgramId,
    record: &ChannelKeyRecord,
) -> Result<SectorAppendResponse, SdkError> {
    let request = channel_key_record_request(signer, program_id, record)?;
    send_append(client, request).await
}

/// The record to trust among the key-sector `entries` of `channel_id`,
/// each with its writer, in log order (see the module docs).
///
/// With `pinned_creator` only that creator's records count; without it the
/// creator of the first accepted record is pinned. Returns `None` when no
/// entry is an accepted record.
pub fn latest_channel_key_record<'a>(
    channel_id: &ChannelId,
    program_id: &ProgramId,
    pinned_creator: Option<&Fingerprint>,
    entries: impl IntoIterator<Item = (&'a [u8], Option<&'a WriterSignature>)>,
) -> Option<ChannelKeyRecord> {
    let mut creator = pinned_creator.copied();
    let mut best: Option<ChannelKeyRecord> = None;
    for (entry, writer) in entries {
        let Some((record, record_creator)) = accepted_record(channel_id, program_id, entry, writer)
        else {
            continue;
        };
        if *creator.get_or_insert(record_creator) != record_creator {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|current| record.key_epoch >= current.key_epoch)
        {
            best = Some(record);
        }
    }
    best
}

/// [`latest_channel_key_record`] over a ReadLog response of the key sector.
pub fn latest_channel_key_record_in_log(
    channel_id: &ChannelId,
    program_id: &ProgramId,
    pinned_creator: Option<&Fingerprint>,
    log: &SectorReadLogResponse,
) -> Option<ChannelKeyRecord> {
    let entries = log.entries.iter().enumerate().map(|(i, entry)| {
        (
            entry.as_slice(),
            log.writers.get(i).and_then(Option::as_ref),
        )
    });
    latest_channel_key_record(channel_id, program_id, pinned_creator, entries)
}

/// Read the key sector of `channel_id` via a connected Zode and return the
/// record to trust (see [`latest_channel_key_record`]).
pub async fn read_channel_key_record(
    client: &Client,
    program_id: &ProgramId,
    channel_id: &ChannelId,
    pinned_creator: Option<&Fingerprint>,
) -> Result<Option<ChannelKeyRecord>, SdkError> {
    let sector_id = sector_id_for_channel_keys(channel_id);
    let mut log = SectorReadLogResponse {
        entries: Vec::new(),
        writers: Vec::new(),
        error_code: None,
    };
    while (log.entries.len() as u64) < MAX_RECORDS_READ {
        let from = log.entries.len() as u64;
        let page = sector_read_log(client, program_id, &sector_id, from, READ_PAGE).await?;
        if let Some(code) = page.error_code {
            return Err(SdkError::Other(format!(
                "read channel key sector at {from}: {code:?}"
            )));
        }
        if page.entries.is_empty() {
            break;
        }
        // Keep `writers` parallel to `entries`: a page without writers has
        // none for any of its entries.
        log.writers.resize(log.entries.len(), None);
        log.writers
            .extend((0..page.entries.len()).map(|i| page.writers.get(i).cloned().flatten()));
        log.entries.extend(page.entries);
    }
    Ok(latest_channel_key_record_in_log(
        channel_id,
        program_id,
        pinned_creator,
        &log,
    ))
}

/// Decode `entry` as a record of `channel_id` and return it with its
/// creator when the writer signature was made by that creator.
fn accepted_record(
    channel_id: &ChannelId,
    program_id: &ProgramId,
    entry: &[u8],
    writer: Option<&WriterSignature>,
) -> Option<(ChannelKeyRecord, Fingerprint)> {
    let writer = writer?;
    let record = ChannelKeyRecord::decode_canonical(entry).ok()?;
    if record.channel_id != *channel_id {
        return None;
    }
    let creator = record.creator_fingerprint().ok()?;
    let sector_id = sector_id_for_channel_keys(channel_id);
    let signed_by =
        verify_append(writer, program_id, &sector_id, ChannelMode::Public, entry).ok()?;
    (signed_by == creator).then_some((record, creator))
}

#[cfg(test)]
mod tests;
