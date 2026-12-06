use std::time::Duration;

use grid_service::TopicCommand;
use tracing::{debug, info, warn};

use crate::committee::sample_committee;
use crate::consensus::ConsensusAction;
use crate::consensus::ZoneConsensus;
use crate::publishing::{
    apply_certificate_locally, cache_block_txs, cleanup_mempool_after_cert, publish_action,
};
use crate::zone_task::ZoneTaskState;

impl ZoneTaskState {
    pub(crate) async fn handle_tick(&mut self, elapsed: Duration) {
        let epoch_elapsed = elapsed.as_millis() as u64 % self.config.epoch_duration_ms;
        let progress = epoch_elapsed as f32 / self.config.epoch_duration_ms as f32;
        let expected_epoch = elapsed.as_millis() as u64 / self.config.epoch_duration_ms;

        if expected_epoch > self.last_known_epoch {
            self.check_epoch_transition(expected_epoch).await;
        }

        {
            let mut rt = self.runtime.write();
            rt.epoch_progress_pct = progress;
            rt.current_epoch = self.last_known_epoch;
        }

        if let Some(mut eng) = self.engine.take() {
            let tick_start = std::time::Instant::now();
            eng.tick();
            if eng.is_round_timed_out(self.config.round_timeout_ticks) {
                self.handle_timeout(&mut eng);
            }
            self.periodic_drain(&mut eng);
            self.periodic_mempool_purge(&eng);
            self.periodic_health(&eng);
            self.try_propose(&mut eng);
            let tick_us = tick_start.elapsed().as_micros();
            // Warn if a single zone tick exceeds ~25% of the round interval;
            // sustained slow ticks cause leaders to miss rounds and trigger timeouts.
            let budget_us = (self.config.round_interval_ms as u128) * 1_000 / 4;
            if budget_us > 0 && tick_us > budget_us {
                warn!(
                    zone_id = self.zone_id,
                    tick_us = tick_us as u64,
                    budget_us = budget_us as u64,
                    round = eng.round(),
                    height = eng.height(),
                    mempool_len = self.mempool.len(self.zone_id),
                    "slow zone tick"
                );
            }
            self.engine = Some(eng);
        }

        let zone_len = self.mempool.len(self.zone_id);
        {
            let mut rt = self.runtime.write();
            rt.mempool_sizes.insert(self.zone_id, zone_len);
        }
    }

    async fn check_epoch_transition(&mut self, expected_epoch: u64) {
        let mut em = self.epoch_mgr.lock().await;
        while em.current_epoch() < expected_epoch {
            em.advance_epoch(&self.my_validator_id);
            info!(
                zone_id = self.zone_id,
                new_epoch = em.current_epoch(),
                "epoch advanced"
            );
        }

        let current_epoch = em.current_epoch();
        if current_epoch <= self.last_known_epoch {
            return;
        }
        self.last_known_epoch = current_epoch;
        let assigned = em.zones_for_validator(&self.my_validator_id);
        let is_assigned = assigned.contains(&self.zone_id);
        let was_assigned = self.engine.is_some();

        {
            let mut rt = self.runtime.write();
            rt.assigned_zones = assigned;
        }

        if is_assigned {
            let committee = sample_committee(
                em.randomness_seed(),
                self.zone_id,
                &self.validators,
                self.config.committee_size,
            );
            drop(em);
            if !was_assigned {
                let _ = self
                    .topic_tx
                    .try_send(TopicCommand::Subscribe(self.zone_topic.clone()));
                let _ = self
                    .topic_tx
                    .try_send(TopicCommand::Subscribe(self.consensus_topic.clone()));
                info!(
                    zone_id = self.zone_id,
                    "epoch transition: gained zone, subscribed to topics"
                );
            }
            if let Some(ref mut eng) = self.engine {
                if eng.consecutive_timeouts() >= 2 {
                    warn!(
                        zone_id = self.zone_id,
                        consecutive_timeouts = eng.consecutive_timeouts(),
                        height = eng.height(),
                        parent_hash = %eng.parent_hash_hex(),
                        "zone stalled at epoch boundary, enabling fork recovery"
                    );
                    eng.enable_fork_recovery();
                }
                eng.advance_to_epoch(current_epoch, committee);
                self.pending_certs.retain_epoch(current_epoch);
            } else {
                let prev_head = self
                    .zone_head_store
                    .get(&self.zone_id)
                    .map(|v| *v)
                    .unwrap_or([0u8; 32]);
                self.engine = Some(ZoneConsensus::new(
                    self.zone_id,
                    current_epoch,
                    committee,
                    self.my_validator_id,
                    prev_head,
                    self.config.clone(),
                    self.zone_id as usize,
                ));
                self.mempool.add_zone(self.zone_id, 65_536);
                self.pending_certs.retain_epoch(current_epoch);
            }
        } else {
            drop(em);
            if was_assigned {
                let _ = self
                    .topic_tx
                    .try_send(TopicCommand::Unsubscribe(self.zone_topic.clone()));
                let _ = self
                    .topic_tx
                    .try_send(TopicCommand::Unsubscribe(self.consensus_topic.clone()));
                info!(
                    zone_id = self.zone_id,
                    "epoch transition: lost zone, unsubscribed from topics"
                );
                self.engine = None;
                self.mempool.remove_zone(self.zone_id);
                self.pending_certs.clear();
            }
        }
    }

    fn handle_timeout(&mut self, eng: &mut ZoneConsensus) {
        let effective_timeout =
            self.config.round_timeout_ticks * (1 + eng.consecutive_timeouts().min(3));
        let (vote_blocks, max_votes) = eng.vote_summary();
        warn!(
            zone_id = self.zone_id,
            round = eng.round(),
            height = eng.height(),
            consecutive_timeouts = eng.consecutive_timeouts(),
            effective_timeout_ticks = effective_timeout,
            is_leader = eng.is_leader(),
            leader = %hex::encode(&eng.leader_id()[..8]),
            parent_hash = %eng.parent_hash_hex(),
            proposal_seen = eng.proposal_seen(),
            has_pending_proposal = eng.has_pending_proposal(),
            votes_for_pending = eng.vote_count_for_pending(),
            vote_blocks,
            max_votes,
            committee_size = eng.committee_size(),
            quorum = self.config.quorum_threshold,
            pending_certs = self.pending_certs.len(),
            "round timed out without quorum, rotating leader"
        );
        // #region agent log
        {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open("debug-6fcc0e.log")
            {
                let _ = writeln!(
                    f,
                    r#"{{"sessionId":"6fcc0e","hypothesisId":"H","location":"zone_tick.rs:timeout","message":"round timed out","data":{{"zone_id":{},"round":{},"height":{},"proposal_seen":{},"is_leader":{},"votes_for_pending":{},"vote_blocks":{},"max_votes":{},"consecutive_timeouts":{},"parent_hash":"{}"}},"timestamp":{}}}"#,
                    self.zone_id,
                    eng.round(),
                    eng.height(),
                    eng.proposal_seen(),
                    eng.is_leader(),
                    eng.vote_count_for_pending(),
                    vote_blocks,
                    max_votes,
                    eng.consecutive_timeouts(),
                    eng.parent_hash_hex(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis()
                );
            }
        }
        // #endregion
        let abandoned_txs = eng.timeout_round();
        if !abandoned_txs.is_empty() {
            let total = abandoned_txs.len();
            let fresh: Vec<_> = abandoned_txs
                .into_iter()
                .filter(|tx| !self.nullifier_set.contains(&tx.nullifier))
                .collect();
            let spent_dropped = total - fresh.len();
            if spent_dropped > 0 {
                debug!(
                    zone_id = self.zone_id,
                    spent_dropped,
                    reinserted = fresh.len(),
                    "dropped spent nullifiers on timeout reinsert"
                );
            }
            if !fresh.is_empty() {
                self.mempool.reinsert_batch(self.zone_id, fresh);
            }
        }
        if eng.consecutive_timeouts() >= 2 || self.pending_certs.len() >= 8 {
            if eng.enable_fork_recovery() {
                warn!(
                    zone_id = self.zone_id,
                    consecutive_timeouts = eng.consecutive_timeouts(),
                    pending_certs = self.pending_certs.len(),
                    height = eng.height(),
                    parent_hash = %eng.parent_hash_hex(),
                    mempool = self.mempool.len(self.zone_id),
                    "zone stalled, enabling fork recovery"
                );
            }
        }
        {
            let mut rt = self.runtime.write();
            rt.zone_consecutive_timeouts
                .insert(self.zone_id, eng.consecutive_timeouts());
        }
    }

    fn periodic_drain(&mut self, eng: &mut ZoneConsensus) {
        if eng.ticks_in_round() % 10 != 0 || self.pending_certs.is_empty() {
            return;
        }
        let applied = self.pending_certs.drain_applicable(eng);
        for pc in &applied {
            self.persist_finalized_nullifiers(&pc.block_hash);
            apply_certificate_locally(
                pc,
                &self.zone_head_store,
                &mut self.block_tx_cache,
                &self.runtime,
            );
            cleanup_mempool_after_cert(
                pc,
                &self.mempool,
                &mut self.block_nullifiers,
                &mut self.deferred_cleanups,
            );
            debug!(
                zone_id = self.zone_id,
                "periodic drain: applied buffered certificate"
            );
        }
        if !applied.is_empty() {
            self.retry_buffered_proposal();
        }
    }

    fn periodic_mempool_purge(&mut self, eng: &ZoneConsensus) {
        if eng.ticks_in_round() % 50 != 0 {
            return;
        }
        let nset = &self.nullifier_set;
        let purged = self.mempool.retain(self.zone_id, |n| !nset.contains(n));
        if purged > 0 {
            debug!(
                zone_id = self.zone_id,
                purged, "purged spent nullifiers from mempool"
            );
        }
    }

    fn periodic_health(&self, eng: &ZoneConsensus) {
        if eng.consecutive_timeouts() == 0 || eng.ticks_in_round() % 100 != 0 {
            return;
        }
        let (vote_blocks, max_votes) = eng.vote_summary();
        let distinct_parents: std::collections::HashSet<[u8; 32]> =
            self.pending_certs.iter().map(|c| c.parent_hash).collect();
        info!(
            zone_id = self.zone_id,
            round = eng.round(),
            height = eng.height(),
            epoch = eng.epoch(),
            consecutive_timeouts = eng.consecutive_timeouts(),
            consecutive_successes = eng.consecutive_successes(),
            ticks_in_round = eng.ticks_in_round(),
            is_leader = eng.is_leader(),
            leader = %hex::encode(&eng.leader_id()[..8]),
            proposal_seen = eng.proposal_seen(),
            has_pending_proposal = eng.has_pending_proposal(),
            votes_for_pending = eng.vote_count_for_pending(),
            vote_blocks,
            max_votes,
            parent_hash = %eng.parent_hash_hex(),
            pending_certs = self.pending_certs.len(),
            pending_cert_distinct_parents = distinct_parents.len(),
            mempool_len = self.mempool.len(self.zone_id),
            "zone stall health check"
        );
    }

    fn try_propose(&mut self, eng: &mut ZoneConsensus) {
        if !eng.is_leader() || eng.in_warmup() {
            return;
        }
        let is_rebroadcast = eng.has_pending_proposal();

        let (spends, spent_dropped) = if is_rebroadcast {
            // #region agent log
            {
                use std::io::Write;
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open("debug-6fcc0e.log")
                {
                    let pending_nulls: Vec<String> = eng
                        .pending_proposal_transactions()
                        .map(|txs| {
                            txs.iter()
                                .take(3)
                                .map(|tx| hex::encode(&tx.nullifier.0[..8]))
                                .collect()
                        })
                        .unwrap_or_default();
                    let _ = writeln!(
                        f,
                        r#"{{"sessionId":"6fcc0e","hypothesisId":"C","location":"zone_tick.rs:rebroadcast","message":"leader rebroadcast check","data":{{"zone_id":{},"nullifier_set_len":{},"has_stale":{},"pending_nulls_sample":"{:?}"}},"timestamp":{}}}"#,
                        self.zone_id,
                        self.nullifier_set.len(),
                        is_rebroadcast,
                        pending_nulls,
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis()
                    );
                }
            }
            // #endregion
            (vec![], 0)
        } else {
            let timeouts = eng.consecutive_timeouts();
            let effective_block_size = if timeouts > 0 {
                self.config.max_block_size / 2
            } else {
                self.config.max_block_size
            };
            let drain_start = std::time::Instant::now();
            let drained = self
                .mempool
                .drain_proposal(self.zone_id, effective_block_size);
            let drain_us = drain_start.elapsed().as_micros();
            let before = drained.len();
            let filtered: Vec<_> = drained
                .into_iter()
                .filter(|tx| !self.nullifier_set.contains(&tx.nullifier))
                .collect();
            let dropped = before - filtered.len();
            // #region agent log
            {
                use std::io::Write;
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open("debug-6fcc0e.log")
                {
                    let _ = writeln!(
                        f,
                        r#"{{"sessionId":"6fcc0e","hypothesisId":"A","location":"zone_tick.rs:new_proposal","message":"leader new proposal drain","data":{{"zone_id":{},"nullifier_set_len":{},"drained":{},"after_filter":{},"spent_dropped":{},"drain_us":{},"mempool_len":{},"effective_block_size":{},"consecutive_timeouts":{}}},"timestamp":{}}}"#,
                        self.zone_id,
                        self.nullifier_set.len(),
                        before,
                        filtered.len(),
                        dropped,
                        drain_us,
                        self.mempool.len(self.zone_id),
                        effective_block_size,
                        timeouts,
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis()
                    );
                }
            }
            // #endregion
            (filtered, dropped)
        };
        let tx_count = spends.len();
        let identity = &self.identity;
        let Some(action) = eng.propose(spends, |data| identity.sign(data)) else {
            return;
        };
        let ConsensusAction::BroadcastProposal(ref block) = action else {
            return;
        };
        if is_rebroadcast {
            debug!(
                zone_id = self.zone_id,
                round = eng.round(),
                block_hash = %hex::encode(&block.block_hash[..8]),
                "rebroadcasting proposal"
            );
        } else {
            info!(
                zone_id = self.zone_id,
                height = eng.height(),
                round = eng.round(),
                tx_count,
                spent_dropped,
                block_hash = %hex::encode(&block.block_hash[..8]),
                "proposed new block"
            );
            cache_block_txs(
                &mut self.block_tx_cache,
                &mut self.block_nullifiers,
                self.zone_id,
                block,
            );
        }
        publish_action(
            &action,
            &self.consensus_topic,
            &self.global_topic,
            &self.publish_tx,
            &self.block_tx_cache,
            &self.block_nullifiers,
        );
        if !is_rebroadcast {
            let identity2 = &self.identity;
            if let Some(vote_action) = eng.vote_on_proposal(block, |data| identity2.sign(data)) {
                self.publish_and_self_certify(vote_action);
            }
        }
    }
}
