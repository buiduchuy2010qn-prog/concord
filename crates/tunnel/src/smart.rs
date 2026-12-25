//! The tunnel's side of smart groups: dial reports, the flow tap and the redial.

use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use concord_common::{Address, BoxStream, Network, OutboundKind};
use concord_group::{FlowEnd, Outbounds, Resolved, SmartFlow};
use concord_net::{Direction, Meter, RelayEnd, RelayOutcome};
use concord_platform::is_local_exhaustion;
use tokio::time::Instant;

use crate::flow::FlowState;
use crate::route::Decision;
use crate::runtime::{Inner, Runtime};
use crate::table::Tracked;
use crate::tcp::{DIAL_TIMEOUT, Dialed, FailedDial, dial_once_detached};

/// The first attempt plus at most four more.
const MAX_ATTEMPTS: usize = 5;
const TLS_RECORD: u8 = 0x16;
/// Stagger delay before racing a second diverse-IP node in parallel when no learned RTO exists yet.
const STAGGER_DEFAULT: Duration = Duration::from_millis(2500);
/// Upper bound on stagger delay so a stalled primary still gets a parallel challenger before timeout.
const STAGGER_MAX: Duration = Duration::from_secs(4);
/// Remaining solo grace wait for a still-pending primary when a challenger fails fast and more
/// untried candidates exist, preserving time within `DIAL_TIMEOUT` to try node #3.
const POST_CHALLENGER_GRACE: Duration = Duration::from_millis(500);

pub(crate) struct SmartMeter<'a> {
    pub tracked: &'a Arc<Tracked>,
    pub flow: &'a SmartFlow,
}

impl Meter for SmartMeter<'_> {
    fn on_upload(&self, bytes: u64) {
        self.tracked.uploaded(bytes);
        self.flow.on_upload();
    }

    fn on_download(&self, bytes: u64) {
        self.tracked.downloaded(bytes);
        self.flow.on_download();
    }

    fn on_reported_download(&self, bytes: u64) {
        self.tracked.downloaded(bytes);
        self.flow.on_reported_download();
    }
}

pub(crate) fn flow_end(outcome: &RelayOutcome, started: SystemTime) -> FlowEnd {
    let remote_failed = match &outcome.end {
        RelayEnd::SecondFailed(err) => !is_local_exhaustion(err),
        _ => false,
    };
    FlowEnd {
        download: outcome.download,
        remote_first: outcome
            .first_finished
            .map(|direction| direction == Direction::Download),
        cancelled: matches!(outcome.end, RelayEnd::Cancelled),
        remote_failed: remote_failed.then(|| started.elapsed().unwrap_or_default()),
    }
}

pub(crate) fn classify(tap: SmartFlow, head: &[u8]) -> SmartFlow {
    tap.with_tls(head.first() == Some(&TLS_RECORD))
}

fn attempt_deadline(started: Instant, overall: Instant, budget: Option<Duration>) -> Instant {
    match budget {
        Some(budget) => overall.min(started + budget),
        None => overall,
    }
}

/// What a dial's failure is judged against, read as the dial begins.
#[derive(Clone, Copy)]
pub(crate) struct Before {
    epoch: u64,
    proxied: u64,
}

impl Before {
    pub fn now(inner: &Inner, outbounds: &Outbounds) -> Self {
        Before {
            epoch: outbounds.network_epoch(),
            proxied: inner.table.total(true).1,
        }
    }

    fn corroborated(self, inner: &Inner) -> bool {
        inner.table.total(true).1 > self.proxied
    }

    pub fn report_to_smart(
        self,
        inner: &Inner,
        outbounds: &Outbounds,
        chain: &[Arc<str>],
        err: &io::Error,
        elapsed: Duration,
    ) {
        outbounds.smart_dial_failed(
            self.epoch,
            chain,
            None,
            err,
            elapsed,
            self.corroborated(inner),
        );
    }
}

struct Attempt<'a> {
    inner: &'a Inner,
    runtime: &'a Runtime,
    site: Option<&'a str>,
}

/// An attempt cut short by its own budget, held until the flow's later attempts say what it meant.
struct Slow {
    chain: Box<[Arc<str>]>,
    kind: OutboundKind,
    elapsed: Duration,
    before: Before,
}

impl Attempt<'_> {
    fn connected(
        &self,
        remote: BoxStream,
        decision: Decision,
        tap: Option<SmartFlow>,
        elapsed: Duration,
    ) -> Dialed {
        let outbounds = &self.runtime.outbounds;
        let tap = tap.filter(|_| decision.smart);
        outbounds.smart_dial_succeeded(&decision.chain, tap.as_ref(), elapsed);
        let kind = decision.leaf.info().kind;
        let remote = outbounds.watch_first_write(&decision.chain, kind, remote);
        (remote, decision, tap)
    }

    fn report_failure(
        &self,
        decision: &Decision,
        err: &io::Error,
        elapsed: Duration,
        before: Before,
    ) {
        self.report(
            &decision.chain,
            decision.leaf.info().kind,
            err,
            elapsed,
            before,
            before.corroborated(self.inner),
        );
    }

    fn report(
        &self,
        chain: &[Arc<str>],
        kind: OutboundKind,
        err: &io::Error,
        elapsed: Duration,
        before: Before,
        corroborated: bool,
    ) {
        let outbounds = &self.runtime.outbounds;
        outbounds.smart_dial_failed(before.epoch, chain, self.site, err, elapsed, corroborated);
        outbounds.note_dial_failed(chain, kind, Network::Tcp, err);
    }

    /// A node that let its budget run out while another member then connected did not answer a network
    /// that works: a corroborated failure. When nothing connected, each stands on its own evidence.
    fn settle(&self, slow: Vec<Slow>, connected: bool) {
        let err = io::Error::from(io::ErrorKind::TimedOut);
        for held in slow {
            let corroborated = connected || held.before.corroborated(self.inner);
            self.report(
                &held.chain,
                held.kind,
                &err,
                held.elapsed,
                held.before,
                corroborated,
            );
        }
    }
}

fn stagger_deadline(
    started: Instant,
    overall: Instant,
    budget: Option<Duration>,
    can_race: bool,
) -> Instant {
    if !can_race {
        return overall;
    }
    let delay = budget.unwrap_or(STAGGER_DEFAULT).min(STAGGER_MAX);
    attempt_deadline(started, overall, Some(delay))
}

fn primary_grace_deadline(now: Instant, overall: Instant, has_more_candidates: bool) -> Instant {
    if !has_more_candidates {
        return overall;
    }
    overall.min(now + POST_CHALLENGER_GRACE)
}

fn next_smart_decision(
    outbounds: &Outbounds,
    base: &Decision,
    flow: &FlowState,
    tried: &[Arc<str>],
) -> Option<(Decision, Arc<str>)> {
    let (
        Resolved::Route {
            leaf,
            chain,
            provider_chain,
            exit_group,
            ..
        },
        member,
    ) = outbounds.smart_retry(&base.chain, &flow.meta, flow.host.as_deref(), tried)?
    else {
        return None;
    };
    let mut next = base.clone();
    next.leaf = leaf;
    next.chain = chain;
    next.provider_chain = provider_chain;
    next.exit_group = exit_group;
    Some((next, member))
}

struct AttemptMeta {
    tap: Option<SmartFlow>,
    started: Instant,
    before: Before,
}

impl AttemptMeta {
    fn start(
        inner: &Inner,
        outbounds: &Outbounds,
        decision: &Decision,
        site: Option<&Arc<str>>,
    ) -> Self {
        Self {
            tap: site.and_then(|s| outbounds.smart_flow(&decision.chain, s)),
            started: Instant::now(),
            before: Before::now(inner, outbounds),
        }
    }

    fn into_slow(self, decision: &Decision) -> Slow {
        Slow {
            chain: decision.chain.clone(),
            kind: decision.leaf.info().kind,
            elapsed: self.started.elapsed(),
            before: self.before,
        }
    }
}

async fn run_attempt(
    runtime: &Runtime,
    flow: &FlowState,
    mut decision: Decision,
    dst: &Address,
    deadline: Instant,
) -> (io::Result<(BoxStream, Option<std::net::IpAddr>)>, Decision) {
    let outcome = dial_once_detached(runtime, flow, &mut decision, dst, deadline).await;
    (outcome, decision)
}

enum RaceOutcome {
    Connected {
        stream: BoxStream,
        direct_ip: Option<std::net::IpAddr>,
        decision: Decision,
        tap: Option<SmartFlow>,
        elapsed: Duration,
    },
    Failed {
        decision: Decision,
        err: io::Error,
    },
}

struct RacePrimary<'a, F> {
    fut: std::pin::Pin<&'a mut F>,
    base: &'a Decision,
    meta: AttemptMeta,
}

struct Challenger {
    decision: Decision,
    meta: AttemptMeta,
    has_more_candidates: bool,
}

async fn race_with_challenger<F>(
    attempt: &Attempt<'_>,
    flow: &FlowState,
    dst: &Address,
    overall: Instant,
    primary: RacePrimary<'_, F>,
    challenger: Challenger,
    slow: &mut Vec<Slow>,
) -> RaceOutcome
where
    F: Future<Output = (io::Result<(BoxStream, Option<std::net::IpAddr>)>, Decision)>,
{
    let RacePrimary {
        mut fut,
        base: base1,
        meta: meta1,
    } = primary;
    let Challenger {
        decision: dec2,
        meta: meta2,
        has_more_candidates,
    } = challenger;
    let mut fut2 = std::pin::pin!(run_attempt(attempt.runtime, flow, dec2, dst, overall));
    let (res, dec, first_won) = tokio::select! {
        (res1, dec1) = &mut fut => (res1, dec1, true),
        (res2, dec2) = &mut fut2 => (res2, dec2, false),
    };
    if first_won {
        match res {
            Ok((stream, direct_ip)) => {
                return RaceOutcome::Connected {
                    stream,
                    direct_ip,
                    decision: dec,
                    tap: meta1.tap,
                    elapsed: meta1.started.elapsed(),
                };
            }
            Err(err1) => {
                attempt.report_failure(&dec, &err1, meta1.started.elapsed(), meta1.before);
                let (res2, dec2) = fut2.await;
                return match res2 {
                    Ok((stream, direct_ip)) => RaceOutcome::Connected {
                        stream,
                        direct_ip,
                        decision: dec2,
                        tap: meta2.tap,
                        elapsed: meta2.started.elapsed(),
                    },
                    Err(err2) => {
                        attempt.report_failure(&dec2, &err2, meta2.started.elapsed(), meta2.before);
                        RaceOutcome::Failed {
                            decision: dec2,
                            err: err2,
                        }
                    }
                };
            }
        }
    }
    match res {
        Ok((stream, direct_ip)) => {
            slow.push(meta1.into_slow(base1));
            RaceOutcome::Connected {
                stream,
                direct_ip,
                decision: dec,
                tap: meta2.tap,
                elapsed: meta2.started.elapsed(),
            }
        }
        Err(err2) => {
            attempt.report_failure(&dec, &err2, meta2.started.elapsed(), meta2.before);
            let grace = primary_grace_deadline(Instant::now(), overall, has_more_candidates);
            let primary_done = tokio::select! {
                done = &mut fut => Some(done),
                () = tokio::time::sleep_until(grace), if grace < overall => None,
            };
            match primary_done {
                Some((Ok((stream, direct_ip)), dec1)) => RaceOutcome::Connected {
                    stream,
                    direct_ip,
                    decision: dec1,
                    tap: meta1.tap,
                    elapsed: meta1.started.elapsed(),
                },
                Some((Err(err1), dec1)) => {
                    attempt.report_failure(&dec1, &err1, meta1.started.elapsed(), meta1.before);
                    RaceOutcome::Failed {
                        decision: dec1,
                        err: err1,
                    }
                }
                None => {
                    slow.push(meta1.into_slow(base1));
                    RaceOutcome::Failed {
                        decision: dec,
                        err: io::Error::from(io::ErrorKind::TimedOut),
                    }
                }
            }
        }
    }
}

/// Dials a flow whose chain has a smart group, launching a parallel challenger on a diverse
/// server when the primary exceeds its stagger threshold without aborting the primary in flight.
pub(crate) async fn dial(
    inner: &Inner,
    runtime: &Runtime,
    flow: &mut FlowState,
    decision: Decision,
    dst: &Address,
) -> Result<Dialed, FailedDial> {
    let (dialed, direct_ip) = dial_inner(inner, runtime, flow, decision, dst).await?;
    if let Some(ip) = direct_ip {
        flow.dst_ip = Some(ip);
    }
    Ok(dialed)
}

async fn dial_inner(
    inner: &Inner,
    runtime: &Runtime,
    flow: &FlowState,
    mut decision: Decision,
    dst: &Address,
) -> Result<(Dialed, Option<std::net::IpAddr>), FailedDial> {
    let outbounds = &runtime.outbounds;
    let site = Outbounds::smart_site(&flow.meta, flow.host.as_deref());
    let attempt = Attempt {
        inner,
        runtime,
        site: site.as_deref(),
    };
    let overall = Instant::now() + DIAL_TIMEOUT;
    let mut tried: Vec<Arc<str>> = outbounds
        .smart_member(&decision.chain)
        .into_iter()
        .collect();
    let mut attempts = 1;
    let mut slow = Vec::new();
    loop {
        let meta1 = AttemptMeta::start(inner, outbounds, &decision, site.as_ref());
        let can_race = attempts < MAX_ATTEMPTS
            && outbounds.smart_can_race(&decision.chain, &flow.meta, flow.host.as_deref(), &tried);
        let budget = can_race
            .then(|| {
                outbounds.smart_attempt_budget(
                    &decision.chain,
                    &flow.meta,
                    flow.host.as_deref(),
                    &tried,
                )
            })
            .flatten();
        let stagger_at = stagger_deadline(meta1.started, overall, budget, can_race);
        let base_decision = decision.clone();
        let mut fut1 = std::pin::pin!(run_attempt(runtime, flow, decision, dst, overall));
        let solo = tokio::select! {
            done = &mut fut1 => Some(done),
            () = tokio::time::sleep_until(stagger_at), if stagger_at < overall => None,
        };
        let (last_decision, err) = match solo {
            Some((Ok((remote, direct_ip)), dec1)) => {
                attempt.settle(slow, true);
                let dialed = attempt.connected(remote, dec1, meta1.tap, meta1.started.elapsed());
                return Ok((dialed, direct_ip));
            }
            Some((Err(err), dec1)) => {
                attempt.report_failure(&dec1, &err, meta1.started.elapsed(), meta1.before);
                (dec1, err)
            }
            None => {
                if let Some((dec2, member2)) =
                    next_smart_decision(outbounds, &base_decision, flow, &tried)
                {
                    tracing::debug!(
                        "[{}] stagger-racing {} alongside {} --> {} (attempt {})",
                        flow.network_name(),
                        member2,
                        base_decision.chain_text(),
                        flow.remote_text(),
                        attempts + 1
                    );
                    tried.push(member2);
                    attempts += 1;
                    let has_more_candidates = attempts < MAX_ATTEMPTS
                        && outbounds.smart_can_race(
                            &base_decision.chain,
                            &flow.meta,
                            flow.host.as_deref(),
                            &tried,
                        );
                    let meta2 = AttemptMeta::start(inner, outbounds, &dec2, site.as_ref());
                    match race_with_challenger(
                        &attempt,
                        flow,
                        dst,
                        overall,
                        RacePrimary {
                            fut: fut1.as_mut(),
                            base: &base_decision,
                            meta: meta1,
                        },
                        Challenger {
                            decision: dec2,
                            meta: meta2,
                            has_more_candidates,
                        },
                        &mut slow,
                    )
                    .await
                    {
                        RaceOutcome::Connected {
                            stream,
                            direct_ip,
                            decision: won_dec,
                            tap,
                            elapsed,
                        } => {
                            attempt.settle(slow, true);
                            let dialed = attempt.connected(stream, won_dec, tap, elapsed);
                            return Ok((dialed, direct_ip));
                        }
                        RaceOutcome::Failed { decision: dec, err } => (dec, err),
                    }
                } else {
                    match fut1.await {
                        (Ok((remote, direct_ip)), dec1) => {
                            attempt.settle(slow, true);
                            let dialed =
                                attempt.connected(remote, dec1, meta1.tap, meta1.started.elapsed());
                            return Ok((dialed, direct_ip));
                        }
                        (Err(err), dec1) => {
                            attempt.report_failure(
                                &dec1,
                                &err,
                                meta1.started.elapsed(),
                                meta1.before,
                            );
                            (dec1, err)
                        }
                    }
                }
            }
        };

        let can_retry =
            attempts < MAX_ATTEMPTS && Instant::now() < overall && Outbounds::smart_retryable(&err);
        let Some((next_dec, member)) = can_retry
            .then(|| next_smart_decision(outbounds, &last_decision, flow, &tried))
            .flatten()
        else {
            attempt.settle(slow, false);
            return Err(FailedDial::logged(flow, last_decision, err));
        };
        tracing::debug!(
            "[{}] dial {} --> {} error: {err}, retry through {member} (attempt {})",
            flow.network_name(),
            last_decision.chain_text(),
            flow.remote_text(),
            attempts + 1
        );
        decision = next_dec;
        tried.push(member);
        attempts += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(end: RelayEnd, first_finished: Option<Direction>) -> RelayOutcome {
        RelayOutcome {
            upload: 10,
            download: 20,
            end,
            first_finished,
        }
    }

    #[test]
    fn remote_finishing_first_is_reported() {
        let end = flow_end(
            &outcome(RelayEnd::Eof, Some(Direction::Download)),
            SystemTime::now(),
        );
        assert_eq!(end.download, 20);
        assert_eq!(end.remote_first, Some(true));
        assert!(!end.cancelled);
    }

    #[test]
    fn local_finishing_first_is_reported() {
        let end = flow_end(
            &outcome(RelayEnd::Eof, Some(Direction::Upload)),
            SystemTime::now(),
        );
        assert_eq!(end.remote_first, Some(false));
    }

    #[test]
    fn a_cancelled_relay_has_no_direction() {
        let end = flow_end(&outcome(RelayEnd::Cancelled, None), SystemTime::now());
        assert_eq!(end.remote_first, None);
        assert!(end.cancelled);
    }

    #[test]
    fn an_attached_relay_reports_no_direction() {
        let end = flow_end(
            &outcome(RelayEnd::Error(io::Error::other("reset")), None),
            SystemTime::now(),
        );
        assert_eq!(end.remote_first, None);
        assert!(!end.cancelled);
    }

    #[test]
    fn the_attempt_deadline_is_the_shorter_of_budget_and_overall() {
        let started = Instant::now();
        let overall = started + Duration::from_secs(5);
        assert_eq!(
            attempt_deadline(started, overall, Some(Duration::from_secs(2))),
            started + Duration::from_secs(2)
        );
        assert_eq!(
            attempt_deadline(started, overall, Some(Duration::from_secs(9))),
            overall
        );
        assert_eq!(attempt_deadline(started, overall, None), overall);
    }

    #[test]
    fn stagger_deadline_uses_default_or_bounded_budget_when_racing() {
        let started = Instant::now();
        let overall = started + Duration::from_secs(5);
        assert_eq!(stagger_deadline(started, overall, None, false), overall);
        assert_eq!(
            stagger_deadline(started, overall, None, true),
            started + STAGGER_DEFAULT
        );
        assert_eq!(
            stagger_deadline(started, overall, Some(Duration::from_secs(2)), true),
            started + Duration::from_secs(2)
        );
        assert_eq!(
            stagger_deadline(started, overall, Some(Duration::from_secs(9)), true),
            started + STAGGER_MAX
        );
    }

    #[test]
    fn primary_grace_deadline_caps_wait_only_when_more_candidates_exist() {
        let now = Instant::now();
        let overall = now + Duration::from_secs(3);
        assert_eq!(primary_grace_deadline(now, overall, false), overall);
        assert_eq!(
            primary_grace_deadline(now, overall, true),
            now + POST_CHALLENGER_GRACE
        );
        let tight_overall = now + Duration::from_millis(100);
        assert_eq!(
            primary_grace_deadline(now, tight_overall, true),
            tight_overall
        );
    }
}
