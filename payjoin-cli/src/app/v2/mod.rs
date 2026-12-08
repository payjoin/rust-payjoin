use std::fmt;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use payjoin::bitcoin::consensus::encode::serialize_hex;
use payjoin::bitcoin::{Address, Amount, FeeRate, Transaction, Txid};
use payjoin::persist::{OptionalTransitionOutcome, SessionPersister};
use payjoin::receive::mark_checklist;
use payjoin::receive::v2::{
    replay_event_log as replay_receiver_event_log, HasReplyableError, InitialReceiver, Initialized,
    MaybeInputsOwned, MaybeInputsSeen, OutputsUnknown, PayjoinProposal,
    PendingFallback as ReceiverPendingFallback, ProvisionalProposal, PublishingPqKey,
    ReceiveSession, Receiver, ReceiverBuilder, Resolution, ResolvedBy,
    SessionOutcome as ReceiverSessionOutcome, UncheckedOriginalPayload, WantsFeeRange, WantsInputs,
    WantsOutputs,
};
use payjoin::send::v2::{
    replay_event_log as replay_sender_event_log, FetchingPqKeys,
    PendingFallback as SenderPendingFallback, PollingForProposal, SendSession, Sender,
    SenderBuilder, SessionOutcome as SenderSessionOutcome, WithReplyKey,
};
use payjoin::{ImplementationError, PjParam, Uri, Url};
use tokio::sync::watch;

use super::config::Config;
use super::wallet::BitcoindWallet;
use super::App as AppTrait;
use crate::app::handle_interrupt;
use crate::app::v2::ohttp::MailroomManager;
use crate::app::v2::relay_exchange::{
    DirectoryPqKeyConfigQuery, PqConfigQuery, PqKeyQuery, RelayExchange, RelayOutcome,
};
use crate::cli::Role as CliRole;
use crate::db::v2::{ReceiverPersister, RelayStats, SenderPersister, SessionId};
use crate::db::Database;

mod ohttp;
mod relay_exchange;

const W_ID: usize = 36;
const W_ROLE: usize = 15;
const W_STATUS: usize = 15;

/// Confirmations required before a receiver session is closed.
const CLOSE_CONFIRMATIONS: i64 = 1;

/// The least time from the start of one request for the receiver's key
/// message to the start of the next. The wait is not cut short at the
/// session's expiry, which the CLI cannot read, so a session that expires
/// during it is reported expired up to one interval late, without sending
/// another request.
const PQ_KEY_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Spaces out the requests of a polling loop. Each request starts no sooner
/// than `interval` after the previous one started, so a request that the
/// directory held for at least `interval` is followed at once, and one that
/// it answered sooner is followed after the rest of `interval`.
struct Pacer {
    interval: Duration,
    last_start: Option<tokio::time::Instant>,
}

impl Pacer {
    fn new(interval: Duration) -> Self { Self { interval, last_start: None } }

    /// Wait until the next request may start, and count it as started.
    async fn start(&mut self) {
        if let Some(last_start) = self.last_start {
            tokio::time::sleep_until(last_start + self.interval).await;
        }
        self.last_start = Some(tokio::time::Instant::now());
    }
}

/// How [`poll_key_mailbox`] ended: the outcome of the last request, which is
/// never an empty key mailbox.
enum KeyMailboxPoll<N, E> {
    Progress(N),
    Transient(String),
    Expired,
    Failed(E),
}

/// Request the receiver's key message with `request` until the answer is
/// anything but an empty key mailbox. A GET of an empty key mailbox usually
/// waits at the directory like a proposal poll, but the directory can also
/// answer 202 at once, so each request starts no sooner than `interval`
/// after the previous one started.
async fn poll_key_mailbox<Q, N, S, F, Fut>(
    interval: Duration,
    mut state: S,
    mut request: F,
) -> Result<KeyMailboxPoll<N, Q::Error>>
where
    Q: RelayExchange<Output = OptionalTransitionOutcome<N, S>>,
    F: FnMut(S) -> Fut,
    Fut: std::future::Future<Output = Result<RelayOutcome<Q>>>,
{
    let mut pacer = Pacer::new(interval);
    loop {
        pacer.start().await;
        state = match request(state).await? {
            RelayOutcome::Done(OptionalTransitionOutcome::Stasis(next)) => next,
            RelayOutcome::Done(OptionalTransitionOutcome::Progress(next)) =>
                return Ok(KeyMailboxPoll::Progress(next)),
            RelayOutcome::Transient(_, reason) => return Ok(KeyMailboxPoll::Transient(reason)),
            RelayOutcome::Expired => return Ok(KeyMailboxPoll::Expired),
            RelayOutcome::Failed(e) => return Ok(KeyMailboxPoll::Failed(e)),
        };
    }
}

/// A wallet transaction that spends a receiver session's original inputs.
struct FoundResolution {
    resolution: Resolution,
    txid: Txid,
    /// Negative for a transaction that conflicts with a confirmed one.
    confirmations: i64,
}

/// The result of checking the wallet for a transaction that resolves a receiver
/// session.
#[allow(clippy::large_enum_variant)]
enum ResolutionCheck {
    /// No wallet transaction resolves the session, which is returned unchanged.
    Unresolved(ReceiveSession),
    /// A resolving transaction has fewer than `CLOSE_CONFIRMATIONS`.
    Confirming,
    /// The session was closed.
    Closed,
}

#[derive(Clone)]
pub(crate) struct App {
    config: Config,
    db: Arc<Database>,
    wallet: BitcoindWallet,
    interrupt: watch::Receiver<()>,
    mailroom_manager: MailroomManager,
}

trait StatusText {
    fn status_text(&self) -> &'static str;
}

impl StatusText for SendSession {
    fn status_text(&self) -> &'static str {
        match self {
            SendSession::FetchingPqKeys(_) => "Fetching the receiver's post-quantum keys",
            SendSession::WithReplyKey(_) | SendSession::PollingForProposal(_) =>
                "Waiting for proposal",
            SendSession::Closed(session_outcome) => match session_outcome {
                SenderSessionOutcome::Aborted => "Session aborted",
                SenderSessionOutcome::Success(_) => "Session success",
            },
            SendSession::PendingFallback(_) => "Session awaiting fallback",
        }
    }
}

impl StatusText for ReceiveSession {
    fn status_text(&self) -> &'static str {
        match self {
            ReceiveSession::PublishingPqKey(_) => "Storing the post-quantum key message",
            ReceiveSession::Initialized(_) => "Waiting for original proposal",
            ReceiveSession::UncheckedOriginalPayload(_)
            | ReceiveSession::MaybeInputsOwned(_)
            | ReceiveSession::MaybeInputsSeen(_)
            | ReceiveSession::OutputsUnknown(_)
            | ReceiveSession::WantsOutputs(_)
            | ReceiveSession::WantsInputs(_)
            | ReceiveSession::WantsFeeRange(_)
            | ReceiveSession::ProvisionalProposal(_) => "Processing original proposal",
            ReceiveSession::PayjoinProposal(_) => "Payjoin proposal ready to post",
            ReceiveSession::HasReplyableError(_) =>
                "Session failure, waiting to post error response",
            ReceiveSession::Monitor(_) => "Payjoin proposal sent, awaiting settlement",
            ReceiveSession::PendingFallback(_) => "Pending fallback handling",
            ReceiveSession::Closed(session_outcome) => match session_outcome {
                ReceiverSessionOutcome::Aborted => "Session aborted",
                ReceiverSessionOutcome::Success(_) =>
                    "Session success, Payjoin proposal was broadcasted",
                ReceiverSessionOutcome::FallbackBroadcasted => "Fallback broadcasted",
                ReceiverSessionOutcome::PayjoinProposalSent => "Payjoin proposal sent",
                ReceiverSessionOutcome::Unrecognized(_) => "Settled by an unrecognized transaction",
            },
        }
    }
}

fn print_pj_uri(session: &Receiver<Initialized>, persister: &ReceiverPersister) {
    persister.print("Request Payjoin by sharing this Payjoin Uri:");
    println!("{}", session.pj_uri());
}

fn print_header() {
    println!("{:<W_ID$} {:<W_ROLE$} {:<W_STATUS$}", "Session ID", "Sender/Receiver", "Status");
}

#[derive(Clone, Copy)]
enum Role {
    Sender,
    Receiver,
}
impl Role {
    fn as_str(&self) -> &'static str {
        match self {
            Role::Sender => "Sender",
            Role::Receiver => "Receiver",
        }
    }
}

/// Print a session-scoped message prefixed with `[<Role> <session id>]`,
/// with the role padded so sender and receiver messages align in columns.
/// The prefix lets output interleaved from concurrently resumed sessions be
/// attributed to its session.
fn print_session(role: Role, id: &SessionId, msg: impl fmt::Display) {
    // Pad the role to the widest form, `Receiver`.
    const W: usize = "Receiver".len();
    println!("[{:<W$} {id}] {msg}", role.as_str());
}

/// Session-scoped printing: the persister carries the role and session id
/// that every user-facing message must be attributed to.
trait SessionPrint {
    fn id(&self) -> SessionId;

    fn print(&self, msg: impl fmt::Display);

    /// Print that the session stopped on a transient error, and how to
    /// resume or cancel it.
    fn print_paused(&self, reason: impl fmt::Display) {
        let id = self.id();
        self.print(format_args!(
            "Session paused: {reason}. Run `payjoin-cli resume --session-id {id}` to try again later, or `payjoin-cli cancel {id}` to cancel and broadcast the original transaction, if there is one."
        ));
    }
}

impl SessionPrint for SenderPersister {
    fn id(&self) -> SessionId { self.session_id() }

    fn print(&self, msg: impl fmt::Display) { print_session(Role::Sender, &self.id(), msg); }
}

impl SessionPrint for ReceiverPersister {
    fn id(&self) -> SessionId { self.session_id() }

    fn print(&self, msg: impl fmt::Display) { print_session(Role::Receiver, &self.id(), msg); }
}

struct SessionHistoryRow<Status> {
    session_id: SessionId,
    role: Role,
    status: Status,
    error_message: Option<String>,
    fallback_available: bool,
}

impl<Status: StatusText> fmt::Display for SessionHistoryRow<Status> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status_text = match (self.error_message.as_deref(), self.fallback_available) {
            (Some(err), _) => err.to_string(),
            (None, true) =>
                format!("{}, Fallback transaction available", self.status.status_text()),
            (None, false) => self.status.status_text().to_string(),
        };
        write!(
            f,
            "{:<W_ID$} {:<W_ROLE$} {:<W_STATUS$}",
            self.session_id.to_string(),
            self.role.as_str(),
            status_text
        )
    }
}

/// Print every sender and receiver session. This reads only the database, so
/// it does not need a bitcoind connection.
pub(crate) fn history(db: &Arc<Database>) -> Result<()> {
    print_header();
    let mut send_rows = vec![];
    let mut recv_rows = vec![];
    db.get_send_session_ids()?.into_iter().for_each(|session_id| {
        let persister = SenderPersister::from_id(db.clone(), session_id.clone());
        match replay_sender_event_log(&persister) {
            Ok((sender_state, _session_history)) => {
                let fallback_available =
                    matches!(sender_state, SendSession::Closed(SenderSessionOutcome::Aborted));
                let row = SessionHistoryRow {
                    session_id,
                    role: Role::Sender,
                    status: sender_state.clone(),
                    error_message: None,
                    fallback_available,
                };
                send_rows.push(row);
            }
            Err(e) => {
                let row = SessionHistoryRow {
                    session_id,
                    role: Role::Sender,
                    status: SendSession::Closed(SenderSessionOutcome::Aborted),
                    error_message: Some(e.to_string()),
                    fallback_available: false,
                };
                send_rows.push(row);
            }
        }
    });

    db.get_recv_session_ids()?.into_iter().for_each(|session_id| {
        let persister = ReceiverPersister::from_id(db.clone(), session_id.clone());
        match replay_receiver_event_log(&persister) {
            Ok((receiver_state, session_history)) => {
                let fallback_available = matches!(
                    receiver_state,
                    ReceiveSession::Closed(ReceiverSessionOutcome::Aborted)
                ) && session_history.fallback_tx().is_some();
                let row = SessionHistoryRow {
                    session_id,
                    role: Role::Receiver,
                    status: receiver_state.clone(),
                    error_message: None,
                    fallback_available,
                };
                recv_rows.push(row);
            }
            Err(e) => {
                let row = SessionHistoryRow {
                    session_id,
                    role: Role::Receiver,
                    status: ReceiveSession::Closed(ReceiverSessionOutcome::Aborted),
                    error_message: Some(e.to_string()),
                    fallback_available: false,
                };
                recv_rows.push(row);
            }
        }
    });

    db.get_inactive_send_session_ids()?.into_iter().for_each(|(session_id, _)| {
        let persister = SenderPersister::from_id(db.clone(), session_id.clone());
        match replay_sender_event_log(&persister) {
            Ok((sender_state, _)) => {
                let fallback_available =
                    matches!(sender_state, SendSession::Closed(SenderSessionOutcome::Aborted));
                let row = SessionHistoryRow {
                    session_id,
                    role: Role::Sender,
                    status: sender_state.clone(),
                    error_message: None,
                    fallback_available,
                };
                send_rows.push(row);
            }
            Err(e) => {
                let row = SessionHistoryRow {
                    session_id,
                    role: Role::Sender,
                    status: SendSession::Closed(SenderSessionOutcome::Aborted),
                    error_message: Some(e.to_string()),
                    fallback_available: false,
                };
                send_rows.push(row);
            }
        }
    });

    db.get_inactive_recv_session_ids()?.into_iter().for_each(|(session_id, _)| {
        let persister = ReceiverPersister::from_id(db.clone(), session_id.clone());
        match replay_receiver_event_log(&persister) {
            Ok((receiver_state, session_history)) => {
                let fallback_available = matches!(
                    receiver_state,
                    ReceiveSession::Closed(ReceiverSessionOutcome::Aborted)
                ) && session_history.fallback_tx().is_some();
                let row = SessionHistoryRow {
                    session_id,
                    role: Role::Receiver,
                    status: receiver_state.clone(),
                    error_message: None,
                    fallback_available,
                };
                recv_rows.push(row);
            }
            Err(e) => {
                let row = SessionHistoryRow {
                    session_id,
                    role: Role::Receiver,
                    status: ReceiveSession::Closed(ReceiverSessionOutcome::Aborted),
                    error_message: Some(e.to_string()),
                    fallback_available: false,
                };
                recv_rows.push(row);
            }
        }
    });

    // Collect every row (active + inactive, sender + receiver), sort by
    // session id, and print in a single stable order regardless of which
    // table or active/inactive bucket the row came from.
    let mut rows: Vec<(SessionId, String)> = Vec::new();
    for row in send_rows {
        rows.push((row.session_id.clone(), format!("{row}")));
    }
    for row in recv_rows {
        rows.push((row.session_id.clone(), format!("{row}")));
    }
    rows.sort_by_key(|(id, _)| id.clone());
    for (_, line) in rows {
        println!("{line}");
    }

    Ok(())
}

/// Width of the relay URL column in `relay-stats` output.
const W_RELAY: usize = 40;

fn print_relay_stats_header() {
    println!(
        "{:<W_RELAY$} {:>9} {:>6} {:>7} {:<12} {:<12} Last error",
        "Relay", "Succeeded", "Failed", "Failed%", "Last success", "Last failure"
    );
}

/// Percentage of requests through the relay that failed.
fn failure_rate(stats: &RelayStats) -> f64 {
    let total = stats.successes + stats.failures;
    if total == 0 {
        0.0
    } else {
        stats.failures as f64 * 100.0 / total as f64
    }
}

/// How long before `now` the unix timestamp `at` was, e.g. `5m ago`.
fn format_age(at: Option<i64>, now: i64) -> String {
    let Some(at) = at else { return "never".to_string() };
    let secs = now.saturating_sub(at).max(0);
    match secs {
        s if s < 60 => format!("{s}s ago"),
        s if s < 60 * 60 => format!("{}m ago", s / 60),
        s if s < 24 * 60 * 60 => format!("{}h ago", s / (60 * 60)),
        s => format!("{}d ago", s / (24 * 60 * 60)),
    }
}

struct RelayStatsRow<'a> {
    stats: &'a RelayStats,
    now: i64,
}

impl fmt::Display for RelayStatsRow<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stats = self.stats;
        let last_error = stats.last_error.as_deref().unwrap_or("").replace('\n', " ");
        write!(
            f,
            "{:<W_RELAY$} {:>9} {:>6} {:>6.1}% {:<12} {:<12} {}",
            stats.relay_url,
            stats.successes,
            stats.failures,
            failure_rate(stats),
            format_age(stats.last_success_at, self.now),
            format_age(stats.last_failure_at, self.now),
            last_error
        )
    }
}

/// Print how often each OHTTP relay has succeeded and failed. This reads only
/// the database, so it does not need a bitcoind connection.
pub(crate) fn relay_stats(db: &Arc<Database>) -> Result<()> {
    let mut stats = db.get_relay_stats()?;
    if stats.is_empty() {
        println!("No relay requests recorded yet.");
        return Ok(());
    }
    // Worst relays first.
    stats.sort_by(|a, b| {
        failure_rate(b).total_cmp(&failure_rate(a)).then_with(|| a.relay_url.cmp(&b.relay_url))
    });
    let now = crate::db::now();
    print_relay_stats_header();
    for stats in &stats {
        println!("{}", RelayStatsRow { stats, now }.to_string().trim_end());
    }
    Ok(())
}

#[async_trait::async_trait]
impl AppTrait for App {
    async fn new(config: Config) -> Result<Self> {
        let db = Arc::new(Database::create(&config.db_path)?);
        let mailroom_manager = MailroomManager::new(config.clone(), db.clone());
        let (interrupt_tx, interrupt_rx) = watch::channel(());
        tokio::spawn(handle_interrupt(interrupt_tx));
        let wallet = BitcoindWallet::new(&config.bitcoind).await?;
        let app = Self { config, db, wallet, interrupt: interrupt_rx, mailroom_manager };
        app.wallet()
            .network()
            .context("Failed to connect to bitcoind. Check config RPC connection.")?;
        Ok(app)
    }

    fn wallet(&self) -> BitcoindWallet { self.wallet.clone() }

    async fn send_payjoin(&self, bip21: &str, fee_rate: FeeRate) -> Result<()> {
        let uri = Uri::try_from(bip21)
            .map_err(|e| anyhow!("Failed to create URI from BIP21: {}", e))?
            .assume_checked()
            .check_pj_supported()
            .map_err(|_| anyhow!("URI does not support Payjoin"))?;
        let address = uri.address().clone();
        let amount = uri.amount().ok_or_else(|| anyhow!("please specify the amount in the Uri"))?;
        match uri.extras().pj_param() {
            #[cfg(feature = "v1")]
            PjParam::V1(pj_param) => {
                let psbt = self.create_original_psbt(&address, amount, fee_rate)?;
                let fallback_tx = psbt.clone().extract_tx()?;
                let (req, ctx) = payjoin::send::v1::SenderBuilder::from_parts(
                    psbt,
                    pj_param,
                    &address,
                    Some(amount),
                )
                .build_recommended(fee_rate)
                .with_context(|| "Failed to build payjoin request")?
                .create_v1_post_request();
                let http = crate::app::http_agent(&self.config)?;
                let body = String::from_utf8(req.body.clone()).unwrap();
                println!("Sending Original PSBT to {}", req.url);
                let response = match http
                    .post(req.url)
                    .header("Content-Type", req.content_type)
                    .body(body.clone())
                    .send()
                    .await
                {
                    Ok(response) => response,
                    Err(e) => {
                        tracing::error!("HTTP request failed: {e}");
                        println!("Payjoin failed. To broadcast the fallback transaction, run:");
                        println!(
                            "  bitcoin-cli -rpcwallet=<wallet> sendrawtransaction {:#}",
                            payjoin::bitcoin::consensus::encode::serialize_hex(&fallback_tx)
                        );
                        return Err(anyhow!("HTTP request failed: {e}"));
                    }
                };
                let psbt = match ctx.process_response(&response.bytes().await?) {
                    Ok(psbt) => psbt,
                    Err(e) => {
                        tracing::error!("Error processing response: {e:?}");
                        println!("Payjoin failed. To broadcast the fallback transaction, run:");
                        println!(
                            "  bitcoin-cli -rpcwallet=<wallet> sendrawtransaction {:#}",
                            payjoin::bitcoin::consensus::encode::serialize_hex(&fallback_tx)
                        );
                        return Err(anyhow!("Failed to process response {e}"));
                    }
                };

                let txid = match self.process_pj_response(&fallback_tx, psbt) {
                    Ok(txid) => txid,
                    Err(e) => {
                        println!("Payjoin failed. To broadcast the fallback transaction, run:");
                        println!(
                            "  bitcoin-cli -rpcwallet=<wallet> sendrawtransaction {:#}",
                            payjoin::bitcoin::consensus::encode::serialize_hex(&fallback_tx)
                        );
                        return Err(e);
                    }
                };
                println!("Payjoin sent. TXID: {txid}");
                Ok(())
            }
            PjParam::V2(pj_param) => {
                let receiver_pubkey = pj_param.receiver_pubkey();
                let sender_state = self
                    .db
                    .get_send_session_id_by_receiver_pk(receiver_pubkey)?
                    .and_then(|session_id| {
                        let sender_persister =
                            SenderPersister::from_id(self.db.clone(), session_id);
                        let (send_session, _) = replay_sender_event_log(&sender_persister)
                            .map_err(|e| anyhow!("Failed to replay sender event log: {:?}", e))
                            .ok()?;
                        Some((send_session, sender_persister))
                    });

                let (sender_state, persister) = match sender_state {
                    Some((sender_state, persister)) => (sender_state, persister),
                    None => {
                        let psbt = self.create_original_psbt(&address, amount, fee_rate)?;
                        let persister =
                            SenderPersister::new(self.db.clone(), bip21, receiver_pubkey)?;
                        persister.print("Session established");
                        let sender =
                            SenderBuilder::from_parts(psbt, pj_param, &address, Some(amount))
                                .build_recommended(fee_rate)?
                                .save(&persister)?;

                        (sender.into(), persister)
                    }
                };
                let mut interrupt = self.interrupt.clone();
                tokio::select! {
                    res = self.process_sender_session(sender_state, &persister) => {
                        match res {
                            Ok(_) => return Ok(()),
                            Err(err) => {
                                let cancellable = matches!(
                                    replay_sender_event_log(&persister),
                                    Ok((
                                        SendSession::WithReplyKey(_)
                                            | SendSession::PollingForProposal(_)
                                            | SendSession::PendingFallback(_),
                                        _
                                    ))
                                );
                                if cancellable {
                                    let id = persister.session_id();
                                    persister.print(format_args!("Session failed. Run `payjoin-cli cancel {id}` to cancel and broadcast the original transaction."));
                                }
                                return Err(err);
                            }
                        }
                    },
                    _ = interrupt.changed() => {
                        let session_id = persister.session_id();
                        persister.print(format_args!(
                            "Session interrupted. Call `payjoin-cli resume --session-id {session_id}` again to resume, `payjoin-cli resume` to resume all sessions, or `payjoin-cli cancel {session_id}` to cancel and broadcast the original transaction."
                        ));
                        return Err(anyhow!("Interrupted"))
                    }
                }
            }
            _ => unimplemented!("Unrecognized payjoin version"),
        }
    }

    async fn receive_payjoin(&self, amount: Amount) -> Result<()> {
        let address = self.wallet().get_new_address()?;
        let persister = ReceiverPersister::new(self.db.clone())?;
        let receiver_builder = loop {
            let directory = self.mailroom_manager.choose_directory()?;
            match self.receiver_builder(&directory, &address).await {
                Ok(builder) => break builder,
                Err(e) => {
                    tracing::debug!("Directory {directory} failed: {e:#}");
                    self.mailroom_manager.add_failed_directory(directory);
                    continue;
                }
            }
        };
        let mut receiver_builder = receiver_builder.with_amount(amount);
        if let Some(max_fee_rate) = self.config.max_fee_rate {
            receiver_builder = receiver_builder.with_max_fee_rate(max_fee_rate);
        }
        if let Some(expire_in_secs) = self.config.expire_in_secs {
            let expiration = std::time::Duration::from_secs(expire_in_secs);
            receiver_builder = receiver_builder.with_expiration(expiration);
        }
        let session = receiver_builder.build().save(&persister)?;
        persister.print("Session established");
        let session = match session {
            InitialReceiver::Initialized(session) => session,
            InitialReceiver::PublishingPqKey(session) =>
                self.publish_pq_key(session, &persister).await?,
        };
        print_pj_uri(&session, &persister);

        // Interrupting is safe at any phase: every transition is saved to the
        // event log before the next await, so the session resumes from its
        // last saved state via the resume command.
        let mut interrupt = self.interrupt.clone();
        tokio::select! {
            res = self.process_receiver_session(
                ReceiveSession::Initialized(session.clone()),
                &persister,
            ) => {
                res?;
            }
            _ = interrupt.changed() => {
                let session_id = persister.session_id();
                persister.print(format_args!(
                    "Session interrupted. Call `payjoin-cli resume --session-id {session_id}` again to resume, `payjoin-cli resume` to resume all sessions, or `payjoin-cli cancel {session_id}` to cancel the session."
                ));
                return Err(anyhow!("Interrupted"));
            }
        }
        Ok(())
    }

    async fn resume_payjoins(&self, session_id: Option<SessionId>) -> Result<()> {
        let mut recv_session_ids = self.db.get_recv_session_ids()?;
        let mut send_session_ids = self.db.get_send_session_ids()?;

        if let Some(ref target_id) = session_id {
            recv_session_ids.retain(|id| id == target_id);
            send_session_ids.retain(|id| id == target_id);
            if recv_session_ids.is_empty() && send_session_ids.is_empty() {
                anyhow::bail!("Session {target_id} not found or already completed");
            }
        }

        if recv_session_ids.is_empty() && send_session_ids.is_empty() {
            println!("No sessions to resume.");
            return Ok(());
        }

        // Each task returns whether its session finished.
        let mut tasks: Vec<((Role, SessionId), tokio::task::JoinHandle<Result<bool>>)> = Vec::new();

        // Process receiver sessions
        for session_id in recv_session_ids {
            let self_clone = self.clone();
            let recv_persister = ReceiverPersister::from_id(self.db.clone(), session_id.clone());
            match replay_receiver_event_log(&recv_persister) {
                Ok((receiver_state, history)) => {
                    let address = history.pj_uri().address().clone();
                    tasks.push((
                        (Role::Receiver, session_id),
                        tokio::spawn(async move {
                            self_clone
                                .resume_receiver_session(receiver_state, &address, &recv_persister)
                                .await
                        }),
                    ));
                }
                Err(e) if e.is_expired() => {
                    if let Err(err) = self.cancel_receiver_session(session_id.clone(), true) {
                        tracing::error!(
                            "Failed to cancel expired receiver session {session_id}: {err:?}"
                        );
                    }
                }
                Err(e) => {
                    tracing::error!("An error {:?} occurred while replaying session", e);
                    recv_persister.print(format_args!("Session failed to replay: {e}"));
                    Self::close_failed_session(&recv_persister, &session_id, Role::Receiver);
                }
            }
        }

        // Process sender sessions
        for session_id in send_session_ids {
            let sender_persister = SenderPersister::from_id(self.db.clone(), session_id.clone());
            match replay_sender_event_log(&sender_persister) {
                Ok((sender_state, _)) => {
                    let self_clone = self.clone();
                    tasks.push((
                        (Role::Sender, session_id),
                        tokio::spawn(async move {
                            self_clone.process_sender_session(sender_state, &sender_persister).await
                        }),
                    ));
                }
                Err(e) if e.is_expired() => {
                    if let Err(err) = self.cancel_sender_session(session_id.clone(), true) {
                        tracing::error!(
                            "Failed to cancel expired sender session {session_id}: {err:?}"
                        );
                    }
                }
                Err(e) => {
                    tracing::error!("An error {:?} occurred while replaying session", e);
                    sender_persister.print(format_args!("Session failed to replay: {e}"));
                    Self::close_failed_session(&sender_persister, &session_id, Role::Sender);
                }
            }
        }

        let mut interrupt = self.interrupt.clone();
        tokio::select! {
            _ = async {

                for ((role, id), task) in tasks {
                    match task.await {
                        Ok(Ok(true)) => {
                            print_session(role, &id, "Session completed.");
                        }
                        // The session already printed what it awaits.
                        Ok(Ok(false)) => {}
                        Ok(Err(e)) => {
                            print_session(role, &id, format_args!("Session error: {e:#}"));
                        }
                        Err(e) => {
                            print_session(role, &id, format_args!("Session panicked or was cancelled: {e:?}"));
                        }
                    }
                }
        } => {}
            _ = interrupt.changed() => {
                println!("Resumed sessions were interrupted.");
            }
        }
        Ok(())
    }

    async fn cancel(
        &self,
        session_id: SessionId,
        no_broadcast: bool,
        role: Option<CliRole>,
    ) -> Result<()> {
        if let Some(role) = role {
            return match role {
                CliRole::Sender => self.cancel_sender_session(session_id, no_broadcast),
                CliRole::Receiver => self.cancel_receiver_session(session_id, no_broadcast),
            };
        }

        let is_sender = self.db.send_session_exists(&session_id)?;
        let is_receiver = self.db.recv_session_exists(&session_id)?;

        match (is_sender, is_receiver) {
            (true, false) => self.cancel_sender_session(session_id, no_broadcast),
            (false, true) => self.cancel_receiver_session(session_id, no_broadcast),
            (true, true) => anyhow::bail!(
                "Session {session_id} exists as both a sender and receiver session. \
                 Pass `--role sender` or `--role receiver`."
            ),
            (false, false) => anyhow::bail!("Session {session_id} not found"),
        }
    }
}

impl App {
    fn cancel_sender_session(&self, session_id: SessionId, no_broadcast: bool) -> Result<()> {
        let persister = SenderPersister::from_id(self.db.clone(), session_id.clone());
        let (session, history) = match replay_sender_event_log(&persister) {
            Ok((session, history)) => (session, history),
            Err(e) if e.is_expired() => {
                Self::finalize_expired_session(
                    &persister,
                    &session_id,
                    Role::Sender,
                    e.expiry_fallback_tx(),
                );
                return Ok(());
            }
            Err(e) => return Err(anyhow!("Failed to replay sender session {session_id}: {:?}", e)),
        };

        let pending: Sender<SenderPendingFallback> = match session {
            SendSession::FetchingPqKeys(sender) => sender.cancel().save(&persister)?,
            SendSession::WithReplyKey(sender) => sender.cancel().save(&persister)?,
            SendSession::PollingForProposal(sender) => sender.cancel().save(&persister)?,
            SendSession::PendingFallback(sender) => sender,
            SendSession::Closed(SenderSessionOutcome::Success(proposal)) => {
                let txid = proposal.extract_tx_unchecked_fee_rate().compute_txid();
                persister.print(format_args!(
                    "Session already produced payjoin transaction {txid}. \
                     Cannot cancel a completed session."
                ));
                return Ok(());
            }
            SendSession::Closed(SenderSessionOutcome::Aborted) => {
                persister.print(
                    "Session was already cancelled. Broadcast the original transaction manually:",
                );
                println!("{}", serialize_hex(&history.fallback_tx()));
                return Ok(());
            }
        };

        if no_broadcast {
            persister.print(
                "Session closed without broadcasting the fallback. If it isn't already on chain and its inputs are unspent, broadcast it yourself:",
            );
            println!("{}", serialize_hex(pending.fallback_tx()));
        } else {
            if let Err(e) = self.wallet().broadcast_tx(pending.fallback_tx()) {
                let id = persister.session_id();
                persister.print(format_args!(
                    "Session is still open. If the fallback transaction was already broadcast or its inputs are spent, run `payjoin-cli cancel {id} --no-broadcast` to close it."
                ));
                return Err(e);
            }
            persister.print(format_args!(
                "Broadcasted fallback transaction txid: {}",
                pending.fallback_tx().compute_txid()
            ));
        }
        pending.close().save(&persister)?;
        Ok(())
    }

    fn cancel_receiver_session(&self, session_id: SessionId, no_broadcast: bool) -> Result<()> {
        let persister = ReceiverPersister::from_id(self.db.clone(), session_id.clone());
        let (session, history) = match replay_receiver_event_log(&persister) {
            Ok((session, history)) => (session, history),
            Err(e) if e.is_expired() => {
                Self::finalize_expired_session(
                    &persister,
                    &session_id,
                    Role::Receiver,
                    e.expiry_fallback_tx(),
                );
                return Ok(());
            }
            Err(e) =>
                return Err(anyhow!("Failed to replay receiver session {session_id}: {:?}", e)),
        };

        let pending: Receiver<ReceiverPendingFallback> = match session {
            ReceiveSession::PublishingPqKey(receiver) => {
                receiver.cancel().save(&persister)?;
                persister.print("Session cancelled. No fallback transaction to broadcast.");
                return Ok(());
            }
            ReceiveSession::Initialized(receiver) => {
                receiver.cancel().save(&persister)?;
                persister.print("Session cancelled. No fallback transaction to broadcast.");
                return Ok(());
            }
            ReceiveSession::UncheckedOriginalPayload(receiver) => {
                receiver.cancel().save(&persister)?;
                persister.print("Session cancelled. No fallback transaction to broadcast.");
                return Ok(());
            }
            ReceiveSession::MaybeInputsOwned(receiver) => receiver.cancel().save(&persister)?,
            ReceiveSession::MaybeInputsSeen(receiver) => receiver.cancel().save(&persister)?,
            ReceiveSession::OutputsUnknown(receiver) => receiver.cancel().save(&persister)?,
            ReceiveSession::WantsOutputs(receiver) => receiver.cancel().save(&persister)?,
            ReceiveSession::WantsInputs(receiver) => receiver.cancel().save(&persister)?,
            ReceiveSession::WantsFeeRange(receiver) => receiver.cancel().save(&persister)?,
            ReceiveSession::ProvisionalProposal(receiver) => receiver.cancel().save(&persister)?,
            ReceiveSession::PayjoinProposal(receiver) => receiver.cancel().save(&persister)?,
            ReceiveSession::Monitor(receiver) => receiver.cancel().save(&persister)?,
            ReceiveSession::HasReplyableError(receiver) =>
                match receiver.cancel().save(&persister)? {
                    Some(pending) => pending,
                    None => {
                        persister.print("Session cancelled. No fallback transaction available.");
                        return Ok(());
                    }
                },
            ReceiveSession::PendingFallback(receiver) => receiver,
            ReceiveSession::Closed(
                ReceiverSessionOutcome::Success(_)
                | ReceiverSessionOutcome::FallbackBroadcasted
                | ReceiverSessionOutcome::PayjoinProposalSent,
            ) => {
                persister.print("Session already completed successfully. Cannot cancel.");
                return Ok(());
            }
            ReceiveSession::Closed(ReceiverSessionOutcome::Aborted) => {
                match history.fallback_tx() {
                    Some(tx) => {
                        persister.print(
                            "Session was already cancelled. Broadcast the fallback transaction manually:",
                        );
                        println!("{}", serialize_hex(&tx));
                    }
                    None => persister
                        .print("Session is already closed. No fallback transaction available."),
                }
                return Ok(());
            }
            ReceiveSession::Closed(ReceiverSessionOutcome::Unrecognized(_)) => {
                persister.print(format_args!(
                    "Session was already closed by an unrecognized transaction. Cannot cancel."
                ));
                return Ok(());
            }
        };

        if no_broadcast {
            persister.print(
                "Session closed without broadcasting the fallback. If it isn't already on chain and its inputs are unspent, broadcast it yourself:",
            );
            println!("{}", serialize_hex(pending.fallback_tx()));
        } else {
            if let Err(e) = self.wallet().broadcast_tx(pending.fallback_tx()) {
                let id = persister.session_id();
                persister.print(format_args!(
                    "Session is still open. If the fallback transaction was already broadcast or its inputs are spent, run `payjoin-cli cancel {id} --no-broadcast` to close it."
                ));
                return Err(e);
            }
            persister.print(format_args!(
                "Broadcasted fallback transaction txid: {}",
                pending.fallback_tx().compute_txid()
            ));
        }
        pending.close().save(&persister)?;
        Ok(())
    }

    fn close_failed_session<P>(persister: &P, session_id: &SessionId, role: Role)
    where
        P: SessionPersister,
    {
        if let Err(close_err) = SessionPersister::close(persister) {
            tracing::error!(
                "Failed to close {} session {}: {:?}",
                role.as_str(),
                session_id,
                close_err
            );
        } else {
            tracing::debug!("Closed failed {} session: {}", role.as_str(), session_id);
        }
    }

    /// Report an expired session to the user, pointing at the fallback
    /// transaction from the event log if one exists, and close the session
    /// so it is not resumed again.
    fn finalize_expired_session<P>(
        persister: &P,
        session_id: &SessionId,
        role: Role,
        fallback_tx: Option<&Transaction>,
    ) where
        P: SessionPersister,
    {
        match fallback_tx {
            Some(tx) => {
                print_session(
                    role,
                    session_id,
                    "Session expired. Broadcast the original transaction manually:",
                );
                println!("{}", serialize_hex(tx));
            }
            None => print_session(
                role,
                session_id,
                "Session expired. No fallback transaction available.",
            ),
        }
        Self::close_failed_session(persister, session_id, role);
    }

    /// Drive the sender state machine until the session terminates. Each
    /// step function performs one state transition and returns the next
    /// state; the driver stops on the terminal `Closed` and
    /// `PendingFallback` states, and when a step stops on a transient error.
    ///
    /// Returns `false` if the session stopped on a transient error.
    async fn process_sender_session(
        &self,
        mut session: SendSession,
        persister: &SenderPersister,
    ) -> Result<bool> {
        loop {
            session = match session {
                SendSession::FetchingPqKeys(context) =>
                    match self.fetch_pq_keys(context, persister).await? {
                        ControlFlow::Continue(session) => session,
                        ControlFlow::Break(()) => return Ok(false),
                    },
                SendSession::WithReplyKey(context) =>
                    match self.post_original_proposal(context, persister).await? {
                        ControlFlow::Continue(session) => session,
                        ControlFlow::Break(()) => return Ok(false),
                    },
                SendSession::PollingForProposal(context) =>
                    match self.get_proposed_payjoin_psbt(context, persister).await? {
                        ControlFlow::Continue(session) => session,
                        ControlFlow::Break(()) => return Ok(false),
                    },
                SendSession::Closed(SenderSessionOutcome::Success(proposal)) => {
                    let (_, history) = replay_sender_event_log(persister)
                        .map_err(|e| anyhow!("Failed to replay sender event log: {:?}", e))?;
                    let fallback_tx = history.fallback_tx();
                    let txid = match self.process_pj_response(&fallback_tx, proposal) {
                        Ok(txid) => txid,
                        Err(e) => {
                            persister.print(
                                "Payjoin failed. Broadcast the fallback transaction manually:",
                            );
                            println!("{}", serialize_hex(&fallback_tx));
                            return Err(e);
                        }
                    };
                    persister.print(format_args!("Payjoin sent. TXID: {txid}"));
                    return Ok(true);
                }
                SendSession::Closed(SenderSessionOutcome::Aborted) => return Ok(true),
                SendSession::PendingFallback(_) => {
                    let id = persister.session_id();
                    persister.print(format_args!(
                        "Session was cancelled. Run `payjoin-cli cancel {id}` to broadcast the fallback transaction and close the session, or `payjoin-cli cancel {id} --no-broadcast` to close it without broadcasting."
                    ));
                    return Ok(true);
                }
            };
        }
    }

    async fn post_original_proposal(
        &self,
        sender: Sender<WithReplyKey>,
        persister: &SenderPersister,
    ) -> Result<ControlFlow<(), SendSession>> {
        match self.mailroom_manager.post_via_relay(sender, persister).await? {
            RelayOutcome::Done(sender) => {
                persister.print("Posted Original PSBT...");
                Ok(ControlFlow::Continue(SendSession::PollingForProposal(sender)))
            }
            RelayOutcome::Transient(_, reason) => {
                persister.print_paused(reason);
                Ok(ControlFlow::Break(()))
            }
            RelayOutcome::Expired => {
                self.cancel_sender_session(persister.session_id(), true)?;
                Ok(ControlFlow::Continue(SendSession::Closed(SenderSessionOutcome::Aborted)))
            }
            RelayOutcome::Failed(e) => Err(e.into()),
        }
    }

    /// A receiver builder for `directory`, offering BIP 77's post-quantum
    /// layer if the directory serves a post-quantum OHTTP configuration.
    ///
    /// Fails if the directory's key configuration list can't be read through
    /// any relay. Making the session classic then would let a relay that
    /// drops the request decide that it is.
    async fn receiver_builder(
        &self,
        directory: &Url,
        address: &Address,
    ) -> Result<ReceiverBuilder> {
        let ohttp_keys = self
            .mailroom_manager
            .unwrap_ohttp_keys_or_else_fetch_from_directory(directory)
            .await?
            .ohttp_keys;
        let builder = ReceiverBuilder::new(address.clone(), directory.as_str(), ohttp_keys)?;
        match self.mailroom_manager.post_via_relay(PqConfigQuery(builder), &()).await? {
            RelayOutcome::Done(builder) => Ok(builder),
            RelayOutcome::Transient(_, reason) =>
                Err(anyhow!("No relay returned a usable key configuration list: {reason}")),
            RelayOutcome::Expired => Err(anyhow!("Key configuration list request expired")),
            RelayOutcome::Failed(never) => match never {},
        }
    }

    /// Fetch the receiver's post-quantum keys from the directory: first the
    /// directory's post-quantum OHTTP key configurations, then the key
    /// message until the receiver has stored it. The configurations are held
    /// only here, so a resumed session fetches them again.
    async fn fetch_pq_keys(
        &self,
        sender: Sender<FetchingPqKeys>,
        persister: &SenderPersister,
    ) -> Result<ControlFlow<(), SendSession>> {
        let (sender, directory) = match self
            .mailroom_manager
            .post_via_relay(DirectoryPqKeyConfigQuery(sender), &())
            .await?
        {
            RelayOutcome::Done(fetched) => fetched,
            RelayOutcome::Transient(_, reason) => {
                persister.print_paused(reason);
                return Ok(ControlFlow::Break(()));
            }
            RelayOutcome::Expired => return self.expire_pq_key_fetch(persister),
            RelayOutcome::Failed(never) => match never {},
        };
        let directory = &directory;
        let polled = poll_key_mailbox(PQ_KEY_POLL_INTERVAL, sender, move |sender| {
            self.mailroom_manager.post_via_relay(PqKeyQuery(sender, directory), persister)
        })
        .await?;
        match polled {
            KeyMailboxPoll::Progress(sender) => {
                persister.print("Fetched the receiver's post-quantum keys.");
                Ok(ControlFlow::Continue(SendSession::WithReplyKey(sender)))
            }
            KeyMailboxPoll::Transient(reason) => {
                persister.print_paused(reason);
                Ok(ControlFlow::Break(()))
            }
            KeyMailboxPoll::Expired => self.expire_pq_key_fetch(persister),
            KeyMailboxPoll::Failed(e) => Err(e.into()),
        }
    }

    /// Close a session that expired while fetching the receiver's keys.
    fn expire_pq_key_fetch(
        &self,
        persister: &SenderPersister,
    ) -> Result<ControlFlow<(), SendSession>> {
        self.cancel_sender_session(persister.session_id(), true)?;
        Ok(ControlFlow::Continue(SendSession::Closed(SenderSessionOutcome::Aborted)))
    }

    /// Store the session's post-quantum key message at the directory. A
    /// sender can send nothing until it has fetched it, so the URI is shared
    /// only after this succeeds. If no relay stores it, the session is
    /// cancelled, since nobody has its URI.
    async fn publish_pq_key(
        &self,
        session: Receiver<PublishingPqKey>,
        persister: &ReceiverPersister,
    ) -> Result<Receiver<Initialized>> {
        let failure = match self.mailroom_manager.post_via_relay(session, persister).await? {
            RelayOutcome::Done(session) => return Ok(session),
            RelayOutcome::Transient(session, reason) => {
                session.cancel().save(persister)?;
                anyhow!("No relay stored the post-quantum key message: {reason}")
            }
            RelayOutcome::Expired => {
                self.cancel_receiver_session(persister.session_id(), true)?;
                anyhow!("Session expired before its key message was stored")
            }
            RelayOutcome::Failed(e) => e.into(),
        };
        Err(failure)
    }

    async fn get_proposed_payjoin_psbt(
        &self,
        sender: Sender<PollingForProposal>,
        persister: &SenderPersister,
    ) -> Result<ControlFlow<(), SendSession>> {
        match self.mailroom_manager.post_via_relay(sender, persister).await? {
            RelayOutcome::Done(OptionalTransitionOutcome::Progress(psbt)) => {
                persister.print("Proposal received. Processing...");
                Ok(ControlFlow::Continue(SendSession::Closed(SenderSessionOutcome::Success(psbt))))
            }
            RelayOutcome::Done(OptionalTransitionOutcome::Stasis(current_state)) => {
                persister.print("No response yet.");
                Ok(ControlFlow::Continue(SendSession::PollingForProposal(current_state)))
            }
            RelayOutcome::Transient(_, reason) => {
                persister.print_paused(reason);
                Ok(ControlFlow::Break(()))
            }
            RelayOutcome::Expired => {
                self.cancel_sender_session(persister.session_id(), true)?;
                Ok(ControlFlow::Continue(SendSession::Closed(SenderSessionOutcome::Aborted)))
            }
            RelayOutcome::Failed(re) => {
                persister.print(&re);
                tracing::debug!("{re:?}");
                Err(anyhow!("Response error").context(re))
            }
        }
    }

    /// Drive the receiver state machine until the session terminates or awaits
    /// settlement. Each step function performs one state transition and
    /// returns the next state; the driver stops on the terminal `Closed` and
    /// `PendingFallback` states, on `Monitor`, and when a step stops on a
    /// transient error.
    ///
    /// Returns `false` if the session stopped on `Monitor` or a transient
    /// error.
    async fn process_receiver_session(
        &self,
        mut session: ReceiveSession,
        persister: &ReceiverPersister,
    ) -> Result<bool> {
        loop {
            session = match session {
                ReceiveSession::PublishingPqKey(session) => {
                    let session = self.publish_pq_key(session, persister).await?;
                    print_pj_uri(&session, persister);
                    ReceiveSession::Initialized(session)
                }
                ReceiveSession::Initialized(proposal) =>
                    match self.read_from_directory(proposal, persister).await? {
                        ControlFlow::Continue(session) => session,
                        ControlFlow::Break(()) => return Ok(false),
                    },
                ReceiveSession::UncheckedOriginalPayload(proposal) =>
                    self.check_proposal(proposal, persister)?,
                ReceiveSession::MaybeInputsOwned(proposal) =>
                    self.check_inputs_not_owned(proposal, persister)?,
                ReceiveSession::MaybeInputsSeen(proposal) =>
                    self.check_no_inputs_seen_before(proposal, persister)?,
                ReceiveSession::OutputsUnknown(proposal) =>
                    self.identify_receiver_outputs(proposal, persister)?,
                ReceiveSession::WantsOutputs(proposal) =>
                    self.commit_outputs(proposal, persister)?,
                ReceiveSession::WantsInputs(proposal) =>
                    self.contribute_inputs(proposal, persister)?,
                ReceiveSession::WantsFeeRange(proposal) =>
                    self.apply_fee_range(proposal, persister)?,
                ReceiveSession::ProvisionalProposal(proposal) =>
                    self.finalize_proposal(proposal, persister)?,
                ReceiveSession::PayjoinProposal(proposal) =>
                    match self.send_payjoin_proposal(proposal, persister).await? {
                        ControlFlow::Continue(session) => session,
                        ControlFlow::Break(()) => return Ok(false),
                    },
                ReceiveSession::HasReplyableError(error) =>
                    match self.handle_error(error, persister).await? {
                        ControlFlow::Continue(session) => session,
                        ControlFlow::Break(()) => return Ok(false),
                    },
                ReceiveSession::Monitor(_) => {
                    persister.print(
                        "Awaiting settlement. Run `payjoin-cli resume` to check the wallet again.",
                    );
                    return Ok(false);
                }
                ReceiveSession::PendingFallback(_) => {
                    let id = persister.session_id();
                    persister.print(format_args!(
                        "Session was cancelled. Run `payjoin-cli cancel {id}` to broadcast the fallback transaction and close the session, or `payjoin-cli cancel {id} --no-broadcast` to close it without broadcasting."
                    ));
                    return Ok(true);
                }
                ReceiveSession::Closed(_) => return Ok(true),
            };
        }
    }

    /// Poll the directory once for the sender's original proposal.
    async fn read_from_directory(
        &self,
        session: Receiver<Initialized>,
        persister: &ReceiverPersister,
    ) -> Result<ControlFlow<(), ReceiveSession>> {
        persister.print("Polling receive request...");
        match self.mailroom_manager.post_via_relay(session, persister).await? {
            RelayOutcome::Done(OptionalTransitionOutcome::Progress(next_state)) => {
                persister
                    .print("Got a request from the sender. Responding with a Payjoin proposal.");
                Ok(ControlFlow::Continue(ReceiveSession::UncheckedOriginalPayload(next_state)))
            }
            RelayOutcome::Done(OptionalTransitionOutcome::Stasis(current_state)) =>
                Ok(ControlFlow::Continue(ReceiveSession::Initialized(current_state))),
            RelayOutcome::Transient(_, reason) => {
                persister.print_paused(reason);
                Ok(ControlFlow::Break(()))
            }
            RelayOutcome::Expired => {
                self.cancel_receiver_session(persister.session_id(), true)?;
                Ok(ControlFlow::Continue(ReceiveSession::Closed(ReceiverSessionOutcome::Aborted)))
            }
            RelayOutcome::Failed(e) => Err(e.into()),
        }
    }

    fn check_proposal(
        &self,
        proposal: Receiver<UncheckedOriginalPayload>,
        persister: &ReceiverPersister,
    ) -> Result<ReceiveSession> {
        let wallet = self.wallet();
        let is_broadcast_suitable = wallet
            .can_broadcast(&proposal.extract_tx_to_check_broadcast_suitability())
            .map_err(|e| ImplementationError::from(e.into_boxed_dyn_error()))?;
        let proposal =
            proposal.apply_broadcast_suitability(None, is_broadcast_suitable).save(persister)?;

        let id = persister.session_id();
        persister.print(format_args!(
            "Fallback transaction received. Run `payjoin-cli cancel {id}` to cancel and broadcast it if the Payjoin fails."
        ));
        Ok(ReceiveSession::MaybeInputsOwned(proposal))
    }

    fn check_inputs_not_owned(
        &self,
        proposal: Receiver<MaybeInputsOwned>,
        persister: &ReceiverPersister,
    ) -> Result<ReceiveSession> {
        let wallet = self.wallet();
        let checklist = proposal.inputs_owned_checklist();
        let marked_checklist = mark_checklist(checklist, &mut |outpoint| {
            wallet
                .is_my_outpoint(outpoint)
                .map_err(|e| ImplementationError::from(e.into_boxed_dyn_error()))
        })?;
        let proposal = proposal.apply_inputs_owned_checklist(marked_checklist).save(persister)?;
        Ok(ReceiveSession::MaybeInputsSeen(proposal))
    }

    fn check_no_inputs_seen_before(
        &self,
        proposal: Receiver<MaybeInputsSeen>,
        persister: &ReceiverPersister,
    ) -> Result<ReceiveSession> {
        let checklist = proposal.inputs_seen_checklist();
        let marked_checklist = mark_checklist(checklist, &mut |input| {
            Ok(self.db.insert_input_seen_before(*input)?)
        })?;
        let proposal = proposal.apply_inputs_seen_checklist(marked_checklist).save(persister)?;
        Ok(ReceiveSession::OutputsUnknown(proposal))
    }

    fn identify_receiver_outputs(
        &self,
        proposal: Receiver<OutputsUnknown>,
        persister: &ReceiverPersister,
    ) -> Result<ReceiveSession> {
        let wallet = self.wallet();
        let checklist = proposal.outputs_owned_checklist();
        let marked_checklist = mark_checklist(checklist, &mut |output_script| {
            wallet
                .is_mine(output_script)
                .map_err(|e| ImplementationError::from(e.into_boxed_dyn_error()))
        })?;
        let proposal = proposal.apply_outputs_owned_checklist(marked_checklist).save(persister)?;
        Ok(ReceiveSession::WantsOutputs(proposal))
    }

    fn commit_outputs(
        &self,
        proposal: Receiver<WantsOutputs>,
        persister: &ReceiverPersister,
    ) -> Result<ReceiveSession> {
        let proposal = proposal.commit_outputs().save(persister)?;
        Ok(ReceiveSession::WantsInputs(proposal))
    }

    fn contribute_inputs(
        &self,
        proposal: Receiver<WantsInputs>,
        persister: &ReceiverPersister,
    ) -> Result<ReceiveSession> {
        let wallet = self.wallet();
        let candidate_inputs = wallet.list_unspent()?;

        if candidate_inputs.is_empty() {
            let id = persister.session_id();
            return Err(anyhow::anyhow!(
                "No spendable UTXOs available in wallet. Please fund your wallet before resuming this session, or run `payjoin-cli cancel {id}` to cancel and broadcast the original transaction."
            ));
        }

        let selected_input = proposal.try_preserving_privacy(candidate_inputs)?;
        let proposal =
            proposal.contribute_inputs(vec![selected_input])?.commit_inputs().save(persister)?;
        Ok(ReceiveSession::WantsFeeRange(proposal))
    }

    fn apply_fee_range(
        &self,
        proposal: Receiver<WantsFeeRange>,
        persister: &ReceiverPersister,
    ) -> Result<ReceiveSession> {
        let proposal = proposal.apply_fee_range(None, self.config.max_fee_rate).save(persister)?;
        Ok(ReceiveSession::ProvisionalProposal(proposal))
    }

    fn finalize_proposal(
        &self,
        proposal: Receiver<ProvisionalProposal>,
        persister: &ReceiverPersister,
    ) -> Result<ReceiveSession> {
        let wallet = self.wallet();
        let psbt = proposal.psbt_to_sign();
        let signed_psbt = wallet
            .process_psbt(&psbt)
            .map_err(|e| ImplementationError::from(e.into_boxed_dyn_error()))?;
        let proposal = proposal.finalize_signed_proposal(&signed_psbt).save(persister)?;
        Ok(ReceiveSession::PayjoinProposal(proposal))
    }

    async fn send_payjoin_proposal(
        &self,
        proposal: Receiver<PayjoinProposal>,
        persister: &ReceiverPersister,
    ) -> Result<ControlFlow<(), ReceiveSession>> {
        match self.mailroom_manager.post_via_relay(proposal, persister).await? {
            RelayOutcome::Done(session) => {
                persister.print("Response successful.");
                Ok(ControlFlow::Continue(ReceiveSession::Monitor(session)))
            }
            RelayOutcome::Transient(_, reason) => {
                persister.print_paused(reason);
                Ok(ControlFlow::Break(()))
            }
            RelayOutcome::Expired => {
                self.cancel_receiver_session(persister.session_id(), true)?;
                Ok(ControlFlow::Continue(ReceiveSession::Closed(ReceiverSessionOutcome::Aborted)))
            }
            RelayOutcome::Failed(e) => Err(e.into()),
        }
    }

    /// Check the wallet for a transaction resolving the session, then drive the
    /// session if nothing resolved it.
    ///
    /// Returns whether the session finished.
    async fn resume_receiver_session(
        &self,
        session: ReceiveSession,
        address: &Address,
        persister: &ReceiverPersister,
    ) -> Result<bool> {
        match self.check_resolution(session, address, persister)? {
            ResolutionCheck::Closed => Ok(true),
            ResolutionCheck::Confirming => Ok(false),
            ResolutionCheck::Unresolved(session) =>
                self.process_receiver_session(session, persister).await,
        }
    }

    /// Classify the wallet's transactions paying `address` against the
    /// session, and close it once a resolving transaction has
    /// `CLOSE_CONFIRMATIONS`.
    fn check_resolution(
        &self,
        session: ReceiveSession,
        address: &Address,
        persister: &ReceiverPersister,
    ) -> Result<ResolutionCheck> {
        let Some(FoundResolution { resolution, txid, confirmations }) =
            self.find_resolution(&session, address)?
        else {
            return Ok(ResolutionCheck::Unresolved(session));
        };

        let spent_by = match resolution.resolved_by() {
            ResolvedBy::Payjoin => format!("Payjoin {txid}"),
            ResolvedBy::Fallback => format!("Fallback transaction {txid}"),
            ResolvedBy::Unrecognized => format!("Unrecognized transaction {txid}"),
            other => format!("{other:?} transaction {txid}"),
        };
        if confirmations < CLOSE_CONFIRMATIONS {
            persister.print(format_args!(
                "{spent_by} spent the sender's inputs and has {confirmations} of {CLOSE_CONFIRMATIONS} confirmation(s). Run `payjoin-cli resume` again once it confirms."
            ));
            return Ok(ResolutionCheck::Confirming);
        }

        persister.print(format_args!(
            "{spent_by} resolved the session with {confirmations} confirmation(s)."
        ));
        session.close(resolution).save(persister)?;
        Ok(ResolutionCheck::Closed)
    }

    /// Find the most-confirmed wallet transaction paying `address` that
    /// spends the session's original inputs.
    ///
    /// The CLI never substitutes the receiver output, so both the fallback and
    /// the Payjoin pay `address`.
    fn find_resolution(
        &self,
        session: &ReceiveSession,
        address: &Address,
    ) -> Result<Option<FoundResolution>> {
        let mut deepest: Option<FoundResolution> = None;
        for txid in self.wallet().txids_paying(address)? {
            let Some((tx, confirmations)) = self.wallet().get_wallet_transaction(&txid)? else {
                continue;
            };
            let Some(resolution) = session.classify_tx(&tx) else { continue };
            if deepest.as_ref().is_none_or(|deepest| confirmations > deepest.confirmations) {
                deepest = Some(FoundResolution { resolution, txid, confirmations });
            }
        }
        Ok(deepest)
    }

    /// Handle error by attempting to send an error response over the directory
    async fn handle_error(
        &self,
        session: Receiver<HasReplyableError>,
        persister: &ReceiverPersister,
    ) -> Result<ControlFlow<(), ReceiveSession>> {
        match self.mailroom_manager.post_via_relay(session, persister).await? {
            RelayOutcome::Done(Some(pending)) => {
                persister.print(
                    "Session delivered error reply. Broadcast the fallback transaction manually:",
                );
                println!("{}", serialize_hex(pending.fallback_tx()));
                Ok(ControlFlow::Continue(ReceiveSession::PendingFallback(pending)))
            }
            RelayOutcome::Done(None) =>
                Ok(ControlFlow::Continue(ReceiveSession::Closed(ReceiverSessionOutcome::Aborted))),
            RelayOutcome::Transient(_, reason) => {
                persister.print_paused(reason);
                Ok(ControlFlow::Break(()))
            }
            RelayOutcome::Expired => {
                self.cancel_receiver_session(persister.session_id(), true)?;
                Ok(ControlFlow::Continue(ReceiveSession::Closed(ReceiverSessionOutcome::Aborted)))
            }
            RelayOutcome::Failed(e) => {
                if let Some(api_err) = e.api_error_ref() {
                    tracing::warn!("Failed to confirm error response delivery: {api_err}");
                }
                match e.fatal_state() {
                    Some(pending) => {
                        persister.print(
                            "Session failed to deliver error reply. Broadcast the fallback transaction manually:",
                        );
                        println!("{}", serialize_hex(pending.fallback_tx()));
                        Ok(ControlFlow::Continue(ReceiveSession::PendingFallback(pending)))
                    }
                    None => Err(anyhow!("Failed to process error response")),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;

    use super::*;

    fn stats(successes: u64, failures: u64) -> RelayStats {
        RelayStats {
            relay_url: "https://relay.example.com/".to_string(),
            successes,
            failures,
            last_success_at: None,
            last_failure_at: None,
            last_error: None,
        }
    }

    #[test]
    fn test_failure_rate() {
        assert_eq!(failure_rate(&stats(0, 0)), 0.0);
        assert_eq!(failure_rate(&stats(3, 1)), 25.0);
        assert_eq!(failure_rate(&stats(0, 2)), 100.0);
    }

    #[test]
    fn test_format_age() {
        let now = 1_000_000;
        assert_eq!(format_age(None, now), "never");
        assert_eq!(format_age(Some(now - 59), now), "59s ago");
        assert_eq!(format_age(Some(now - 60), now), "1m ago");
        assert_eq!(format_age(Some(now - 2 * 60 * 60), now), "2h ago");
        assert_eq!(format_age(Some(now - 3 * 24 * 60 * 60), now), "3d ago");
        // A timestamp in the future, e.g. after a clock change.
        assert_eq!(format_age(Some(now + 10), now), "0s ago");
    }

    /// A key mailbox query whose state counts the requests made. The tests
    /// answer in place of a relay, so it never builds or processes one.
    struct MockKeyQuery;

    impl RelayExchange for MockKeyQuery {
        type Persister = ();
        type Ctx = ();
        type Output = OptionalTransitionOutcome<&'static str, usize>;
        type Error = &'static str;
        type BuildError = payjoin::send::v2::CreateRequestError;

        fn build(
            &self,
            _: &str,
        ) -> std::result::Result<(relay_exchange::RelayRequest, ()), Self::BuildError> {
            unreachable!("the tests answer without a relay")
        }

        fn process(
            self,
            _: &[u8],
            _: (),
            _: &(),
        ) -> relay_exchange::Processed<Self, Self::Output, Self::Error> {
            unreachable!("the tests answer without a relay")
        }
    }

    const INTERVAL: Duration = Duration::from_secs(5);

    /// Poll a mock key mailbox. `answer` gets the number of the request,
    /// counted from 0, and its answer arrives `hold` after the request
    /// starts. Returns the outcome, the start of each request and the time
    /// the poll returned, all on tokio's clock.
    async fn poll_mock(
        hold: Duration,
        answer: impl Fn(usize) -> Result<RelayOutcome<MockKeyQuery>>,
    ) -> (Result<KeyMailboxPoll<&'static str, &'static str>>, Vec<Instant>, Instant) {
        let starts = std::cell::RefCell::new(Vec::new());
        let (starts_ref, answer) = (&starts, &answer);
        let polled = poll_key_mailbox(INTERVAL, 0, move |n| {
            starts_ref.borrow_mut().push(Instant::now());
            async move {
                tokio::time::sleep(hold).await;
                answer(n)
            }
        })
        .await;
        (polled, starts.into_inner(), Instant::now())
    }

    /// Four empty mailboxes, then the key message.
    fn empty_four_times(n: usize) -> Result<RelayOutcome<MockKeyQuery>> {
        Ok(RelayOutcome::Done(match n {
            0..4 => OptionalTransitionOutcome::Stasis(n + 1),
            _ => OptionalTransitionOutcome::Progress("keys"),
        }))
    }

    fn gaps(starts: &[Instant]) -> Vec<Duration> {
        starts.windows(2).map(|pair| pair[1] - pair[0]).collect()
    }

    /// Repeated 202 answers that come back at once, as when the directory
    /// cannot hold the request, are spaced out by the interval.
    #[tokio::test(start_paused = true)]
    async fn prompt_empty_mailbox_answers_are_paced() {
        let (polled, starts, _) = poll_mock(Duration::ZERO, empty_four_times).await;
        assert!(matches!(polled, Ok(KeyMailboxPoll::Progress("keys"))));
        assert_eq!(gaps(&starts), [INTERVAL; 4]);
    }

    /// Answers the directory held for longer than the interval are followed
    /// at once.
    #[tokio::test(start_paused = true)]
    async fn held_empty_mailbox_answers_add_no_wait() {
        let hold = INTERVAL * 3 / 2;
        let (polled, starts, _) = poll_mock(hold, empty_four_times).await;
        assert!(matches!(polled, Ok(KeyMailboxPoll::Progress("keys"))));
        assert_eq!(gaps(&starts), [hold; 4]);
    }

    /// Every answer but an empty mailbox ends the poll as soon as it arrives.
    #[tokio::test(start_paused = true)]
    async fn other_answers_end_the_poll_at_once() {
        type Answer = fn() -> Result<RelayOutcome<MockKeyQuery>>;
        let answers: [(&str, Answer); 5] = [
            ("progress", || Ok(RelayOutcome::Done(OptionalTransitionOutcome::Progress("keys")))),
            ("transient", || Ok(RelayOutcome::Transient(MockKeyQuery, "no relay".to_owned()))),
            ("expired", || Ok(RelayOutcome::Expired)),
            ("failed", || Ok(RelayOutcome::Failed("fatal"))),
            ("error", || Err(anyhow!("storage"))),
        ];
        for (name, last) in answers {
            let (polled, starts, returned) = poll_mock(Duration::ZERO, |n| match n {
                0 => Ok(RelayOutcome::Done(OptionalTransitionOutcome::Stasis(1))),
                _ => last(),
            })
            .await;
            assert_eq!(gaps(&starts), [INTERVAL], "{name}");
            assert_eq!(returned, starts[1], "{name}");
            let ended = match polled {
                Ok(KeyMailboxPoll::Progress("keys")) => "progress",
                Ok(KeyMailboxPoll::Transient(reason)) if reason == "no relay" => "transient",
                Ok(KeyMailboxPoll::Expired) => "expired",
                Ok(KeyMailboxPoll::Failed("fatal")) => "failed",
                Err(e) if e.to_string() == "storage" => "error",
                _ => "something else",
            };
            assert_eq!(ended, name);
        }
    }
}
