//! StoreProxy — transparent routing to daemon socket or direct Store.
//!
//! CLI commands use `StoreProxy` instead of `Store::open` directly.
//! When a daemon socket is reachable, all operations go through it (no lock conflict).
//! When no daemon is running, it opens the Store directly as before.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::json;

use mati_core::store::db::HistoryEntry;
use mati_core::store::{Record, Store};

use super::daemon::{daemon_result, daemon_v2, mati_root_for_ident, DaemonResult};

#[allow(clippy::large_enum_variant)]
enum ProxyInner {
    Direct(Store),
    Socket { root: PathBuf },
}

pub struct StoreProxy {
    inner: ProxyInner,
    /// The root repo-relative record paths resolve against — git's own
    /// workdir, the same value the store's slug was keyed on. Not the process
    /// cwd (which may be a subdirectory) and not `Store::root` (which is
    /// `~/.mati/<slug>`).
    repo_root: PathBuf,
}

impl StoreProxy {
    /// Open a proxy. Routes through the socket if a daemon is running,
    /// falls back to direct `Store::open` otherwise.
    ///
    /// **Refuses to create state on first run.** `Store::open` is
    /// "create-or-open" semantics, but most CLI commands aren't supposed
    /// to scaffold a store as a side effect — only `mati init` and
    /// `mati daemon start` should create state, and both bypass this
    /// proxy by calling `Store::open` directly. So if there's no daemon
    /// AND no existing store, we fail-clean with a recovery hint rather
    /// than silently scattering empty `~/.mati/<slug>/` directories
    /// across users' home directories when they run `mati status`,
    /// `mati ls`, etc. from non-mati paths.
    pub async fn open(cwd: &Path) -> Result<Self> {
        // One discover call grounds both the mati root (the slug) and the repo
        // root in the same git identity, the way `run_daemon_start` does.
        let ident = mati_core::store::RepoIdent::discover(cwd);
        let repo_root = ident.slug_root(cwd);
        let root = mati_root_for_ident(&ident, cwd)?;

        // Fast path: a daemon already answers. All access proxies to it — the
        // daemon is the sole owner of the store's exclusive lock.
        match daemon_result(&root, "ping", json!({})).await {
            DaemonResult::Ok(_) => {
                return Ok(Self {
                    inner: ProxyInner::Socket { root },
                    repo_root,
                });
            }
            // The socket exists but this process is forbidden from connecting —
            // a sandbox is blocking Unix sockets. Spawning, retrying, and direct
            // store access would all fail the same way, so fail fast with an
            // accurate, actionable message instead of "daemon busy, retry".
            DaemonResult::PermissionDenied => {
                anyhow::bail!(
                    "cannot connect to the mati daemon socket: permission denied.\n\
                     This command appears to be running inside a sandbox that blocks Unix \
                     domain sockets (for example, an AI agent's shell tool). The daemon, hooks, \
                     and the mati MCP tools are unaffected — use the MCP tools for reads, or run \
                     this command in an unsandboxed shell."
                );
            }
            _ => {}
        }

        // No daemon answered. Refuse to create state on first run: only
        // `mati init` and `mati daemon start` scaffold a store, and both bypass
        // this proxy by calling `Store::open` directly. A missing store from
        // `mati status`/`mati ls` in a non-mati path is a clean error rather
        // than a silently-scattered empty `~/.mati/<slug>/` directory.
        if !root.join("knowledge.db").exists() {
            anyhow::bail!(
                "no mati store initialized for this directory.\n\
                 Run `mati init` to set up, or `cd` into a project that has been initialized."
            );
        }

        // A store exists but no daemon answered. The daemon is the SOLE owner of
        // the store's exclusive SurrealKV lock. Opening the store directly here
        // races any daemon that is starting, restarting, or briefly unreachable
        // — the failure mode where concurrent CLI + MCP `serve` + hook access
        // lock-contended (already-locked errors, timeouts, and lost writes that
        // read back as null). So bring the daemon up and proxy to it. This is
        // the same recovery path the hook and `mati serve` code already take;
        // `ensure_daemon` handles NotRunning, StaleSocket, and Unresponsive
        // (300ms re-probe, then kill the stale PID and respawn) uniformly. When
        // it still cannot confirm a reachable daemon, the invariant guard below
        // takes over rather than falling straight to a direct open.
        if mati_core::mcp::daemon_lifecycle::ensure_daemon(&root).await {
            return Ok(Self {
                inner: ProxyInner::Socket { root },
                repo_root,
            });
        }

        // ensure_daemon could not confirm a reachable daemon. Enforce the
        // sole-owner invariant before the direct-open last resort: if a daemon
        // PROCESS is alive, it holds the store's exclusive lock. Opening the
        // store directly here cannot succeed (the lock is held) and would
        // violate the invariant that nothing touches the store behind a live
        // daemon. Under a busy session — e.g. Codex spawning a fresh `mati
        // serve` per MCP call, each running ensure_daemon — a healthy daemon can
        // briefly miss a ping; retry it rather than fall to a doomed direct open
        // that surfaces a raw "LOCK is already locked".
        if Self::daemon_pid_alive(&root) {
            for backoff_ms in [50u64, 100, 200, 400, 800] {
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                if let DaemonResult::Ok(_) = daemon_result(&root, "ping", json!({})).await {
                    return Ok(Self {
                        inner: ProxyInner::Socket { root },
                        repo_root,
                    });
                }
                // The daemon exited mid-retry — no longer the lock holder, so
                // the direct-open fallback below is now legitimate.
                if !Self::daemon_pid_alive(&root) {
                    break;
                }
            }
            if Self::daemon_pid_alive(&root) {
                // A live daemon that will not answer is wedged, not gone.
                // ensure_daemon already attempted a kill + respawn; surface a
                // retryable error instead of grabbing the lock behind it.
                anyhow::bail!(
                    "mati daemon is running but not responding after retries.\n\
                     It may be busy — retry the command. If it persists: mati daemon stop"
                );
            }
        }

        // Genuinely no daemon: spawn is disabled (`cfg!(test)` or
        // `MATI_DISABLE_AUTO_SPAWN=1`) or the spawn failed AND no daemon process
        // is alive. Direct open is the only option — serialize concurrent direct
        // opens with a bounded lock-retry. Without this loop, 19 of 20 parallel
        // invocations failed with "LOCK is already locked" (smoke step 131's
        // parallel-write probe); backoff totals ~620ms (20+40+80+160+320).
        let store = open_store_with_lock_retry(cwd).await?;
        Ok(Self {
            inner: ProxyInner::Direct(store),
            repo_root,
        })
    }

    /// True when a daemon process for this store is alive (holds the lock).
    ///
    /// Reads the published daemon metadata and checks the PID with `kill(pid,0)`.
    /// Used to enforce the sole-owner invariant: never open the store directly
    /// while a daemon owns its exclusive lock.
    fn daemon_pid_alive(root: &Path) -> bool {
        mati_core::mcp::metadata::read_metadata(root)
            .map(|m| mati_core::mcp::metadata::is_pid_alive(m.pid))
            .unwrap_or(false)
    }

    /// Returns a reference to the direct store if in direct mode, or `None` if
    /// routed through the daemon socket.
    pub fn direct_store(&self) -> Option<&Store> {
        match &self.inner {
            ProxyInner::Direct(s) => Some(s),
            ProxyInner::Socket { .. } => None,
        }
    }

    /// The root repo-relative record paths resolve against.
    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    /// Read the write-sequence counter. This is a plain filesystem read — no lock needed.
    pub fn read_write_seq(&self) -> u64 {
        let root = match &self.inner {
            ProxyInner::Direct(s) => s.root.clone(),
            ProxyInner::Socket { root } => root.clone(),
        };
        std::fs::read_to_string(root.join("health_write_seq"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    /// Fetch a single record by key.
    pub async fn get(&self, key: &str) -> Result<Option<Record>> {
        match &self.inner {
            ProxyInner::Direct(s) => s.get(key).await,
            ProxyInner::Socket { root } => {
                let data = socket_read_data(
                    "get",
                    daemon_result(root, "get", json!({ "key": key })).await,
                )?;
                if data.is_null() {
                    Ok(None)
                } else {
                    Ok(Some(
                        serde_json::from_value(data)
                            .context("proxy get: failed to deserialize record")?,
                    ))
                }
            }
        }
    }

    /// Scan all records whose key starts with `prefix`.
    pub async fn scan_prefix(&self, prefix: &str) -> Result<Vec<Record>> {
        match &self.inner {
            ProxyInner::Direct(s) => s.scan_prefix(prefix).await,
            ProxyInner::Socket { root } => {
                let data = socket_read_data(
                    "scan_prefix",
                    daemon_result(root, "scan_prefix", json!({ "prefix": prefix })).await,
                )?;
                if data.is_null() {
                    Ok(vec![])
                } else {
                    Ok(serde_json::from_value(data)
                        .context("proxy scan_prefix: failed to deserialize records")?)
                }
            }
        }
    }

    /// Scan raw keys under `prefix`, without deserializing values.
    ///
    /// Unlike `scan_prefix`, this also returns keys whose values are not
    /// serialized `Record`s — e.g. `graph:edge:*` entries, which hold raw
    /// timestamp bytes. Integrity checks that enumerate edges must use this,
    /// not a keys-of-`scan_prefix` projection, or every edge looks missing.
    pub async fn scan_keys(&self, prefix: &str) -> Result<Vec<String>> {
        match &self.inner {
            ProxyInner::Direct(s) => s.scan_keys(prefix).await,
            ProxyInner::Socket { root } => {
                let data = socket_read_data(
                    "scan_keys",
                    daemon_result(root, "scan_keys", json!({ "prefix": prefix })).await,
                )?;
                if data.is_null() {
                    Ok(vec![])
                } else {
                    Ok(serde_json::from_value(data)
                        .context("proxy scan_keys: failed to deserialize keys")?)
                }
            }
        }
    }

    /// Read enforcement events along with the seq numbers the daemon could not
    /// parse. Routes through the daemon when running so the CLI does not
    /// require exclusive store access.
    ///
    /// Chain verification needs both halves: without the skips, a gap left by
    /// an unreadable event is indistinguishable from a deleted one. The daemon
    /// still serves the older bare-array `scan_enforcement_events` command for
    /// CLIs built before this one.
    pub async fn scan_enforcement_events_with_skips(
        &self,
        since_seq: u64,
        until_seq: u64,
    ) -> Result<mati_core::store::enforcement::EnforcementEventsWithSkips> {
        match &self.inner {
            ProxyInner::Direct(s) => {
                mati_core::store::enforcement::scan_enforcement_events_with_skips(
                    s, since_seq, until_seq,
                )
                .await
            }
            ProxyInner::Socket { root } => {
                let result = daemon_result(
                    root,
                    "scan_enforcement_events_with_skips",
                    json!({ "since_seq": since_seq, "until_seq": until_seq }),
                )
                .await;
                let data = socket_read_data("scan_enforcement_events_with_skips", result)?;
                if data.is_null() {
                    Ok(Default::default())
                } else {
                    Ok(serde_json::from_value(data).context(
                        "proxy scan_enforcement_events_with_skips: failed to deserialize scan",
                    )?)
                }
            }
        }
    }

    /// Read only retained enforcement events in a wall-clock window. The
    /// daemon performs a sequence-boundary binary search before reading the
    /// forward suffix.
    pub async fn scan_enforcement_events_since_ms(
        &self,
        since_ms: u64,
        until_ms: u64,
    ) -> Result<mati_core::store::enforcement::EnforcementEventScan> {
        match &self.inner {
            ProxyInner::Direct(s) => {
                mati_core::store::enforcement::scan_enforcement_events_since_ms(
                    s, since_ms, until_ms,
                )
                .await
            }
            ProxyInner::Socket { root } => {
                let result = daemon_result(
                    root,
                    "scan_enforcement_events_since_ms",
                    json!({ "since_ms": since_ms, "until_ms": until_ms }),
                )
                .await;
                let data = socket_read_data("scan_enforcement_events_since_ms", result)?;
                serde_json::from_value(data)
                    .context("proxy scan_enforcement_events_since_ms: invalid result")
            }
        }
    }

    /// Write a record. In socket mode, dispatches to the appropriate typed
    /// v2 command based on key prefix. There is no raw `put` in the v2 protocol.
    pub async fn put(&self, key: &str, record: &Record) -> Result<()> {
        match &self.inner {
            ProxyInner::Direct(s) => s.put(key, record).await,
            ProxyInner::Socket { root } => {
                use mati_core::mcp::protocol as p;

                let cmd = if key.starts_with("gotcha:") {
                    // Prefer the structured payload, but fall back to direct
                    // JSON field extraction when `payload_as::<GotchaRecord>`
                    // fails — older records or hand-imported JSON may carry a
                    // payload that's missing a required field (e.g. an older
                    // schema without `discovered_session`) yet still has a
                    // valid `rule` + `reason` string. Returning empty strings
                    // there used to surface as `daemon rejected put: rule
                    // must not be empty` on `mati import` round-trips.
                    let gotcha = record.payload_as::<mati_core::store::GotchaRecord>();
                    let payload_str_field = |name: &str| -> Option<String> {
                        record
                            .payload
                            .as_ref()
                            .and_then(|p| p.get(name))
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                    };
                    let payload_string_list = |name: &str| -> Vec<String> {
                        record
                            .payload
                            .as_ref()
                            .and_then(|p| p.get(name))
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                    .collect()
                            })
                            .unwrap_or_default()
                    };

                    // record.value is the canonical rule text — set by every
                    // write path. Use it as the final fallback when neither
                    // structured nor field-level extraction yields a rule.
                    let rule = gotcha
                        .as_ref()
                        .map(|g| g.rule.clone())
                        .filter(|s| !s.is_empty())
                        .or_else(|| payload_str_field("rule").filter(|s| !s.is_empty()))
                        .or_else(|| {
                            if record.value.is_empty() {
                                None
                            } else {
                                Some(record.value.clone())
                            }
                        })
                        .unwrap_or_default();
                    let reason = gotcha
                        .as_ref()
                        .map(|g| g.reason.clone())
                        .filter(|s| !s.is_empty())
                        .or_else(|| payload_str_field("reason"))
                        .unwrap_or_default();
                    let affected_files = gotcha
                        .as_ref()
                        .map(|g| g.affected_files.clone())
                        .filter(|v| !v.is_empty())
                        .unwrap_or_else(|| payload_string_list("affected_files"));
                    p::Command::GotchaUpsert(p::GotchaDraftInput {
                        key: key.to_string(),
                        rule,
                        reason,
                        severity: gotcha
                            .as_ref()
                            .map(|g| g.severity.clone().into())
                            .unwrap_or_default(),
                        affected_files,
                        ref_url: gotcha.as_ref().and_then(|g| g.ref_url.clone()),
                        tags: record.tags.clone(),
                        priority: record.priority.clone().into(),
                        source: match &record.source {
                            mati_core::store::RecordSource::DeveloperManual => {
                                Some("developer_manual".to_string())
                            }
                            mati_core::store::RecordSource::Import => Some("import".to_string()),
                            _ => None,
                        },
                        confirmed: gotcha.as_ref().is_some_and(|g| g.confirmed),
                    })
                } else if key.starts_with("file:") {
                    let path = key.strip_prefix("file:").unwrap_or(key);
                    p::Command::FileEnrich(p::FileEnrichInput {
                        path: path.to_string(),
                        purpose: record.value.clone(),
                        entry_points: vec![],
                        decision_keys: vec![],
                        todos: vec![],
                        tags: record.tags.clone(),
                        priority: p::Priority::Normal,
                    })
                } else if key.starts_with("decision:") {
                    let slug = key.strip_prefix("decision:").unwrap_or(key);
                    let payload = record.payload.as_ref().cloned().unwrap_or(json!({}));
                    p::Command::DecisionUpsert(p::DecisionUpsertInput {
                        slug: slug.to_string(),
                        value: record.value.clone(),
                        summary: payload
                            .get("summary")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        rationale: payload
                            .get("rationale")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        tags: record.tags.clone(),
                        priority: p::Priority::Normal,
                    })
                } else if key.starts_with("dev_note:") {
                    p::Command::DevNoteUpsert(p::DevNoteUpsertInput {
                        key: Some(key.to_string()),
                        text: record.value.clone(),
                        tags: record.tags.clone(),
                        priority: record.priority.clone().into(),
                    })
                } else {
                    // Reject unsupported namespaces — never fabricate a
                    // DevNote from an unrecognised key prefix. Callers that
                    // write advisory caches (analytics:*) use `let _ =` and
                    // will silently skip the write in socket mode.
                    anyhow::bail!(
                        "StoreProxy::put: unsupported namespace in socket mode: {key}\n\
                         Supported: gotcha:*, file:*, decision:*, dev_note:*"
                    );
                };

                match daemon_v2(root, cmd).await {
                    DaemonResult::Ok(resp) => {
                        if resp.get("ok") == Some(&serde_json::Value::Bool(true)) {
                            Ok(())
                        } else {
                            let err = resp
                                .get("error")
                                .and_then(|v| v.as_str())
                                .unwrap_or("(no message returned)");
                            anyhow::bail!(
                                "daemon rejected put: {err}\n\
                                 If this persists, restart the daemon: \
                                 `mati daemon stop && mati daemon start`"
                            )
                        }
                    }
                    other => Err(socket_read_error("put", other)),
                }
            }
        }
    }

    /// Mark the gotcha index dirty after a best-effort link/edge sync failure.
    #[allow(dead_code)]
    ///
    /// Works in both direct and socket modes so callers can preserve the
    /// repair/status observability contract without needing raw store access.
    pub async fn mark_dirty(&self, gotcha_key: &str, cause: &str) -> Result<()> {
        match &self.inner {
            ProxyInner::Direct(store) => {
                mati_core::store::repair::mark_dirty(store, gotcha_key, cause).await;
                Ok(())
            }
            ProxyInner::Socket { .. } => {
                // In socket mode the daemon manages gotcha consistency
                // (write + file-link sync + graph edges) atomically. Client-side
                // dirty markers are unnecessary — the daemon's own repair path
                // handles any internal failures. The analytics:* key used by
                // DIRTY_MARKER_KEY is not a supported socket-mode namespace.
                tracing::debug!(
                    "mark_dirty({gotcha_key}): skipped in socket mode — \
                     daemon manages its own consistency"
                );
                Ok(())
            }
        }
    }

    /// Record a consultation receipt for a key.
    pub async fn log_hit(&self, key: &str) -> Result<()> {
        self.record_hit(key, None).await
    }

    /// Record that the caller was shown `key`'s record. The receipt carries
    /// `MemGet`, so it satisfies a policy whose `requires.via` accepts it —
    /// which is how a shell session unlocks a `mati protect` path.
    pub async fn consult(&self, key: &str) -> Result<()> {
        self.record_hit(key, Some(mati_core::store::ReceiptSource::MemGet))
            .await
    }

    async fn record_hit(
        &self,
        key: &str,
        source: Option<mati_core::store::ReceiptSource>,
    ) -> Result<()> {
        // Scope the receipt to the caller's worktree so it satisfies the
        // worktree-scoped file gate, which derives the same tag from its cwd.
        // No agent_id at the CLI layer — this is a main-thread consultation.
        let scope = std::env::current_dir()
            .ok()
            .and_then(|cwd| mati_core::store::session::worktree_scope_tag(&cwd));
        match &self.inner {
            ProxyInner::Direct(store) => {
                mati_core::store::session::log_hit(store, key, scope.as_deref(), source).await
            }
            ProxyInner::Socket { root } => {
                let cmd = mati_core::mcp::protocol::Command::ConsultationHit(
                    mati_core::mcp::protocol::ConsultationHitInput {
                        key: key.to_string(),
                        capture_fingerprint: true,
                        actor: scope,
                        session_id: None,
                        agent_id: None,
                        decision_basis_hash: None,
                        source,
                    },
                );
                match daemon_v2(root, cmd).await {
                    DaemonResult::Ok(_) => Ok(()),
                    other => Err(socket_read_error("consultation_hit", other)),
                }
            }
        }
    }

    /// Bulk-import records, preserving every field. Routes through the
    /// typed `RecordImport` v2 command in socket mode (one round-trip per
    /// chunk of 200 records) and the atomic batch path in direct mode.
    /// Returns `(imported, skipped)` counts.
    ///
    /// Use this for `mati import` / `mati export` round-trips — the semantic
    /// upsert commands (`GotchaUpsert` etc.) reset `confirmed`, recompute
    /// confidence, and reject records missing required fields, all of which
    /// turn a round-trip into a destructive rewrite.
    pub async fn import_records(&self, records: &[Record]) -> Result<(u64, u64)> {
        match &self.inner {
            ProxyInner::Direct(store) => {
                // Partition out sessions-tree records (analytics/audit/etc.)
                // and unsupported prefixes so `put_batch` doesn't reject the
                // whole batch on a stray record.
                let valid_prefixes = [
                    "gotcha:",
                    "decision:",
                    "dev_note:",
                    "file:",
                    "stage:",
                    "dep:",
                    // Policies are user-authored source of truth and belong in a
                    // backup. show::deactivate_imported_policies lands them at stage
                    // off, so a restore never silently starts enforcing.
                    "policy:",
                ];
                let mut accepted: Vec<(&str, &Record)> = Vec::with_capacity(records.len());
                let mut skipped: u64 = 0;
                for r in records {
                    let key_str = r.key.as_str();
                    let prefix_ok = valid_prefixes.iter().any(|p| key_str.starts_with(p));
                    let immediate = matches!(
                        mati_core::store::Durability::for_key(key_str),
                        mati_core::store::Durability::Immediate
                    );
                    if prefix_ok && immediate {
                        accepted.push((key_str, r));
                    } else {
                        skipped += 1;
                    }
                }
                store.put_batch(&accepted).await?;
                Ok((accepted.len() as u64, skipped))
            }
            ProxyInner::Socket { root } => {
                use mati_core::mcp::protocol as p;
                // Build chunks that stay under the daemon's `MAX_FRAME_SIZE`
                // (65,536 bytes). A typical knowledge record serializes to
                // ~500–2,000 bytes once JSON-encoded; bounding by 48 KiB
                // (leaving ~16 KiB headroom for the request envelope, audit
                // metadata, and base64 expansion of binary payloads) keeps
                // every chunk well under the wire limit without per-record
                // size measurement. Falls back to a single record per chunk
                // if any record is itself oversized — those individual
                // failures will surface as daemon errors on that one chunk
                // rather than wedging the whole import.
                const FRAME_BUDGET: usize = 48 * 1024;
                const MIN_CHUNK: usize = 1;

                let mut imported: u64 = 0;
                let mut skipped: u64 = 0;
                let mut i = 0;
                while i < records.len() {
                    let mut size_so_far: usize = 0;
                    let mut j = i;
                    while j < records.len() {
                        let est = serde_json::to_vec(&records[j])
                            .map(|v| v.len() + 8)
                            .unwrap_or(2048);
                        // Always include at least MIN_CHUNK records, even if
                        // the first record alone exceeds FRAME_BUDGET.
                        if j > i && size_so_far + est > FRAME_BUDGET {
                            break;
                        }
                        size_so_far += est;
                        j += 1;
                        if j - i >= 64 {
                            // Hard cap on records per chunk so a pathological
                            // input of tiny records can't construct a frame
                            // that's borderline-oversized once envelope is
                            // added.
                            break;
                        }
                        if j == i + MIN_CHUNK && size_so_far > FRAME_BUDGET {
                            break;
                        }
                    }
                    let chunk = records[i..j].to_vec();
                    i = j;

                    let cmd = p::Command::RecordImport(p::RecordImportInput { records: chunk });
                    match daemon_v2(root, cmd).await {
                        DaemonResult::Ok(resp) => {
                            if resp.get("ok") == Some(&serde_json::Value::Bool(true)) {
                                // The daemon handler's payload is nested under
                                // `data` by `send_v2_raw`; read the counts from
                                // there, not the envelope top level (reading the
                                // top level always yields 0/0 — the records still
                                // import, but the reported count is wrong).
                                let data = resp.get("data");
                                imported += data
                                    .and_then(|d| d.get("imported"))
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);
                                skipped += data
                                    .and_then(|d| d.get("skipped"))
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);
                            } else {
                                let err = resp
                                    .get("error")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("unknown");
                                anyhow::bail!("daemon rejected record_import: {err}");
                            }
                        }
                        other => return Err(socket_read_error("record_import", other)),
                    }
                }
                Ok((imported, skipped))
            }
        }
    }

    /// Confirm a gotcha record — sets confirmed=true, syncs file links.
    ///
    /// Works in both direct and socket modes. The confirm logic (setting
    /// confirmed=true, bumping confidence, syncing file-record gotcha_keys)
    /// runs through `confirm_gotcha` which uses `self.get`/`self.put` — both
    /// of which route correctly through the proxy.
    pub async fn gotcha_confirm(&self, key: &str) -> Result<()> {
        super::gotcha::confirm_gotcha(self, key).await
    }

    /// Propagate confirmation_count to file records linked to a confirmed gotcha.
    ///
    /// In direct mode, delegates to `propagate_confirmation_to_files` which
    /// writes via `store.put` without going through `FileEnrich`.
    ///
    /// In socket mode, this is a no-op: the daemon's `handle_gotcha_confirm`
    /// stages `compute_confirmation_propagation` inside the same
    /// `transact_knowledge` call that writes the confirmed gotcha, so
    /// propagation is already atomic and complete by the time the client
    /// returns. A redundant round-trip here would route through `FileEnrich`,
    /// which rejects Layer 0 stubs (empty purpose) and would also reset
    /// `confirmation_count` to its for-new-record default.
    pub async fn propagate_confirmation(&self, affected_files: &[String]) {
        match &self.inner {
            ProxyInner::Direct(store) => {
                mati_core::store::gotcha_ops::propagate_confirmation_to_files(
                    store,
                    affected_files,
                )
                .await;
            }
            ProxyInner::Socket { .. } => {
                // Daemon path already propagated atomically — nothing to do.
            }
        }
    }

    /// Write a gotcha record with file-link sync and graph edges.
    ///
    /// In direct mode, delegates to `apply_gotcha_write`.
    /// In socket mode, sends a typed `GotchaUpsert` v2 command.
    pub async fn gotcha_write(
        &self,
        record: &Record,
        old_files: &[String],
        new_files: &[String],
        is_new: bool,
    ) -> Result<()> {
        match &self.inner {
            ProxyInner::Direct(store) => {
                mati_core::store::gotcha_ops::apply_gotcha_write(
                    store,
                    &self.repo_root,
                    record,
                    old_files,
                    new_files,
                    is_new,
                )
                .await
            }
            ProxyInner::Socket { root } => {
                use mati_core::mcp::protocol as p;
                let gotcha = record
                    .payload_as::<mati_core::store::GotchaRecord>()
                    .unwrap_or(mati_core::store::GotchaRecord {
                        rule: record.value.clone(),
                        reason: String::new(),
                        severity: mati_core::store::Priority::Normal,
                        affected_files: new_files.to_vec(),
                        ref_url: None,
                        discovered_session: 0,
                        confirmed: false,
                        confirmed_content: Default::default(),
                    });
                let source = match &record.source {
                    mati_core::store::RecordSource::DeveloperManual => {
                        Some("developer_manual".to_string())
                    }
                    mati_core::store::RecordSource::Import => Some("import".to_string()),
                    _ => None,
                };
                let cmd = p::Command::GotchaUpsert(p::GotchaDraftInput {
                    key: record.key.clone(),
                    rule: gotcha.rule,
                    reason: gotcha.reason,
                    severity: gotcha.severity.into(),
                    affected_files: new_files.to_vec(),
                    ref_url: gotcha.ref_url,
                    tags: record.tags.clone(),
                    priority: record.priority.clone().into(),
                    source,
                    confirmed: gotcha.confirmed,
                });
                match daemon_v2(root, cmd).await {
                    DaemonResult::Ok(resp) => {
                        if resp.get("ok") == Some(&serde_json::Value::Bool(true)) {
                            Ok(())
                        } else {
                            let err = resp
                                .get("error")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown");
                            anyhow::bail!("daemon gotcha_upsert failed: {err}")
                        }
                    }
                    other => Err(socket_read_error("gotcha_upsert", other)),
                }
            }
        }
    }

    /// Mutate a local policy through the canonical policy_ops path.
    ///
    /// Socket mode sends the operation to the daemon; direct mode calls the
    /// same store operation locally when no daemon owns the store.
    pub async fn policy_write(
        &self,
        op: mati_core::mcp::protocol::PolicyWriteOp,
        key: &str,
        policy: Option<&mati_core::store::PolicyRecord>,
    ) -> Result<()> {
        use mati_core::mcp::protocol as p;

        match &self.inner {
            ProxyInner::Direct(store) => match op {
                p::PolicyWriteOp::Create => {
                    let policy =
                        policy.ok_or_else(|| anyhow::anyhow!("policy is required for create"))?;
                    mati_core::store::policy_ops::create(store, key, policy).await
                }
                p::PolicyWriteOp::Edit => {
                    let policy =
                        policy.ok_or_else(|| anyhow::anyhow!("policy is required for edit"))?;
                    mati_core::store::policy_ops::edit(store, key, policy).await
                }
                p::PolicyWriteOp::Enable => {
                    mati_core::store::policy_ops::set_stage(
                        store,
                        key,
                        mati_core::store::PolicyStage::Enforce,
                    )
                    .await
                }
                p::PolicyWriteOp::Disable => {
                    mati_core::store::policy_ops::set_stage(
                        store,
                        key,
                        mati_core::store::PolicyStage::Off,
                    )
                    .await
                }
                p::PolicyWriteOp::Stage => {
                    let stage = policy
                        .map(|policy| policy.stage)
                        .ok_or_else(|| anyhow::anyhow!("stage is required"))?;
                    mati_core::store::policy_ops::set_stage(store, key, stage).await
                }
                p::PolicyWriteOp::Delete => mati_core::store::policy_ops::delete(store, key).await,
            },
            ProxyInner::Socket { root } => {
                let cmd = p::Command::PolicyWrite(p::PolicyWriteInput {
                    op,
                    key: key.to_string(),
                    policy: policy.cloned(),
                    stage: policy.map(|policy| policy.stage),
                });
                interpret_policy_write_ack(daemon_v2(root, cmd).await)
            }
        }
    }

    /// Evaluate an action against local policies and check block receipts.
    pub async fn policy_evaluate(
        &self,
        action: &mati_core::hooks::decide::Action,
        actor: Option<&str>,
    ) -> Result<Vec<mati_core::mcp::protocol::PolicyVerdict>> {
        use mati_core::hooks::policy_match::PolicyMatcherSet;
        use mati_core::mcp::protocol as p;
        use mati_core::store::PolicyMode;

        match &self.inner {
            ProxyInner::Direct(store) => {
                let records = store.scan_prefix("policy:").await?;
                let strict = matches!(
                    mati_core::store::enforcement::get_policy_mode(store).await,
                    mati_core::store::enforcement::EnforcementMode::Strict
                );
                let matcher = PolicyMatcherSet::from_records_lenient(&records);
                let matched = matcher.matches(action);
                let mut verdicts = Vec::with_capacity(matched.len());
                for matched in matched {
                    let policy = matched.policy;
                    let satisfied = match policy.mode {
                        PolicyMode::Steer => true,
                        PolicyMode::Block => {
                            if policy.requires.freshness.fingerprint {
                                mati_core::store::session::check_consulted_recent_fingerprinted_with_sources(
                                    store,
                                    &policy.requires.key,
                                    policy.requires.freshness.ttl_secs,
                                    actor,
                                    &policy.requires.via,
                                )
                                .await?
                            } else {
                                mati_core::store::session::check_consulted_recent_with_sources(
                                    store,
                                    &policy.requires.key,
                                    policy.requires.freshness.ttl_secs,
                                    actor,
                                    &policy.requires.via,
                                )
                                .await?
                            }
                        }
                    };
                    let paths: Vec<String> = action
                        .target_path
                        .iter()
                        .chain(action.files.iter())
                        .cloned()
                        .collect();
                    let content = policy
                        .deny_if
                        .as_ref()
                        .map_or(mati_core::store::ContentOutcome::None, |predicate| {
                            predicate.outcome(&action.argv, &paths, policy.mode)
                        });
                    let require_content = policy
                        .require
                        .as_ref()
                        .map_or(mati_core::store::ContentOutcome::None, |predicate| {
                            predicate.require_outcome(&action.argv, &paths, policy.mode)
                        });
                    verdicts.push(p::PolicyVerdict {
                        key: matched.key.to_string(),
                        stage: policy.stage,
                        mode: policy.mode,
                        rule: policy.rule.clone(),
                        reason: policy.reason.clone(),
                        severity: policy.severity.clone(),
                        requires_key: policy.requires.key.clone(),
                        via: policy.requires.via.clone(),
                        satisfied,
                        strict,
                        content,
                        require_content,
                    });
                }
                Ok(verdicts)
            }
            ProxyInner::Socket { root } => {
                let cmd = p::Command::PolicyEvaluate(p::PolicyEvaluateInput {
                    action: action.clone(),
                    actor: actor.map(str::to_string),
                    raw_command: None,
                });
                match daemon_v2(root, cmd).await {
                    DaemonResult::Ok(resp) => {
                        if resp.get("ok") == Some(&serde_json::Value::Bool(true)) {
                            let result: p::PolicyEvaluateResult = serde_json::from_value(
                                resp.get("data").cloned().unwrap_or_default(),
                            )
                            .context("daemon policy_evaluate returned invalid data")?;
                            Ok(result.verdicts)
                        } else {
                            let error = resp
                                .get("error")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown");
                            anyhow::bail!("daemon policy_evaluate failed: {error}")
                        }
                    }
                    other => Err(socket_read_error("policy_evaluate", other)),
                }
            }
        }
    }

    /// Tombstone a gotcha and remove its graph edges.
    ///
    /// In direct mode, delegates to `apply_gotcha_tombstone`.
    /// In socket mode, sends a typed `GotchaTombstone` v2 command.
    pub async fn gotcha_tombstone(&self, key: &str, affected_files: &[String]) -> Result<()> {
        match &self.inner {
            ProxyInner::Direct(store) => {
                mati_core::store::gotcha_ops::apply_gotcha_tombstone(store, key, affected_files)
                    .await
            }
            ProxyInner::Socket { root } => {
                let cmd = mati_core::mcp::protocol::Command::GotchaTombstone(
                    mati_core::mcp::protocol::GotchaTombstoneInput {
                        key: key.to_string(),
                    },
                );
                match daemon_v2(root, cmd).await {
                    DaemonResult::Ok(resp) => {
                        if resp.get("ok") == Some(&serde_json::Value::Bool(true)) {
                            Ok(())
                        } else {
                            let err = resp
                                .get("error")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown");
                            anyhow::bail!("daemon gotcha_tombstone failed: {err}")
                        }
                    }
                    other => Err(socket_read_error("gotcha_tombstone", other)),
                }
            }
        }
    }

    /// Persist a confirmed gotcha record with file-link sync in direct mode.
    ///
    /// Records a `ControlChanged::Confirmed` enforcement event — used instead
    /// of `gotcha_write` so confirmations show up as `Confirmed` in the audit
    /// stream instead of generic `Updated`. No-op in socket mode; socket mode
    /// uses [`Self::daemon_gotcha_confirm`] which the daemon handler audits.
    pub async fn gotcha_confirm_direct(
        &self,
        record: &Record,
        affected_files: &[String],
    ) -> Result<()> {
        match &self.inner {
            ProxyInner::Direct(store) => {
                mati_core::store::gotcha_ops::apply_gotcha_confirm(
                    store,
                    &self.repo_root,
                    record,
                    affected_files,
                )
                .await
            }
            ProxyInner::Socket { .. } => Ok(()),
        }
    }

    /// Best-effort: record an L3 sandbox-floor change as an
    /// `EnforcementConfigChanged` event, in either mode. Direct mode records
    /// straight to the store; socket mode sends a `SandboxAudit` command so the
    /// event still lands when a daemon holds the store. Never fails the caller.
    pub async fn record_sandbox_audit(&self, new_value: &str, reason: &str) {
        const SETTING: &str = "sandbox.floor";
        match &self.inner {
            ProxyInner::Direct(store) => {
                let _ = mati_core::store::enforcement::record_event(
                    store,
                    mati_core::store::enforcement::EnforcementEventType::EnforcementConfigChanged {
                        setting: SETTING.to_string(),
                        old_value: String::new(),
                        new_value: new_value.to_string(),
                    },
                    mati_core::store::enforcement::SubjectKind::Config,
                    SETTING.to_string(),
                    "cli".to_string(),
                    None,
                    reason.to_string(),
                    None,
                )
                .await;
            }
            ProxyInner::Socket { root } => {
                use mati_core::mcp::protocol as p;
                let cmd = p::Command::SandboxAudit(p::SandboxAuditInput {
                    setting: SETTING.to_string(),
                    old_value: String::new(),
                    new_value: new_value.to_string(),
                    reason: reason.to_string(),
                });
                let _ = daemon_v2(root, cmd).await;
            }
        }
    }

    /// Read a runtime config value (e.g. `audit.write_durability`).
    ///
    /// Routes through the daemon when running so `mati config get` works
    /// during MCP sessions without needing exclusive store access.
    pub async fn config_get(&self, key: &str) -> Result<String> {
        use mati_core::mcp::protocol as p;
        use mati_core::store::enforcement::{
            get_enforcement_mode, get_policy_mode, get_retention_days, EnforcementMode,
        };

        match &self.inner {
            ProxyInner::Direct(store) => match key {
                "audit.write_durability" => Ok(match get_enforcement_mode(store).await {
                    EnforcementMode::Advisory => "best_effort".to_string(),
                    EnforcementMode::Strict => "strict".to_string(),
                }),
                "enforcement.retention" => Ok(get_retention_days(store).await.to_string()),
                "policy.mode" => Ok(match get_policy_mode(store).await {
                    EnforcementMode::Advisory => "advisory".to_string(),
                    EnforcementMode::Strict => "strict".to_string(),
                }),
                other => anyhow::bail!(
                    "unknown config key: {other}\n\
                     Valid keys: audit.write_durability, enforcement.retention, policy.mode"
                ),
            },
            ProxyInner::Socket { root } => {
                let cmd = p::Command::ConfigGet(p::ConfigGetInput {
                    key: key.to_string(),
                });
                match daemon_v2(root, cmd).await {
                    DaemonResult::Ok(resp) => {
                        if resp.get("ok") == Some(&serde_json::Value::Bool(true)) {
                            let data = resp.get("data").and_then(|v| v.as_str()).unwrap_or("");
                            Ok(data.to_string())
                        } else {
                            let err = resp
                                .get("error")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown");
                            anyhow::bail!("{err}")
                        }
                    }
                    other => Err(socket_read_error("config_get", other)),
                }
            }
        }
    }

    /// Write a runtime config value. Returns the previous value as a string
    /// (e.g. `"advisory"` → previous mode label) for callers that want to
    /// report a transition. Empty string when there is no meaningful prior
    /// value (e.g. retention writes don't surface the old number).
    pub async fn config_set(&self, key: &str, value: &str) -> Result<String> {
        use mati_core::mcp::protocol as p;
        use mati_core::store::enforcement::{
            set_enforcement_mode, set_policy_mode, set_retention_days, EnforcementMode,
        };

        match &self.inner {
            ProxyInner::Direct(store) => match key {
                "audit.write_durability" => {
                    let mode = match value {
                        "best_effort" => EnforcementMode::Advisory,
                        "strict" => EnforcementMode::Strict,
                        other => anyhow::bail!(
                            "invalid audit.write_durability: {other}\n\
                             Valid values: best_effort, strict"
                        ),
                    };
                    let old = set_enforcement_mode(store, mode).await?;
                    Ok(match old {
                        EnforcementMode::Advisory => "best_effort".to_string(),
                        EnforcementMode::Strict => "strict".to_string(),
                    })
                }
                "enforcement.retention" => {
                    let days: u64 = value.parse().map_err(|_| {
                        anyhow::anyhow!("invalid retention value: {value} (expected integer days)")
                    })?;
                    if days == 0 {
                        anyhow::bail!("retention must be at least 1 day");
                    }
                    set_retention_days(store, days).await?;
                    Ok(String::new())
                }
                "policy.mode" => {
                    let mode = match value {
                        "advisory" => EnforcementMode::Advisory,
                        "strict" => EnforcementMode::Strict,
                        other => anyhow::bail!(
                            "invalid policy.mode: {other}\nValid values: advisory, strict"
                        ),
                    };
                    let old = set_policy_mode(store, mode).await?;
                    Ok(match old {
                        EnforcementMode::Advisory => "advisory".to_string(),
                        EnforcementMode::Strict => "strict".to_string(),
                    })
                }
                other => anyhow::bail!(
                    "unknown config key: {other}\n\
                     Valid keys: audit.write_durability, enforcement.retention, policy.mode"
                ),
            },
            ProxyInner::Socket { root } => {
                let cmd = p::Command::ConfigSet(p::ConfigSetInput {
                    key: key.to_string(),
                    value: value.to_string(),
                });
                match daemon_v2(root, cmd).await {
                    DaemonResult::Ok(resp) => {
                        if resp.get("ok") == Some(&serde_json::Value::Bool(true)) {
                            let old = resp
                                .get("data")
                                .and_then(|d| d.get("old"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            Ok(old)
                        } else {
                            let err = resp
                                .get("error")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown");
                            anyhow::bail!("{err}")
                        }
                    }
                    other => Err(socket_read_error("config_set", other)),
                }
            }
        }
    }

    /// Send a `GotchaConfirm` v2 command to the daemon.
    ///
    /// Only used in socket mode. The daemon's native handler atomically sets
    /// `DeveloperManual` source, 0.80 confidence, and file-link updates.
    /// In direct mode this is a no-op — the caller handles local writes.
    pub async fn daemon_gotcha_confirm(&self, key: &str) -> Result<()> {
        match &self.inner {
            ProxyInner::Direct(_) => Ok(()),
            ProxyInner::Socket { root } => {
                let cmd = mati_core::mcp::protocol::Command::GotchaConfirm(
                    mati_core::mcp::protocol::GotchaConfirmInput {
                        key: key.to_string(),
                        via_elicitation: false,
                    },
                );
                match daemon_v2(root, cmd).await {
                    DaemonResult::Ok(resp) => {
                        if resp.get("ok") == Some(&serde_json::Value::Bool(true)) {
                            Ok(())
                        } else {
                            let err = resp
                                .get("error")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown");
                            anyhow::bail!("daemon gotcha_confirm failed: {err}")
                        }
                    }
                    other => Err(socket_read_error("gotcha_confirm", other)),
                }
            }
        }
    }

    /// Version history for a single key, newest first.
    pub async fn history(&self, key: &str, limit: usize) -> Result<Vec<HistoryEntry>> {
        match &self.inner {
            ProxyInner::Direct(s) => s.history(key, limit),
            ProxyInner::Socket { root } => {
                let data = socket_read_data(
                    "history",
                    daemon_result(root, "history", json!({ "key": key, "limit": limit })).await,
                )?;
                Ok(serde_json::from_value(data)
                    .context("proxy history: failed to deserialize entries")?)
            }
        }
    }

    /// Version history for a single key since `since_ts`, newest first.
    pub async fn history_since(
        &self,
        key: &str,
        since_ts: u64,
        limit: usize,
    ) -> Result<Vec<HistoryEntry>> {
        match &self.inner {
            ProxyInner::Direct(s) => s.history_since(key, since_ts, limit),
            ProxyInner::Socket { root } => {
                let result = daemon_result(
                    root,
                    "history_since",
                    json!({ "key": key, "since_ts": since_ts, "limit": limit }),
                )
                .await;
                let data = socket_read_data("history_since", result)?;
                Ok(serde_json::from_value(data)
                    .context("proxy history_since: failed to deserialize entries")?)
            }
        }
    }

    /// All records updated since `since_ts` (seconds), newest first.
    ///
    /// Implemented via `scan_prefix` so it works in both direct and socket modes.
    pub async fn records_since(&self, since_ts: u64, limit: usize) -> Result<Vec<Record>> {
        let namespaces = &[
            "gotcha:",
            "decision:",
            "file:",
            "stage:",
            "dev_note:",
            "dep:",
        ];
        let mut results: Vec<Record> = Vec::new();
        for ns in namespaces {
            let records = self.scan_prefix(ns).await?;
            for r in records {
                if r.updated_at >= since_ts {
                    results.push(r);
                }
            }
        }
        results.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| a.key.cmp(&b.key))
        });
        if limit > 0 && results.len() > limit {
            results.truncate(limit);
        }
        Ok(results)
    }

    /// Consume the proxy to get a direct `Store`. Panics in socket mode.
    /// Only use when you KNOW you're in direct mode (e.g., after checking `is_direct()`).
    pub fn into_store(self) -> Store {
        match self.inner {
            ProxyInner::Direct(s) => s,
            ProxyInner::Socket { .. } => panic!("StoreProxy::into_store called in socket mode"),
        }
    }

    pub fn is_direct(&self) -> bool {
        matches!(self.inner, ProxyInner::Direct(_))
    }

    pub async fn close(self) -> Result<()> {
        match self.inner {
            ProxyInner::Direct(s) => s.close().await,
            ProxyInner::Socket { .. } => Ok(()),
        }
    }

    /// Close the proxy, preserving an existing operation error if present.
    ///
    /// If the operation succeeded, propagate any close error.
    /// If the operation failed, best-effort close and return the original error.
    /// This prevents `proxy.close().await?` from masking the real failure.
    pub async fn close_with_result<T>(self, result: Result<T>) -> Result<T> {
        match &result {
            Ok(_) => {
                self.close().await?;
                result
            }
            Err(_) => {
                let _ = self.close().await;
                result
            }
        }
    }
}

/// `StoreProxy` exposes the read primitives `mati doctor`'s integrity checks
/// need, so they run via the daemon socket when one holds the lock.
impl mati_core::store::repair::RepairReader for StoreProxy {
    async fn get(&self, key: &str) -> Result<Option<Record>> {
        StoreProxy::get(self, key).await
    }
    async fn scan_prefix(&self, prefix: &str) -> Result<Vec<Record>> {
        StoreProxy::scan_prefix(self, prefix).await
    }
    async fn scan_keys(&self, prefix: &str) -> Result<Vec<String>> {
        StoreProxy::scan_keys(self, prefix).await
    }
}

/// Open `Store` with bounded retries on SurrealKV lock contention.
///
/// Used only in direct-mode (no daemon). On lock contention, sleep for
/// a randomized 30–120ms (jitter prevents thundering herd) and retry,
/// up to a total budget of ~15 seconds. A burst of 20 parallel CLI
/// invocations each holds the lock for ~300–500ms (process spin-up +
/// store open + quality scoring + record + graph edges); worst-case
/// serial time for 20 writes is ~10s, comfortably under the budget.
/// The daemon path remains the recommended production configuration —
/// this is purely a safety net for ad-hoc parallel CLI usage.
///
/// Non-contention errors return immediately.
async fn open_store_with_lock_retry(cwd: &Path) -> Result<Store> {
    use std::time::{Duration, Instant};
    const TOTAL_BUDGET: Duration = Duration::from_secs(15);
    let start = Instant::now();
    loop {
        match Store::open(cwd).await {
            Ok(s) => return Ok(s),
            Err(err) => {
                // The raw SurrealKV "already locked" error sits in the
                // cause chain; the top-level anyhow message added by
                // `open_knowledge_tree` (`src/store/db/tree.rs:41`) is just
                // "failed to open knowledge.db". `format!("{err}")` only
                // renders the top-level — walk the chain via `err.chain()`
                // so we actually see the lock-contention text.
                let is_lock = err.chain().any(|e| {
                    let s = e.to_string();
                    s.contains("already locked")
                        || s.contains("WouldBlock")
                        || s.contains("holds the lock")
                });
                if !is_lock || start.elapsed() >= TOTAL_BUDGET {
                    return Err(err);
                }
                // Pseudo-random jitter without an extra dep — avoid the
                // thundering-herd case where 19 retries wake up at the
                // same instant and re-collide. A nanosecond-keyed jitter
                // is plenty of entropy for the inter-process spread we
                // need (10s of µs of variance is already more than the
                // critical section width).
                let nanos = start.elapsed().subsec_nanos() as u64;
                let jitter_ms = 30 + (nanos % 90); // 30–119ms
                tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
            }
        }
    }
}

/// Extract the `data` value from a read's daemon result, turning a daemon-side
/// error envelope (`{ok:false}`) into an `Err` instead of a silent null/empty
/// read. A legitimate "record not found" comes back as `{ok:true, data:null}`
/// (socket_dispatch's `get` arm), so only a real error reaches the bail — this
/// is what keeps a `session_mismatch` from masquerading as "not found".
fn socket_read_data(op: &str, result: DaemonResult) -> Result<serde_json::Value> {
    match result {
        DaemonResult::Ok(v) => {
            if v.get("ok") == Some(&serde_json::Value::Bool(false)) {
                let code = v.get("code").and_then(|c| c.as_str()).unwrap_or("internal");
                let message = v
                    .get("error")
                    .and_then(|m| m.as_str())
                    .unwrap_or("unknown error");
                anyhow::bail!("mati daemon returned an error for '{op}' read [{code}]: {message}");
            }
            Ok(v.get("data").cloned().unwrap_or(serde_json::Value::Null))
        }
        other => Err(socket_read_error(op, other)),
    }
}

fn socket_read_error(op: &str, result: DaemonResult) -> anyhow::Error {
    let detail = match result {
        DaemonResult::NotRunning => "daemon stopped",
        DaemonResult::StaleSocket => "daemon socket became stale",
        DaemonResult::Unresponsive => "daemon did not respond",
        DaemonResult::PermissionDenied => {
            "connection was denied (a sandbox may be blocking the daemon socket)"
        }
        DaemonResult::Ok(_) => unreachable!("socket_read_error only handles non-ok daemon results"),
    };
    anyhow::anyhow!(
        "mati daemon {detail} while handling '{op}' read; retry after restarting the daemon"
    )
}

fn socket_write_error(op: &str, result: DaemonResult) -> anyhow::Error {
    let detail = match result {
        DaemonResult::NotRunning => "daemon stopped",
        DaemonResult::StaleSocket => "daemon socket became stale",
        DaemonResult::Unresponsive => "daemon did not respond",
        DaemonResult::PermissionDenied => {
            "connection was denied (a sandbox may be blocking the daemon socket)"
        }
        DaemonResult::Ok(_) => {
            unreachable!("socket_write_error only handles non-ok daemon results")
        }
    };
    anyhow::anyhow!("mati daemon {detail} while handling '{op}'; retry after restarting the daemon")
}

/// Interpret a daemon `policy_write` response (as normalized by `daemon_v2` into
/// `{"ok":bool,...}`) into a unit result, translating a version-skew rejection
/// from an older daemon into an actionable hint.
fn interpret_policy_write_ack(result: DaemonResult) -> Result<()> {
    match result {
        DaemonResult::Ok(resp) => {
            if resp.get("ok") == Some(&serde_json::Value::Bool(true)) {
                Ok(())
            } else {
                let code = resp.get("code").and_then(|v| v.as_str());
                let error = resp
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                if matches!(code, Some("malformed_request" | "version_mismatch")) {
                    anyhow::bail!(
                        "this daemon predates policy authoring; run `mati daemon stop` and retry"
                    )
                }
                anyhow::bail!("daemon policy_write failed: {error}")
            }
        }
        other => Err(socket_write_error("policy_write", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_write_ack_accepts_ok() {
        let ack = interpret_policy_write_ack(DaemonResult::Ok(
            serde_json::json!({"ok": true, "v": 2, "data": null}),
        ));
        assert!(ack.is_ok());
    }

    #[test]
    fn policy_write_ack_maps_version_skew_to_hint() {
        for code in ["malformed_request", "version_mismatch"] {
            let err = interpret_policy_write_ack(DaemonResult::Ok(
                serde_json::json!({"ok": false, "code": code, "error": "unknown command"}),
            ))
            .unwrap_err();
            assert!(
                err.to_string().contains("predates policy authoring"),
                "code {code} should map to the version-skew hint, got: {err}"
            );
        }
    }

    #[test]
    fn policy_write_ack_surfaces_generic_daemon_error() {
        let err = interpret_policy_write_ack(DaemonResult::Ok(
            serde_json::json!({"ok": false, "code": "store_error", "error": "boom"}),
        ))
        .unwrap_err();
        assert!(err.to_string().contains("daemon policy_write failed: boom"));
    }

    #[test]
    fn socket_read_data_surfaces_daemon_error_envelope() {
        // A daemon-side error ({ok:false}) must become an Err, not a silent
        // null read — otherwise a session_mismatch reads back as "not found".
        let err = socket_read_data(
            "get",
            DaemonResult::Ok(serde_json::json!({
                "ok": false, "v": 2, "code": "session_mismatch", "error": "boom"
            })),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("get"), "op named: {msg}");
        assert!(msg.contains("session_mismatch"), "code surfaced: {msg}");
        assert!(msg.contains("boom"), "message surfaced: {msg}");
    }

    #[test]
    fn socket_read_data_passes_through_null_not_found() {
        // A legitimate "record not found" is {ok:true, data:null} and must
        // stay a null read, not become an error.
        let data = socket_read_data(
            "get",
            DaemonResult::Ok(serde_json::json!({"ok": true, "v": 2, "data": null})),
        )
        .unwrap();
        assert!(data.is_null(), "not-found stays a null read, got {data:?}");
    }

    #[test]
    fn policy_write_ack_reports_unreachable_daemon() {
        let err = interpret_policy_write_ack(DaemonResult::NotRunning).unwrap_err();
        assert!(err.to_string().contains("daemon"));
    }

    use mati_core::store::repair::{DirtyMarker, DIRTY_MARKER_KEY};
    use tempfile::TempDir;

    #[tokio::test]
    async fn socket_get_errors_when_daemon_is_missing() {
        let dir = TempDir::new().unwrap();
        let proxy = StoreProxy {
            inner: ProxyInner::Socket {
                root: dir.path().to_path_buf(),
            },
            repo_root: dir.path().to_path_buf(),
        };

        let err = proxy.get("file:missing").await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("get"));
        assert!(msg.contains("restarting the daemon"));
    }

    #[tokio::test]
    async fn direct_policy_evaluate_checks_receipts() {
        crate::cli::ensure_test_home();
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path()).await.unwrap();
        let policy = mati_core::store::PolicyRecord {
            deny_if: None,
            require: None,
            mints: None,
            name: "Production query".into(),
            rule: "Consult first.".into(),
            reason: "Production changes because deployments happen.".into(),
            scope: "repo".into(),
            mode: mati_core::store::PolicyMode::Block,
            trigger: mati_core::store::PolicyTrigger {
                tool: Some("db_client".into()),
                host_glob: Some("*prod*".into()),
                target_path_glob: None,
                command_glob: None,
            },
            requires: mati_core::store::PolicyRequires {
                key: "schema:orders".into(),
                via: vec![mati_core::store::ReceiptSource::MemGet],
                freshness: mati_core::store::PolicyFreshness {
                    ttl_secs: 900,
                    fingerprint: false,
                },
            },
            stage: mati_core::store::PolicyStage::Enforce,
            severity: mati_core::store::Priority::High,
            created_by: "test".into(),
        };
        mati_core::store::policy_ops::create(&store, "policy:direct", &policy)
            .await
            .unwrap();
        let proxy = StoreProxy {
            inner: ProxyInner::Direct(store),
            repo_root: dir.path().to_path_buf(),
        };
        let action = mati_core::hooks::decide::Action {
            tool: "db_client".into(),
            target_path: None,
            host: Some("db.prod.internal".into()),
            argv: vec!["psql".into()],
            files: vec![],
        };
        let verdicts = proxy.policy_evaluate(&action, None).await.unwrap();
        assert!(
            verdicts[0].strict,
            "direct policy evaluation defaults to strict"
        );
        assert_eq!(verdicts.len(), 1);
        assert!(!verdicts[0].satisfied);
    }

    #[tokio::test]
    async fn direct_policy_evaluate_invalidates_fingerprinted_receipt_on_drift() {
        crate::cli::ensure_test_home();
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path()).await.unwrap();
        let key = "schema:orders";
        store
            .put(
                key,
                &mati_core::store::session::session_record(key, "orders v1".into()),
            )
            .await
            .unwrap();
        // Mint as MemGet, the source this policy's `requires.via` accepts.
        // `log_hit` records no source and therefore satisfies nothing — it was
        // usable here only while satisfaction ignored `via`.
        let staged = mati_core::store::session::consultation_receipt_staged_for_store(
            &store,
            key,
            None,
            true,
            Some(mati_core::store::ReceiptSource::MemGet),
        )
        .await
        .unwrap();
        let receipt: mati_core::store::Record = rmp_serde::from_slice(&staged.bytes).unwrap();
        store.put(&staged.key, &receipt).await.unwrap();
        let policy = mati_core::store::PolicyRecord {
            deny_if: None,
            require: None,
            mints: None,
            name: "Fingerprint query".into(),
            rule: "Consult current schema.".into(),
            reason: "Schemas drift because deployments change.".into(),
            scope: "repo".into(),
            mode: mati_core::store::PolicyMode::Block,
            trigger: mati_core::store::PolicyTrigger {
                tool: Some("db_client".into()),
                host_glob: Some("*prod*".into()),
                target_path_glob: None,
                command_glob: None,
            },
            requires: mati_core::store::PolicyRequires {
                key: key.into(),
                via: vec![mati_core::store::ReceiptSource::MemGet],
                freshness: mati_core::store::PolicyFreshness {
                    ttl_secs: 900,
                    fingerprint: true,
                },
            },
            stage: mati_core::store::PolicyStage::Enforce,
            severity: mati_core::store::Priority::High,
            created_by: "test".into(),
        };
        mati_core::store::policy_ops::create(&store, "policy:fingerprint", &policy)
            .await
            .unwrap();
        let proxy = StoreProxy {
            inner: ProxyInner::Direct(store),
            repo_root: dir.path().to_path_buf(),
        };
        let action = mati_core::hooks::decide::Action {
            tool: "db_client".into(),
            target_path: None,
            host: Some("db.prod.internal".into()),
            argv: vec!["psql".into()],
            files: vec![],
        };
        assert!(proxy.policy_evaluate(&action, None).await.unwrap()[0].satisfied);

        let mut changed = proxy.get(key).await.unwrap().unwrap();
        changed.value = "orders v2".into();
        proxy.put(key, &changed).await.unwrap();
        assert!(!proxy.policy_evaluate(&action, None).await.unwrap()[0].satisfied);
    }

    #[tokio::test]
    async fn socket_scan_prefix_errors_when_daemon_is_missing() {
        let dir = TempDir::new().unwrap();
        let proxy = StoreProxy {
            inner: ProxyInner::Socket {
                root: dir.path().to_path_buf(),
            },
            repo_root: dir.path().to_path_buf(),
        };

        let err = proxy.scan_prefix("file:").await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("scan_prefix"));
        assert!(msg.contains("restarting the daemon"));
    }

    #[tokio::test]
    async fn socket_scan_keys_errors_when_daemon_is_missing() {
        let dir = TempDir::new().unwrap();
        let proxy = StoreProxy {
            inner: ProxyInner::Socket {
                root: dir.path().to_path_buf(),
            },
            repo_root: dir.path().to_path_buf(),
        };

        let err = proxy.scan_keys("graph:edge:").await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("scan_keys"));
        assert!(msg.contains("restarting the daemon"));
    }

    /// Regression: `graph:edge:*` values are raw timestamp bytes, not
    /// serialized `Record`s. The old `RepairReader::scan_keys` shim projected
    /// keys out of `scan_prefix`, which skips undeserializable values — so
    /// every edge looked missing and `mati doctor` reported permanent drift
    /// that `mati repair` (native `Store::scan_keys`) could never fix.
    #[tokio::test]
    async fn direct_scan_keys_sees_raw_edge_keys_and_doctor_reports_no_drift() {
        use mati_core::graph::edges::{Edge, EdgeKind};
        use mati_core::store::record::{
            Category, ConfidenceScore, FileRecord, GotchaRecord, Priority, QualityScore,
            RecordLifecycle, RecordSource, RecordVersion, StalenessScore,
        };
        use mati_core::store::repair::{check_gotcha_indexes, RepairReader};

        fn base_record(key: &str, category: Category, payload: serde_json::Value) -> Record {
            let source = RecordSource::DeveloperManual;
            Record {
                key: key.to_string(),
                value: "test".into(),
                payload: Some(payload),
                category,
                priority: Priority::Normal,
                tags: vec![],
                created_at: 1_000_000,
                updated_at: 1_000_000,
                ref_url: None,
                staleness: StalenessScore::fresh(),
                lifecycle: RecordLifecycle::Active,
                version: RecordVersion {
                    device_id: uuid::Uuid::new_v4(),
                    logical_clock: 1,
                    wall_clock: 1_000_000,
                },
                quality: QualityScore::layer0_default(),
                access_count: 0,
                last_accessed: 0,
                confidence: ConfidenceScore::for_new_record(&source),
                source,
                gap_analysis_score: 0.0,
            }
        }

        crate::cli::ensure_test_home();
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path()).await.unwrap();

        let gotcha = GotchaRecord {
            rule: "test".into(),
            reason: "test".into(),
            severity: Priority::High,
            affected_files: vec!["src/a.rs".into()],
            ref_url: None,
            discovered_session: 1_000_000,
            confirmed: true,
            confirmed_content: Default::default(),
        };
        store
            .put(
                "gotcha:g1",
                &base_record(
                    "gotcha:g1",
                    Category::Gotcha,
                    serde_json::to_value(&gotcha).unwrap(),
                ),
            )
            .await
            .unwrap();

        let file = FileRecord {
            path: "src/a.rs".into(),
            purpose: String::new(),
            entry_points: vec![],
            imports: vec![],
            gotcha_keys: vec!["gotcha:g1".into()],
            decision_keys: vec![],
            todos: vec![],
            unsafe_count: 0,
            unwrap_count: 0,
            change_frequency: 0,
            last_author: None,
            is_hotspot: false,
            token_cost_estimate: 0,
            last_modified_session: 0,
            content_hash: None,
            line_count: 0,
            blast_radius: None,
            propagated_staleness: None,
        };
        store
            .put(
                "file:src/a.rs",
                &base_record(
                    "file:src/a.rs",
                    Category::File,
                    serde_json::to_value(&file).unwrap(),
                ),
            )
            .await
            .unwrap();

        let edge = Edge::new("file:src/a.rs", EdgeKind::HasGotcha, "gotcha:g1");
        store
            .put_raw(&edge.to_key(), &1_000_000u64.to_le_bytes())
            .await
            .unwrap();

        let proxy = StoreProxy {
            inner: ProxyInner::Direct(store),
            repo_root: dir.path().to_path_buf(),
        };

        // The raw edge key must be visible through the RepairReader.
        let keys = RepairReader::scan_keys(&proxy, "graph:edge:")
            .await
            .unwrap();
        assert_eq!(keys, vec![edge.to_key()]);

        // And the doctor-level check must see a consistent store.
        let report = check_gotcha_indexes(&proxy, proxy.repo_root())
            .await
            .unwrap();
        assert!(
            !report.has_drift(),
            "false drift through StoreProxy: {report:?}"
        );

        proxy.close().await.unwrap();
    }

    #[tokio::test]
    async fn direct_mark_dirty_writes_marker_record() {
        crate::cli::ensure_test_home();
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path()).await.unwrap();
        let proxy = StoreProxy {
            inner: ProxyInner::Direct(store),
            repo_root: dir.path().to_path_buf(),
        };

        proxy
            .mark_dirty("gotcha:test", "link sync failed")
            .await
            .unwrap();

        let marker = proxy.get(DIRTY_MARKER_KEY).await.unwrap().unwrap();
        let payload = marker.payload_as::<DirtyMarker>().unwrap();
        assert!(payload.dirty);
        assert_eq!(payload.cause, "link sync failed");
        assert_eq!(payload.affected_keys, vec!["gotcha:test".to_string()]);
    }

    /// Socket-mode `put` must reject unsupported namespaces with a clear error
    /// instead of silently fabricating a DevNoteUpsert.
    #[tokio::test]
    async fn socket_put_rejects_unsupported_namespace() {
        let dir = TempDir::new().unwrap();
        let proxy = StoreProxy {
            inner: ProxyInner::Socket {
                root: dir.path().to_path_buf(),
            },
            repo_root: dir.path().to_path_buf(),
        };

        let record = Record::layer0_file_stub("dummy", uuid::Uuid::new_v4(), 1, 0);
        for ns in &[
            "analytics:test",
            "session:123",
            "dep:rust:serde",
            "stage:current",
            "graph:edge:a:b:c",
        ] {
            let err = proxy.put(ns, &record).await.unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("unsupported namespace"),
                "expected 'unsupported namespace' error for key '{ns}', got: {msg}"
            );
        }
    }

    /// Socket-mode `mark_dirty` is a no-op (daemon manages its own consistency).
    #[tokio::test]
    async fn socket_mark_dirty_is_noop() {
        let dir = TempDir::new().unwrap();
        let proxy = StoreProxy {
            inner: ProxyInner::Socket {
                root: dir.path().to_path_buf(),
            },
            repo_root: dir.path().to_path_buf(),
        };

        // Should succeed without trying to write analytics:* through put().
        proxy
            .mark_dirty("gotcha:test", "link sync failed")
            .await
            .unwrap();
    }
}
