use derecho_core::classify::normalize_path_and_utm;
use derecho_core::config::{Config, LogSourceConfig};
use derecho_core::geo::GeoIpResolver;
use derecho_core::hash::{DailySaltStore, utc_day};
use derecho_core::logparse::{is_noise_hit, parse_log_line};
use derecho_core::storage::collection::{Overlap, Poll};
use derecho_core::wire::{EventSource, IngestEvent};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

// Includes the newline. Drain oversized records without retaining their contents.
const MAX_RECORD_BYTES: usize = 256 * 1024;
const MAX_LINES_PER_POLL: usize = 2000;

#[cfg(unix)]
pub(crate) fn file_inode(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
pub(crate) fn file_inode(_meta: &std::fs::Metadata) -> u64 {
    0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TailCursor {
    pub inode: u64,
    pub offset: u64,
}

pub(crate) const REOPEN_GRACE: Duration = Duration::from_secs(60);

/// Keep timing local. Growth must be observed *after* the grace period:
/// buffered writes during a normal reopen should never trip the warning.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Rotation {
    Grace(Instant),
    Watching(u64),
    Detached,
}

impl Rotation {
    fn observe(self, now: Instant, len: u64) -> Self {
        match self {
            Self::Grace(start) if now.duration_since(start) >= REOPEN_GRACE => Self::Watching(len),
            Self::Watching(baseline) if len > baseline => Self::Detached,
            Self::Watching(_) => Self::Watching(len),
            _ => self,
        }
    }
}

fn archive_path(path: &std::path::Path) -> std::ffi::OsString {
    let mut rotated = path.as_os_str().to_owned();
    rotated.push(".1");
    rotated
}

// A previous binary may have checkpointed the empty replacement. We
// cannot infer a replay offset, but can still observe new archive writes.
pub(crate) fn archive_metadata(path: &std::path::Path) -> Option<std::fs::Metadata> {
    std::fs::symlink_metadata(archive_path(path))
        .ok()
        .filter(|m| m.is_file())
}

/// A restart loses the open descriptor. Only try the conventional, uncompressed
/// sibling, never a glob or a symlink. Recheck identity on the opened file.
#[cfg(unix)]
pub(crate) fn rotated_file(
    path: &std::path::Path,
    active: &std::fs::Metadata,
    cursor: TailCursor,
) -> Option<File> {
    use rustix::fs::{Mode, OFlags, open};
    use std::os::unix::fs::MetadataExt;
    let rotated = archive_path(path);
    let matches = |m: &std::fs::Metadata| {
        m.is_file()
            && m.dev() == active.dev()
            && m.ino() == cursor.inode
            && m.len() >= cursor.offset
    };
    if !matches(&std::fs::symlink_metadata(&rotated).ok()?) {
        return None;
    }
    let file = File::from(
        open(
            &rotated,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?,
    );
    matches(&file.metadata().ok()?).then_some(file)
}

#[cfg(not(unix))]
pub(crate) fn rotated_file(
    _: &std::path::Path,
    _: &std::fs::Metadata,
    _: TailCursor,
) -> Option<File> {
    None
}

/// Retained open file handle for draining trailing lines across log rotation.
pub struct TailState {
    pub cursor: TailCursor,
    pub poll: Poll,
    pub open_file: Option<File>,
    // A worker may finish reopening later than its peers.
    previous: Option<File>,
    pub(super) rotation: Option<Rotation>,
    // Keep the observed replacements available if an empty file rotates
    // again between polls. One cursor still gates all committed progress.
    successors: Vec<(u64, File)>,
    /// Larger of the active and retained logs for the size warning.
    pub current_len: u64,
}

impl TailState {
    pub(super) fn resume(source: &LogSourceConfig, cursor: TailCursor) -> Self {
        // Pin the recovered descriptor before admission so a failed commit
        // can retry even if the archive is subsequently unlinked.
        let open_file = source.path.metadata().ok().and_then(|m| {
            if !m.is_file() {
                return None;
            }
            if file_inode(&m) == cursor.inode {
                let mut options = File::options();
                options.read(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
                }
                if let Ok(file) = options.open(&source.path)
                    && file
                        .metadata()
                        .is_ok_and(|m| m.is_file() && file_inode(&m) == cursor.inode)
                {
                    return Some(file);
                }
            }
            rotated_file(&source.path, &m, cursor)
        });
        Self {
            cursor,
            open_file,
            previous: None,
            rotation: None,
            successors: vec![],
            current_len: 0,
            poll: Poll::default(),
        }
    }

    /// Admission failed. Retain file identities across renames, but roll back
    /// every read and health transition to the last committed observation.
    pub(super) fn retry_from(mut self, prev: Option<Self>) -> Self {
        let Some(mut saved) = prev else {
            self.cursor.offset = 0;
            self.poll = Poll::default();
            self.rotation = None;
            self.current_len = 0;
            return self;
        };
        // A checkpoint may have been loaded between rename and create.
        // Recovery during this poll can be our only handle on that inode.
        if saved.open_file.is_none()
            && self
                .poll
                .overlap
                .is_some_and(|old| old.inode == saved.cursor.inode)
        {
            saved.open_file = self.previous;
        }
        let current = self.open_file.map(|file| (self.cursor.inode, file));
        for (inode, file) in current.into_iter().chain(self.successors) {
            if inode == saved.cursor.inode {
                saved.open_file = Some(file);
            } else if saved.successors.len() < 2
                && !saved.successors.iter().any(|(id, _)| *id == inode)
            {
                saved.successors.push((inode, file));
            }
        }
        saved
    }

    pub(super) fn restore_overlap(&mut self, source: &LogSourceConfig, old: Option<Overlap>) {
        if let Some(old) = old
            && let Ok(meta) = source.path.metadata()
            && file_inode(&meta) == self.cursor.inode
            && old.inode != self.cursor.inode
            && let Some(file) = rotated_file(
                &source.path,
                &meta,
                TailCursor {
                    inode: old.inode,
                    offset: old.offset,
                },
            )
        {
            self.previous = Some(file);
            self.poll.overlap = Some(old);
        }
    }

    pub fn writer_detached(&self) -> bool {
        self.poll.detached
    }

    pub(super) fn report_transition(&self, prev: Option<&Self>, path: &str) {
        let warned = prev.is_some_and(Self::writer_detached);
        if self.writer_detached() && !warned {
            tracing::warn!(
                path,
                "writer still appending to rotated log; check worker directory permissions and reopen logs"
            );
        } else if warned && !self.writer_detached() {
            tracing::info!(path, "switched to active log; rotated log warning cleared");
        }
    }

    /// Default idle sampling period is one minute.
    pub fn should_commit(&self, prev: Option<&Self>) -> bool {
        self.commit_due(prev, 0)
    }

    pub(super) fn commit_due(&self, prev: Option<&Self>, threshold: u64) -> bool {
        let Some(prev) = prev else { return true };
        // Keep at least two idle observations per warning window when possible.
        let sample_secs = if threshold == 0 {
            60
        } else {
            (threshold / 2).clamp(1, 60)
        };
        self.poll.overlap != prev.poll.overlap
            || self.poll.detached != prev.poll.detached
            || self.rotation != prev.rotation
            || self
                .successors
                .iter()
                .map(|f| f.0)
                .ne(prev.successors.iter().map(|f| f.0))
            || self.cursor != prev.cursor
            || self.poll.records > 0
            || self.poll.truncated
            || self.poll.rotated
            || prev.open_file.is_none()
            || self.poll.ts < prev.poll.ts
            || self.poll.ts.abs_diff(prev.poll.ts) >= sample_secs
    }
}

/// Read up to `MAX_LINES_PER_POLL` newly appended lines from `source.path`, draining any
/// unread tail from the previous open inode on rotation before switching to the new file.
///
/// Takes `prev` immutably so caller retry state is preserved intact if downstream spooling
/// or writer enqueueing fails.
pub fn poll_log_source(
    source: &LogSourceConfig,
    prev: Option<&TailState>,
    config: &Config,
    salts: &DailySaltStore,
    geo: Option<&GeoIpResolver>,
) -> std::io::Result<(Vec<IngestEvent>, TailState)> {
    let mut events = Vec::new();
    let mut poll = Poll::default();

    let active = File::open(&source.path)?;
    let active_meta = active.metadata()?;
    let active_inode = file_inode(&active_meta);
    let mut successors = Vec::with_capacity(3);
    if let Some(state) = prev.filter(|s| s.cursor.inode != active_inode) {
        for (inode, file) in &state.successors {
            if *inode != active_inode {
                successors.push((*inode, file.try_clone()?));
            }
        }
    }
    successors.push((active_inode, active));
    // Pick the oldest nonempty successor. If all are empty, stay on
    // the original writer and remember the replacements for later.
    let mut ready = None;
    for (i, (_, file)) in successors.iter().enumerate() {
        let len = file.metadata()?.len();
        if len > 0 {
            ready = Some((i, len));
            break;
        }
    }
    let (index, current_len) = ready.unwrap_or((successors.len() - 1, 0));
    let current_inode = successors[index].0;
    let mut offset = 0u64;
    let mut previous = None;
    let now_ts = chrono::Utc::now().timestamp();

    // Drain at most half a poll from the previous writer so a busy
    // archive cannot starve the active log. Keep both offsets transactional.
    if let Some(state) = prev
        && let (Some(file), Some(mut old)) = (&state.previous, state.poll.overlap)
    {
        let before = old.offset;
        if file.metadata()?.len() < before {
            old.offset = 0;
        }
        read_lines_into(
            file,
            &mut old.offset,
            source,
            config,
            salts,
            geo,
            &mut events,
            &mut poll,
            MAX_LINES_PER_POLL / 2,
        )?;
        if poll.records > 0 {
            old.last_growth = now_ts;
        }
        let grace = REOPEN_GRACE.as_secs() as i64;
        if now_ts.saturating_sub(old.last_growth) < grace {
            previous = Some(file.try_clone()?);
            poll.detached = old.last_growth.saturating_sub(old.started) >= grace;
            poll.overlap = Some(old);
        }
    }
    let overlap_records = poll.records;
    if let Some(state) = prev {
        if state.cursor.inode == current_inode && state.cursor.offset <= current_len {
            offset = state.cursor.offset;
        } else if state.cursor.inode != current_inode {
            // Log rotated: drain remaining complete lines from the old open FD without
            // mutating caller state. If we hit MAX_LINES_PER_POLL, keep the old FD open
            // and continue draining it on the next poll before switching to the new inode.
            let recovered = if state.open_file.is_none() {
                rotated_file(&source.path, &active_meta, state.cursor)
            } else {
                None
            };
            if let Some(old_file) = state.open_file.as_ref().or(recovered.as_ref()) {
                let mut old_offset = state.cursor.offset;
                if old_file.metadata()?.len() < old_offset {
                    old_offset = 0;
                    poll.truncated = true;
                }
                read_lines_into(
                    old_file,
                    &mut old_offset,
                    source,
                    config,
                    salts,
                    geo,
                    &mut events,
                    &mut poll,
                    MAX_LINES_PER_POLL,
                )?;
                // An empty replacement does not mean the writer has reopened it.
                // Keep exactly one cursor, including across failed commits.
                if current_len == 0 || poll.records >= MAX_LINES_PER_POLL {
                    let old_len = old_file.metadata()?.len();
                    let now = Instant::now();
                    let rotation = if current_len == 0 {
                        Some(
                            state
                                .rotation
                                .unwrap_or(Rotation::Grace(now))
                                .observe(now, old_len),
                        )
                    } else {
                        state.rotation
                    };
                    // Bound descriptors under repeated rotations. Prefer dropping
                    // an empty replacement over a file with outstanding records.
                    if successors.len() > 2 {
                        if let Some(empty) = successors
                            .iter()
                            .position(|(_, f)| f.metadata().is_ok_and(|m| m.len() == 0))
                        {
                            successors.remove(empty);
                        } else {
                            // The active path will be reopened next poll.
                            successors.pop();
                        }
                    }
                    poll.ts = now_ts;
                    poll.admitted = !events.is_empty();
                    poll.detached |= rotation == Some(Rotation::Detached);
                    return Ok((
                        events,
                        TailState {
                            cursor: TailCursor {
                                inode: state.cursor.inode,
                                offset: old_offset,
                            },
                            poll,
                            rotation,
                            previous,
                            successors,
                            current_len: if rotation == Some(Rotation::Detached)
                                || old_offset < old_len
                            {
                                current_len.max(old_len)
                            } else {
                                current_len
                            },
                            open_file: Some(old_file.try_clone()?),
                        },
                    ));
                }
                // Only one previous writer is supported. If an older writer
                // is still busy and this one drained, preserve its cursor
                // without delaying the active file for another poll.
                if overlap_records == 0 {
                    poll.detached = false;
                    previous = Some(old_file.try_clone()?);
                    poll.overlap = Some(Overlap {
                        inode: state.cursor.inode,
                        offset: old_offset,
                        started: now_ts,
                        last_growth: now_ts,
                    });
                }
            }
            // Record the rotation only when switching to the new file.
            poll.rotated = true;
            offset = 0;
        } else {
            poll.truncated = true;
        }
    }

    let (_, current_file) = successors.drain(..=index).next_back().unwrap();
    let prior_events = events.len();
    read_lines_into(
        &current_file,
        &mut offset,
        source,
        config,
        salts,
        geo,
        &mut events,
        &mut poll,
        MAX_LINES_PER_POLL,
    )?;
    poll.active_event = events.len() > prior_events && current_inode == active_inode;
    poll.admitted = !events.is_empty();

    let mut rotation = None;
    let mut observed_len = current_len.max(offset);
    if observed_len == 0
        && prev.is_some_and(|s| s.cursor.inode == current_inode && s.cursor.offset == 0)
        && let Some(old) = archive_metadata(&source.path)
    {
        let now = Instant::now();
        rotation = Some(
            prev.and_then(|s| s.rotation)
                .unwrap_or(Rotation::Grace(now))
                .observe(now, old.len()),
        );
        if rotation == Some(Rotation::Detached) {
            observed_len = old.len();
        }
    }
    poll.ts = now_ts;
    poll.detached |= rotation == Some(Rotation::Detached);
    Ok((
        events,
        TailState {
            poll,
            cursor: TailCursor {
                inode: current_inode,
                offset,
            },
            current_len: observed_len,
            rotation,
            successors,
            previous,
            open_file: Some(current_file),
        },
    ))
}

#[allow(clippy::too_many_arguments)]
fn read_lines_into(
    file: &File,
    offset: &mut u64,
    source: &LogSourceConfig,
    config: &Config,
    salts: &DailySaltStore,
    geo: Option<&GeoIpResolver>,
    events: &mut Vec<IngestEvent>,
    poll: &mut Poll,
    limit: usize,
) -> std::io::Result<()> {
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(*offset))?;
    // Poll a finite snapshot even if a producer keeps appending without a newline.
    let available = cloned.metadata()?.len().saturating_sub(*offset);
    let mut reader = BufReader::new(cloned.take(available));
    let mut line = Vec::new();
    let mut rejected = 0u64;
    while poll.records < limit {
        line.clear();
        let mut consumed = 0u64;
        let complete = loop {
            let chunk = reader.fill_buf()?;
            if chunk.is_empty() {
                break false;
            }
            let end = chunk.iter().position(|&c| c == b'\n');
            let n = end.map_or(chunk.len(), |i| i + 1);
            consumed += n as u64;
            if consumed <= MAX_RECORD_BYTES as u64 {
                line.extend_from_slice(&chunk[..n]);
            }
            reader.consume(n);
            if end.is_some() {
                break true;
            }
        };
        if !complete {
            break;
        }
        *offset += consumed;
        poll.records += 1;
        if consumed <= MAX_RECORD_BYTES as u64 && line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Some(hit) = (consumed <= MAX_RECORD_BYTES as u64)
            .then(|| std::str::from_utf8(&line).ok())
            .flatten()
            .and_then(|text| parse_log_line(source.format, text))
        else {
            rejected += 1;
            continue;
        };

        let site_id = config
            .site_for_host(&hit.host, &source.default_site_id)
            .to_string();
        let site_cfg = config.site(&site_id);
        let ignore_paths = site_cfg.map(|s| s.ignore_paths.as_slice()).unwrap_or(&[]);
        let mut own_domains: Vec<String> = site_cfg.map(|s| s.domains.clone()).unwrap_or_default();
        let req_host = hit.host.split(':').next().unwrap_or("").trim();
        if !req_host.is_empty() && !own_domains.iter().any(|d| d.eq_ignore_ascii_case(req_host)) {
            own_domains.push(req_host.to_string());
        }

        let (path, _) = normalize_path_and_utm(&hit.uri);
        if is_noise_hit(&hit, &path, ignore_paths) {
            continue;
        }

        let day = utc_day(hit.ts);
        let (salt, local) = salts.get_with_origin(&site_id, day);
        if let Some(mut ev) = derecho_core::client::enrich_hit(
            config,
            geo,
            &salt,
            derecho_core::client::RawHit {
                site_id,
                site_domains: &own_domains,
                ignore_paths,
                ts: hit.ts,
                ip: &hit.ip,
                user_agent: &hit.user_agent,
                raw_path: &hit.uri,
                raw_referer: hit.referer.as_deref(),
                status: hit.status,
                bytes: hit.bytes,
                viewport: None,
                event_name: None,
                source: EventSource::Server,
                apply_log_human_filter: true,
                signature_evidence: hit.signature_evidence,
            },
        ) {
            if config.mode == derecho_core::config::Mode::Standalone {
                derecho_core::classify::bind_signature(
                    &mut ev,
                    site_cfg.map_or(&[], |s| s.domains.as_slice()),
                );
            }
            if local && config.mode == derecho_core::config::Mode::Agent {
                poll.fallback_events += 1;
            }
            events.push(ev);
        }
    }

    poll.rejected += rejected;
    if rejected > 0 {
        // Count attempts, including rereads under backpressure. Warn on the
        // first failure and when the total crosses a power of two.
        static REJECTED: AtomicU64 = AtomicU64::new(0);
        let previous = REJECTED.fetch_add(rejected, Ordering::Relaxed);
        let total = previous.wrapping_add(rejected);
        if previous.leading_zeros() != total.leading_zeros() {
            tracing::warn!(path=%source.path.display(), rejected, process_total=total, "unparsed or oversized log records");
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod rotation_tests {
    use super::*;
    use std::io::Write;

    const HIT: &str = r#"203.0.113.5 - - [04/Dec/2026:21:20:01 +0000] "GET /docs HTTP/2.0" 200 4321 "-" "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0""#;

    fn source(dir: &tempfile::TempDir) -> LogSourceConfig {
        LogSourceConfig {
            path: dir.path().join("access.log"),
            format: derecho_core::config::LogFormat::NginxCombined,
            default_site_id: "default".into(),
        }
    }

    fn poll(src: &LogSourceConfig, prev: Option<&TailState>, count: usize) -> TailState {
        let (events, next) =
            poll_log_source(src, prev, &Config::default(), &DailySaltStore::new(), None).unwrap();
        assert_eq!(events.len(), count);
        next
    }

    #[test]
    fn old_writer_survives_empty_replacement_and_warns_only_on_late_growth() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(&dir);
        let mut writer = File::create(&src.path).unwrap();
        writeln!(writer, "{HIT}").unwrap();
        let initial = poll(&src, None, 1);
        let old = dir.path().join("access.log.1");
        std::fs::rename(&src.path, &old).unwrap();
        let mut new = File::create(&src.path).unwrap();
        let held = poll(&src, Some(&initial), 0);
        assert!(held.should_commit(Some(&initial)));
        assert!(!held.poll.rotated);
        assert_eq!(held.cursor, initial.cursor);
        writeln!(writer, "{HIT}").unwrap();
        let mut early = poll(&src, Some(&held), 1);
        assert!(!early.writer_detached());
        early.rotation = Some(Rotation::Grace(Instant::now() - REOPEN_GRACE));
        let quiet = poll(&src, Some(&early), 0);
        assert!(quiet.should_commit(Some(&early)));
        assert!(!poll(&src, Some(&quiet), 0).writer_detached());
        // The held FD still works even after an unlink.
        std::fs::remove_file(old).unwrap();
        writeln!(writer, "{HIT}").unwrap();
        let warning = poll(&src, Some(&quiet), 1);
        assert!(warning.writer_detached());
        assert_eq!(warning.current_len, writer.metadata().unwrap().len());
        // Simulate retry after a rejected transaction. No cursor advances on failure.
        let retry = poll(&src, Some(&quiet), 1);
        assert_eq!(warning.cursor, retry.cursor);
        assert!(poll(&src, Some(&retry), 0).writer_detached());
        writeln!(writer, "{HIT}").unwrap();
        writeln!(new, "{HIT}").unwrap();
        let switched = poll(&src, Some(&retry), 2);
        assert!(switched.poll.rotated && !switched.writer_detached());
        assert!(!poll(&src, Some(&switched), 0).poll.rotated);
    }

    #[test]
    fn overlapping_writers_retry_restart_and_expire_after_quiet() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(&dir);
        let mut old = File::create(&src.path).unwrap();
        writeln!(old, "{HIT}").unwrap();
        let first = poll(&src, None, 1);
        std::fs::rename(&src.path, dir.path().join("access.log.1")).unwrap();
        let mut active = File::create(&src.path).unwrap();
        writeln!(active, "{HIT}").unwrap();
        let switched = poll(&src, Some(&first), 1);
        writeln!(old, "{HIT}").unwrap();
        writeln!(active, "{HIT}").unwrap();
        let failed = poll(&src, Some(&switched), 2);
        let retry = failed.retry_from(Some(switched));
        let saved = poll(&src, Some(&retry), 2);
        let spool = crate::agent::spool::LocalSpool::open(dir.path().join("spool"), 1).unwrap();
        let key = src.path.to_str().unwrap();
        spool.push_observed_poll(&[], key, &saved).unwrap();
        let mut resumed = TailState::resume(&src, saved.cursor);
        resumed.restore_overlap(&src, spool.overlap(key).unwrap());
        assert!(resumed.previous.is_some());
        poll(&src, Some(&resumed), 0);
        resumed.poll.overlap.as_mut().unwrap().started -= 65;
        writeln!(old, "{HIT}").unwrap();
        let mut late = poll(&src, Some(&resumed), 1);
        assert!(late.writer_detached());
        late.poll.overlap.as_mut().unwrap().last_growth -= 65;
        let quiet = poll(&src, Some(&late), 0);
        assert!(quiet.should_commit(Some(&late)));
        assert!(!quiet.writer_detached() && quiet.previous.is_none());
        writeln!(active, "{HIT}").unwrap();
        poll(&src, Some(&quiet), 1);
    }

    #[test]
    fn overlapping_writer_survives_another_empty_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(&dir);
        let mut old = File::create(&src.path).unwrap();
        writeln!(old, "{HIT}").unwrap();
        let first = poll(&src, None, 1);
        std::fs::rename(&src.path, dir.path().join("first")).unwrap();
        let mut middle = File::create(&src.path).unwrap();
        writeln!(middle, "{HIT}").unwrap();
        let mut next = poll(&src, Some(&first), 1);
        next.poll.overlap.as_mut().unwrap().started -= 70;
        std::fs::rename(&src.path, dir.path().join("second")).unwrap();
        let mut active = File::create(&src.path).unwrap();
        writeln!(old, "{HIT}").unwrap();
        let held = poll(&src, Some(&next), 1);
        assert!(held.writer_detached() && held.previous.is_some());
        writeln!(old, "{HIT}").unwrap();
        writeln!(middle, "{HIT}").unwrap();
        let held = poll(&src, Some(&held), 2);
        writeln!(active, "{HIT}").unwrap();
        let last = poll(&src, Some(&held), 1);
        poll(&src, Some(&last), 0);
    }

    #[test]
    fn full_overlap_batch_does_not_starve_next_active_log() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(&dir);
        let mut old = File::create(&src.path).unwrap();
        writeln!(old, "{HIT}").unwrap();
        let first = poll(&src, None, 1);
        std::fs::rename(&src.path, dir.path().join("first")).unwrap();
        let mut middle = File::create(&src.path).unwrap();
        writeln!(middle, "{HIT}").unwrap();
        let next = poll(&src, Some(&first), 1);
        std::fs::rename(&src.path, dir.path().join("second")).unwrap();
        let mut active = File::create(&src.path).unwrap();
        for _ in 0..=MAX_LINES_PER_POLL / 2 {
            writeln!(old, "{HIT}").unwrap();
        }
        writeln!(active, "{HIT}").unwrap();
        let switched = poll(&src, Some(&next), MAX_LINES_PER_POLL / 2 + 1);
        assert_eq!(
            switched.cursor.inode,
            file_inode(&active.metadata().unwrap())
        );
        let drained = poll(&src, Some(&switched), 1);
        poll(&src, Some(&drained), 0);
    }

    #[test]
    fn failed_switch_preserves_handle_recovered_during_poll() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(&dir);
        let mut old = File::create(&src.path).unwrap();
        writeln!(old, "{HIT}").unwrap();
        let cursor = poll(&src, None, 1).cursor;
        let archive = dir.path().join("access.log.1");
        std::fs::rename(&src.path, &archive).unwrap();
        let saved = TailState::resume(&src, cursor);
        assert!(saved.open_file.is_none());
        let mut new = File::create(&src.path).unwrap();
        writeln!(new, "{HIT}").unwrap();
        writeln!(old, "{HIT}").unwrap();
        let failed = poll(&src, Some(&saved), 2);
        let retry = failed.retry_from(Some(saved));
        std::fs::remove_file(archive).unwrap();
        let committed = poll(&src, Some(&retry), 2);
        poll(&src, Some(&committed), 0);
    }

    #[test]
    fn existing_empty_checkpoint_can_warn_without_replaying_unknown_archive() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(&dir);
        File::create(&src.path).unwrap();
        let mut old = File::create(dir.path().join("access.log.1")).unwrap();
        writeln!(old, "{HIT}").unwrap();
        let first = poll(&src, None, 0);
        let mut held = poll(&src, Some(&first), 0);
        held.rotation = Some(Rotation::Grace(Instant::now() - REOPEN_GRACE));
        let baseline = poll(&src, Some(&held), 0);
        writeln!(old, "{HIT}").unwrap();
        assert!(poll(&src, Some(&baseline), 0).writer_detached());
    }

    #[test]
    fn second_rotation_drains_intermediate_file_even_if_it_was_empty_at_last_poll() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(&dir);
        File::create(&src.path).unwrap();
        let original = poll(&src, None, 0);
        std::fs::rename(&src.path, dir.path().join("first")).unwrap();
        let mut middle = File::create(&src.path).unwrap();
        let held = poll(&src, Some(&original), 0);
        std::fs::rename(&src.path, dir.path().join("second")).unwrap();
        let mut active = File::create(&src.path).unwrap();
        let held = poll(&src, Some(&held), 0);
        writeln!(middle, "{HIT}").unwrap();
        writeln!(active, "{HIT}").unwrap();
        let next = poll(&src, Some(&held), 1);
        assert_eq!(next.cursor.inode, file_inode(&middle.metadata().unwrap()));
        let last = poll(&src, Some(&next), 1);
        assert_eq!(last.cursor.inode, file_inode(&active.metadata().unwrap()));
        poll(&src, Some(&last), 0);
    }

    #[test]
    fn held_archive_truncation_resets_cursor_and_growth_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(&dir);
        let mut writer = File::create(&src.path).unwrap();
        writeln!(writer, "{HIT}").unwrap();
        let first = poll(&src, None, 1);
        let old = dir.path().join("access.log.1");
        std::fs::rename(&src.path, &old).unwrap();
        File::create(&src.path).unwrap();
        let mut held = poll(&src, Some(&first), 0);
        held.rotation = Some(Rotation::Watching(first.cursor.offset));
        let mut writer = File::create(old).unwrap();
        let empty = poll(&src, Some(&held), 0);
        assert!(empty.poll.truncated);
        assert_eq!(empty.cursor.offset, 0);
        writeln!(writer, "{HIT}").unwrap();
        assert!(poll(&src, Some(&empty), 1).writer_detached());
    }

    #[test]
    fn failed_first_commit_keeps_writer_and_replacement_across_two_renames() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(&dir);
        let mut writer = File::create(&src.path).unwrap();
        writeln!(writer, "{HIT}").unwrap();
        let cursor = poll(&src, None, 1).cursor;
        let restart = TailState::resume(&src, cursor);
        assert!(restart.open_file.is_some());
        let old = dir.path().join("access.log.1");
        std::fs::rename(&src.path, &old).unwrap();
        let mut middle = File::create(&src.path).unwrap();
        writeln!(writer, "{HIT}").unwrap();
        let failed = poll(&src, Some(&restart), 1);
        let retry = failed.retry_from(Some(restart));
        assert_eq!(retry.cursor, cursor);
        assert!(retry.rotation.is_none());
        std::fs::remove_file(old).unwrap();
        std::fs::rename(&src.path, dir.path().join("middle")).unwrap();
        let mut active = File::create(&src.path).unwrap();
        writeln!(middle, "{HIT}").unwrap();
        let drained = poll(&src, Some(&retry), 2);
        writeln!(active, "{HIT}").unwrap();
        let switched = poll(&src, Some(&drained), 1);
        poll(&src, Some(&switched), 0);
    }

    #[test]
    fn failed_restart_commit_retries_on_pinned_archive_after_unlink() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(&dir);
        let mut writer = File::create(&src.path).unwrap();
        writeln!(writer, "{HIT}").unwrap();
        let cursor = poll(&src, None, 1).cursor;
        let old = dir.path().join("access.log.1");
        std::fs::rename(&src.path, &old).unwrap();
        File::create(&src.path).unwrap();
        writeln!(writer, "{HIT}").unwrap();
        let restart = TailState::resume(&src, cursor);
        drop(poll(&src, Some(&restart), 1));
        std::fs::remove_file(old).unwrap();
        let retry = poll(&src, Some(&restart), 1);
        poll(&src, Some(&retry), 0);
    }

    #[test]
    fn restart_drains_only_matching_archive_from_checkpoint_across_poll_cap() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(&dir);
        let mut writer = File::create(&src.path).unwrap();
        writeln!(writer, "{HIT}").unwrap();
        let mut saved = poll(&src, None, 1);
        saved.open_file = None;
        let old = dir.path().join("access.log.1");
        std::fs::rename(&src.path, &old).unwrap();
        let mut new = File::create(&src.path).unwrap();
        for _ in 0..=MAX_LINES_PER_POLL {
            writeln!(writer, "{HIT}").unwrap();
        }
        let mut backlog = poll(&src, Some(&saved), MAX_LINES_PER_POLL);
        assert_eq!(backlog.cursor.inode, saved.cursor.inode);
        backlog.open_file = None;
        backlog.rotation = None;
        writeln!(new, "{HIT}").unwrap();
        let switched = poll(&src, Some(&backlog), 2);
        assert!(switched.poll.rotated);
        poll(&src, Some(&switched), 0);
        let moved = dir.path().join("old");
        std::fs::rename(&old, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &old).unwrap();
        poll(&src, Some(&saved), 1);
        std::fs::remove_file(&old).unwrap();
        std::fs::copy(&moved, &old).unwrap();
        poll(&src, Some(&saved), 1);
        std::fs::rename(&moved, &old).unwrap();
        writer.set_len(0).unwrap();
        assert!(rotated_file(&src.path, &new.metadata().unwrap(), saved.cursor).is_none());
    }
}
