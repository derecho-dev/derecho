use derecho_core::classify::normalize_path_and_utm;
use derecho_core::config::{Config, LogSourceConfig};
use derecho_core::geo::GeoIpResolver;
use derecho_core::hash::{DailySaltStore, utc_day};
use derecho_core::logparse::{is_noise_hit, parse_log_line};
use derecho_core::storage::collection::Poll;
use derecho_core::wire::{EventSource, IngestEvent};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicU64, Ordering};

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

/// Retained open file handle for draining trailing lines across log rotation.
pub struct TailState {
    pub cursor: TailCursor,
    pub poll: Poll,
    pub open_file: Option<File>,
    /// Size of the current path, even while draining a rotated handle.
    pub current_len: u64,
}

impl TailState {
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
        self.cursor != prev.cursor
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

    let current_file = File::open(&source.path)?;
    let current_meta = current_file.metadata()?;
    let current_inode = file_inode(&current_meta);
    let current_len = current_meta.len();

    let mut offset = 0u64;

    if let Some(state) = prev {
        if state.cursor.inode == current_inode && state.cursor.offset <= current_len {
            offset = state.cursor.offset;
        } else if state.cursor.inode != current_inode {
            // Log rotated: drain remaining complete lines from the old open FD without
            // mutating caller state. If we hit MAX_LINES_PER_POLL, keep the old FD open
            // and continue draining it on the next poll before switching to the new inode.
            if let Some(ref old_file) = state.open_file {
                let mut old_offset = state.cursor.offset;
                read_lines_into(
                    old_file,
                    &mut old_offset,
                    source,
                    config,
                    salts,
                    geo,
                    &mut events,
                    &mut poll,
                )?;
                if poll.records >= MAX_LINES_PER_POLL {
                    poll.ts = chrono::Utc::now().timestamp();
                    return Ok((
                        events,
                        TailState {
                            cursor: TailCursor {
                                inode: state.cursor.inode,
                                offset: old_offset,
                            },
                            poll,
                            current_len,
                            open_file: Some(old_file.try_clone()?),
                        },
                    ));
                }
            }
            // Record the rotation only when switching to the new file.
            poll.rotated = true;
            offset = 0;
        } else {
            poll.truncated = true;
        }
    }

    read_lines_into(
        &current_file,
        &mut offset,
        source,
        config,
        salts,
        geo,
        &mut events,
        &mut poll,
    )?;

    poll.ts = chrono::Utc::now().timestamp();
    Ok((
        events,
        TailState {
            poll,
            cursor: TailCursor {
                inode: current_inode,
                offset,
            },
            current_len,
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
) -> std::io::Result<()> {
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(*offset))?;
    // Poll a finite snapshot even if a producer keeps appending without a newline.
    let available = cloned.metadata()?.len().saturating_sub(*offset);
    let mut reader = BufReader::new(cloned.take(available));
    let mut line = Vec::new();
    let mut rejected = 0u64;
    while poll.records < MAX_LINES_PER_POLL {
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
