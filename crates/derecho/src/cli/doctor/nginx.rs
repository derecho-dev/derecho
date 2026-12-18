//! Read-only Linux DAC preflight. Never impersonate a worker or invoke sudo.
use super::Severity;
use std::{fs, io::Read, os::unix::fs::MetadataExt, path::Path};

#[derive(Debug, PartialEq, Eq)]
struct Worker {
    uid: u32,
    groups: Vec<u32>,
}

impl Worker {
    fn parse(status: &str) -> Option<Self> {
        let field = |key: &str| status.lines().find_map(|line| line.strip_prefix(key));
        let id = |key| field(key)?.split_whitespace().nth(3)?.parse::<u32>().ok();
        let uid = id("Uid:")?;
        if uid == 0 || u64::from_str_radix(field("CapEff:")?.trim(), 16).ok()? != 0 {
            return None;
        }
        let mut groups = field("Groups:")?
            .split_whitespace()
            .map(str::parse)
            .collect::<Result<Vec<u32>, _>>()
            .ok()?;
        groups.push(id("Gid:")?);
        Some(Self { uid, groups })
    }

    fn allows(&self, path: &Path, bit: u32) -> Option<bool> {
        let m = fs::metadata(path).ok()?;
        if self.uid == m.uid() {
            return Some(m.mode() & (bit << 6) != 0);
        }
        // The group mode bits are the mask when an extended ACL exists.
        let mut buf = [0u8; 4096];
        match rustix::fs::getxattr(path, "system.posix_acl_access", &mut buf[..]) {
            Ok(n) => self.acl(&buf[..n], bit),
            Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => {
                let shift = if self.groups.contains(&m.gid()) { 3 } else { 0 };
                Some(m.mode() & (bit << shift) != 0)
            }
            _ => None,
        }
    }

    // Linux POSIX ACL xattr version 2. A named user takes precedence over
    // every group. Defer group-only ACLs to an actual worker-user check.
    fn acl(&self, bytes: &[u8], bit: u32) -> Option<bool> {
        let entries = bytes.strip_prefix(&2u32.to_le_bytes())?;
        let mut named = None;
        let mut mask = None;
        let (entries, rest) = entries.as_chunks::<8>();
        if !rest.is_empty() {
            return None;
        }
        for entry in entries {
            let perm = u16::from_le_bytes([entry[2], entry[3]]) as u32;
            match u16::from_le_bytes([entry[0], entry[1]]) {
                2 if u32::from_le_bytes(entry[4..].try_into().ok()?) == self.uid => {
                    named = Some(perm)
                }
                16 => mask = Some(perm),
                _ => {}
            }
        }
        Some(named? & mask? & bit != 0)
    }
}

fn worker_for(log: &Path) -> Option<(Worker, bool)> {
    let active = fs::metadata(log).ok()?;
    let archive = crate::agent::tailer::archive_metadata(log);
    let ns = fs::read_link("/proc/self/ns/mnt").ok()?;
    let mut found = None;
    let mut incomplete = false;
    for proc in fs::read_dir("/proc").ok()?.flatten() {
        let dir = proc.path();
        if proc.file_name().to_str()?.parse::<u32>().is_err()
            || !fs::read_to_string(dir.join("comm")).is_ok_and(|s| s.trim() == "nginx")
        {
            continue;
        }
        let mut title = [0; 21];
        if let Err(e) =
            fs::File::open(dir.join("cmdline")).and_then(|mut f| f.read_exact(&mut title))
        {
            // A short command cannot match the worker prefix. A process
            // that has exited is no longer a candidate either.
            if !matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::NotFound
            ) {
                incomplete = true;
            }
            continue;
        }
        if &title != b"nginx: worker process" {
            continue;
        }
        // Other services may have unrelated, inaccessible nginx processes.
        // Only evaluate identities we can associate with this log.
        let Ok(fds) = fs::read_dir(dir.join("fd")) else {
            incomplete = true;
            continue;
        };
        if !fds.flatten().any(|fd| {
            fs::metadata(fd.path()).is_ok_and(|m| {
                std::iter::once(&active)
                    .chain(archive.as_ref())
                    .any(|log| log.dev() == m.dev() && log.ino() == m.ino())
            })
        }) {
            continue;
        }
        if fs::read_link(dir.join("ns/mnt")).ok()? != ns
            || fs::read_link(dir.join("root")).ok()? != Path::new("/")
        {
            return None;
        }
        let worker = Worker::parse(&fs::read_to_string(dir.join("status")).ok()?)?;
        if found.as_ref().is_some_and(|w| w != &worker) {
            return None;
        }
        found = Some(worker);
    }
    found.map(|w| (w, incomplete))
}

pub(super) fn check(log: &Path) -> Option<(Severity, String)> {
    if !log.is_absolute() || fs::canonicalize(log).ok()? != log {
        return None;
    }
    let (worker, incomplete) = worker_for(log)?;
    for dir in log.ancestors().skip(1) {
        if !worker.allows(dir, 1)? {
            return Some((
                Severity::Failure,
                format!(
                    "Nginx worker UID {} lacks directory search (x) on {}. Grant traversal and verify a reopen.",
                    worker.uid,
                    dir.display()
                ),
            ));
        }
    }
    if !worker.allows(log, 2)? {
        return Some((
            Severity::Warning,
            format!(
                "Worker UID {} lacks write access on the current file. Check replacement ownership on reopen.",
                worker.uid
            ),
        ));
    }
    if incomplete {
        return Some((
            Severity::Unverified,
            format!(
                "Worker UID {} has access, but other Nginx processes could not be inspected. Verify all workers after rotation.",
                worker.uid
            ),
        ));
    }
    Some((
        Severity::Pass,
        format!(
            "Worker UID {} has directory search and file write permissions on the current path. Verify after rotation.",
            worker.uid
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uses_filesystem_ids_and_masks_named_acl() {
        let w = Worker::parse("Uid: 1 2 3 33\nGid: 1 2 3 12\nGroups: 7 9\nCapEff: 0000").unwrap();
        assert_eq!(w.uid, 33);
        assert_eq!(w.groups, [7, 9, 12]);
        let mut acl = vec![
            2, 0, 0, 0, 2, 0, 1, 0, 33, 0, 0, 0, 16, 0, 1, 0, 255, 255, 255, 255,
        ];
        assert_eq!(w.acl(&acl, 1), Some(true));
        acl[14] = 0;
        assert_eq!(w.acl(&acl, 1), Some(false));
        acl[8] = 34;
        assert_eq!(w.acl(&acl, 1), None);
    }
}
