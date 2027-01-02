//! **The event log** — `/tmp/nativejelly-events.log` on the television, the app's one support channel.
//!
//! [`log`] is the ONE sink every module writes through; [`redact_tokens`] and [`scrub`] are the
//! guards every line passes on the way, and [`ring`] is the lab's tap. It lives in the base layer
//! (docs/module-layers.md) and names nothing outside itself but `paths`, so any module may log
//! without naming the application, and the log closes no module cycle. It
//! used to be `log` in `lib.rs`, and reaching the lab ring through `lab` from there put every
//! caller above the whole app in the module graph.

/// The redaction pass every line takes before the file write ([`scrub::scrub_local`]), and the
/// stricter one a Cloud Lab upload takes ([`scrub::scrub`]). **Ungated**: its assertions must run in
/// the default `make check`. See the module's doc for why there are two exits and why only the
/// remote one may drop a line.
pub mod scrub;
/// The bounded in-memory record ring, tapped by [`log`] one call below the redaction. Behind the
/// lab feature: a build without it has nothing to put in a ring.
#[cfg(feature = "lab-diagnostics")]
pub mod ring;

/// Strip any PMS/plex.tv token from a line bound for the event log.
///
/// **This is a backstop, not the policy.** The policy is that no call site formats a URL into a log
/// line at all — but that policy was violated for months by one `-> {url}` in `route::retranscode`,
/// reached by an ordinary audio-track switch, and the app's whole support channel is "send us
/// `/tmp/nativejelly-events.log`". So the class is closed HERE, where every line passes, rather than
/// at the call sites, where the next one is one `format!` away from re-opening it.
///
/// Matches the parameter name rather than the value: the token is a short unstructured alphanumeric
/// with no distinguishing shape, so it cannot be recognised on its own — but it only ever reaches a
/// string as `X-Plex-Token=…`, appended by the single choke point in `plex::client`. The value runs
/// to the next `&` or whitespace, i.e. the end of that query parameter.
///
/// Cheap by construction: the `find` is a no-op scan for the overwhelming majority of lines, and
/// the log is written a few times a second at most, never per frame.
///
/// Jellyfin's one query credential, `ApiKey=` (appended last by `jf::url::with_api_key`, the same
/// shape), is covered the same way.
pub fn redact_tokens(m: &str) -> std::borrow::Cow<'_, str> {
    const KEYS: [&str; 2] = ["X-Plex-Token=", "ApiKey="];
    if !KEYS.iter().any(|k| m.contains(k)) {
        return std::borrow::Cow::Borrowed(m);
    }
    let mut out = m.to_string();
    for key in KEYS {
        out = redact_param(&out, key);
    }
    std::borrow::Cow::Owned(out)
}

fn redact_param(m: &str, key: &str) -> String {
    let mut out = String::with_capacity(m.len());
    let mut rest = m;
    while let Some(at) = rest.find(key) {
        out.push_str(&rest[..at + key.len()]);
        out.push_str("<redacted>");
        let after = &rest[at + key.len()..];
        // the value ends at the next query separator or any whitespace — whichever comes first
        let end = after
            .find(|c: char| c == '&' || c.is_whitespace())
            .unwrap_or(after.len());
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// The event log's path. One definition, because three things open this file: `log` below,
/// the simulator binary (which truncates it at startup), and `src/main.c` on the television — and
/// the last of those cannot see this module, which is what [`crate::paths::ENV_STEERABLE`] guarantees.
pub fn events_log() -> std::path::PathBuf {
    crate::paths::in_runtime_dir(crate::paths::runtime_file::EVENTS)
}

fn open_private_log_append(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "unsafe log sink",
        ));
    }
    if meta.permissions().mode() & 0o777 != 0o600 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Append one complete record with one [`std::io::Write::write`] call. The event log has several
/// independently opened `O_APPEND` descriptors; formatting the line and newline separately lets
/// another thread append between them, gluing two otherwise valid records together.
fn write_log_line(writer: &mut impl std::io::Write, line: &str) -> std::io::Result<()> {
    let mut record = Vec::with_capacity(line.len() + 1);
    record.extend_from_slice(line.as_bytes());
    record.push(b'\n');
    match writer.write(&record)? {
        written if written == record.len() => Ok(()),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "partial event-log record",
        )),
    }
}

/// Append one line to the on-device event log (`/tmp/nativejelly-events.log`) — the primary debugging
/// surface (`make run` fetches it). The ONE shared sink; modules bring it in as `use crate::eventlog::log;`.
///
/// Every line goes through [`redact_tokens`] first — see its doc for why the guard lives here.
pub fn log(m: &str) {
    // Through the instance root, not a literal: several host simulators run at once, and one
    // shared event log would interleave their lines into something no run can be graded from.
    // On the television the root is `/tmp`, so this is byte-for-byte the path it always was —
    // `make run`, `tests/run.py` and every skill recipe still read the same file.
    let p = events_log();
    // The FULL local pass, not just the token backstop: identities, hostnames and bare
    // addresses are rewritten before anything reaches the disk. `scrub_local` never DROPS a line —
    // see its doc for why the network exit may and this one may not.
    let line = crate::eventlog::scrub::scrub_local(m);
    // The lab ring taps the log HERE, one call below the redaction, so it is by construction a
    // strict subset of the file every other tool reads and inherits the credential backstop above.
    // Compiled out without the `lab-diagnostics` feature — see `lab`.
    #[cfg(feature = "lab-diagnostics")]
    crate::eventlog::ring::record(&line);
    if let Ok(mut f) = open_private_log_append(&p) {
        let _ = write_log_line(&mut f, &line);
    }
    events_mirror().append(&line);
    health_log().mirror(&line);
    playback_log().mirror(&line);
}

/// Maximum bytes per mirrored `events.log` file before rotating to `events.prev.log`.
const EVENTS_MIRROR_MAX_BYTES: u64 = 2 * 1024 * 1024;

struct EventsMirrorState {
    path: std::path::PathBuf,
    bytes_written: u64,
}

struct EventsMirror {
    candidates: Vec<std::path::PathBuf>,
    max_bytes: u64,
    state: std::sync::Mutex<Option<EventsMirrorState>>,
}

impl EventsMirror {
    fn new(candidates: Vec<std::path::PathBuf>, max_bytes: u64) -> Self {
        Self {
            candidates,
            max_bytes,
            state: std::sync::Mutex::new(None),
        }
    }

    fn select_or_rotate(candidates: &[std::path::PathBuf], max_bytes: u64) -> Option<(std::fs::File, std::path::PathBuf, u64)> {
        let euid = unsafe { libc::geteuid() };
        for cur in candidates {
            let Some(parent) = cur.parent() else { continue };
            if !parent.is_dir() {
                continue;
            }
            let prev = crate::paths::events_mirror_prev_path(cur);
            let Ok(cur_exists) = is_safe_existing_file(cur, euid) else { continue };
            if is_safe_existing_file(&prev, euid).is_err() {
                continue;
            }
            let mut size = if cur_exists {
                std::fs::symlink_metadata(cur).map(|m| m.len()).unwrap_or(0)
            } else {
                0
            };
            let truncate = if cur_exists && size >= max_bytes {
                let _ = std::fs::rename(cur, &prev);
                size = 0;
                true
            } else {
                false
            };
            if let Ok(file) = open_readable_log(cur, truncate) {
                return Some((file, cur.clone(), size));
            }
        }
        None
    }

    fn append(&self, scrubbed_line: &str) {
        if self.candidates.is_empty() {
            return;
        }
        let needed = (scrubbed_line.len() as u64).saturating_add(1);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let euid = unsafe { libc::geteuid() };
        let need_rotate = guard.as_ref().is_some_and(|st| st.bytes_written.saturating_add(needed) > self.max_bytes);
        if need_rotate {
            if let Some(st) = guard.take() {
                let prev = crate::paths::events_mirror_prev_path(&st.path);
                if is_safe_existing_file(&st.path, euid) == Ok(true) && is_safe_existing_file(&prev, euid).is_ok() {
                    let _ = std::fs::rename(&st.path, &prev);
                }
            }
        }
        if let Some(st) = guard.as_mut() {
            if let Ok(mut f) = open_readable_log(&st.path, false) {
                if write_log_line(&mut f, scrubbed_line).is_ok() {
                    st.bytes_written = st.bytes_written.saturating_add(needed);
                    return;
                }
            }
            *guard = None;
        }
        if let Some((mut f, path, size)) = Self::select_or_rotate(&self.candidates, self.max_bytes) {
            if write_log_line(&mut f, scrubbed_line).is_ok() {
                *guard = Some(EventsMirrorState {
                    path,
                    bytes_written: size.saturating_add(needed),
                });
            }
        }
    }
}

fn events_mirror() -> &'static EventsMirror {
    static MIRROR: std::sync::OnceLock<EventsMirror> = std::sync::OnceLock::new();
    MIRROR.get_or_init(|| {
        EventsMirror::new(
            crate::paths::events_mirror_candidates(),
            EVENTS_MIRROR_MAX_BYTES,
        )
    })
}

/// Maximum bytes per health log run before rotating into `health.prev.log`.
const HEALTH_LOG_MAX_BYTES: u64 = 512 * 1024;

struct HealthLogState {
    path: std::path::PathBuf,
    bytes_written: u64,
}

struct HealthLog {
    candidates: Vec<std::path::PathBuf>,
    max_bytes: u64,
    state: std::sync::Mutex<Option<HealthLogState>>,
}

fn is_health_line(line: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "install: ",
        "webos: ",
        "lifecycle: ",
        "LIFECYCLE: ",
        "SDL_QUIT ",
        "EXIT key:",
        "root press:",
        "restart: ",
        "shutdown: ",
        "mem: ",
        "feed abi:",
        "main-thread hang",
        "=== start:",
        "=== end:",
        "ff: demux ended",
        "SMP: Unload returned",
        "THREADJOIN scrobble",
        "native lifecycle: off-frame Unload",
        "timeline stopped ",
    ];
    PREFIXES.iter().any(|p| line.starts_with(p))
}

impl HealthLog {
    fn new(candidates: Vec<std::path::PathBuf>, max_bytes: u64) -> Self {
        Self {
            candidates,
            max_bytes,
            state: std::sync::Mutex::new(None),
        }
    }

    fn open_fresh(candidates: &[std::path::PathBuf]) -> Option<(std::fs::File, std::path::PathBuf)> {
        let euid = unsafe { libc::geteuid() };
        for cur in candidates {
            let Some(parent) = cur.parent() else { continue };
            if !parent.is_dir() {
                continue;
            }
            let prev = crate::paths::health_log_prev_path(cur);
            let Ok(cur_exists) = is_safe_existing_file(cur, euid) else { continue };
            if is_safe_existing_file(&prev, euid).is_err() {
                continue;
            }
            if cur_exists {
                let _ = std::fs::rename(cur, &prev);
            }
            if let Ok(file) = open_readable_log(cur, true) {
                return Some((file, cur.clone()));
            }
        }
        None
    }

    fn mirror(&self, scrubbed_line: &str) {
        if self.candidates.is_empty() || !is_health_line(scrubbed_line) {
            return;
        }
        let needed = (scrubbed_line.len() as u64).saturating_add(1);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let euid = unsafe { libc::geteuid() };
        let need_rotate = guard
            .as_ref()
            .is_some_and(|st| st.bytes_written.saturating_add(needed) > self.max_bytes);
        if need_rotate {
            if let Some(st) = guard.take() {
                let prev = crate::paths::health_log_prev_path(&st.path);
                if is_safe_existing_file(&st.path, euid) == Ok(true)
                    && is_safe_existing_file(&prev, euid).is_ok()
                {
                    let _ = std::fs::rename(&st.path, &prev);
                }
            }
        }
        if let Some(st) = guard.as_mut() {
            if let Ok(mut f) = open_readable_log(&st.path, false) {
                if write_log_line(&mut f, scrubbed_line).is_ok() {
                    st.bytes_written = st.bytes_written.saturating_add(needed);
                    return;
                }
            }
            *guard = None;
        }
        if let Some((mut f, path)) = Self::open_fresh(&self.candidates) {
            if write_log_line(&mut f, scrubbed_line).is_ok() {
                *guard = Some(HealthLogState {
                    path,
                    bytes_written: needed,
                });
            }
        }
    }
}

fn health_log() -> &'static HealthLog {
    static LOG: std::sync::OnceLock<HealthLog> = std::sync::OnceLock::new();
    LOG.get_or_init(|| {
        HealthLog::new(crate::paths::health_log_candidates(), HEALTH_LOG_MAX_BYTES)
    })
}

/// World-readable mode (octal `0644`, `rw-r--r--`) so webOS Dev Manager can download the
/// scrubbed playback log even when its SSH user differs from the jailed app's uid.
const PLAYBACK_LOG_MODE: u32 = 0o644;

/// Maximum bytes written to a single title's playback log before truncating cleanly.
const PLAYBACK_LOG_MAX_BYTES: u64 = 4 * 1024 * 1024;

struct ActivePlayback {
    session_key: String,
    path: std::path::PathBuf,
    started_at: std::time::Instant,
    bytes_written: u64,
    truncated: bool,
    suppressed_key_repeats: u32,
}

fn is_held_key_repeat(line: &str) -> bool {
    let Some((_, raw)) = line.split_once("] key type=0x300 raw=") else {
        return false;
    };
    raw.as_bytes().get(32..36) == Some(b"0101")
}

fn is_redundant_displayed_cb(line: &str) -> bool {
    (line.starts_with("smp_cb type=49 ") || line.starts_with("smp_cb type=47 "))
        && line.ends_with(" str=")
}

struct PlaybackLog {
    active: std::sync::atomic::AtomicBool,
    candidates: Vec<std::path::PathBuf>,
    max_bytes: u64,
    state: std::sync::Mutex<Option<ActivePlayback>>,
}

fn is_safe_existing_file(path: &std::path::Path, euid: u32) -> Result<bool, ()> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_file() && meta.uid() == euid {
                Ok(true)
            } else {
                Err(())
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(()),
    }
}

fn open_readable_log(path: &std::path::Path, truncate: bool) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true)
        .write(true)
        .mode(PLAYBACK_LOG_MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "unsafe playback log sink",
        ));
    }
    if meta.permissions().mode() & 0o777 != PLAYBACK_LOG_MODE {
        file.set_permissions(std::fs::Permissions::from_mode(PLAYBACK_LOG_MODE))?;
    }
    Ok(file)
}

fn format_playback_record(started_at: std::time::Instant, line: &str) -> String {
    let ms = started_at.elapsed().as_millis();
    format!("[+{ms}ms] {line}")
}

impl PlaybackLog {
    fn new(candidates: Vec<std::path::PathBuf>, max_bytes: u64) -> Self {
        Self {
            active: std::sync::atomic::AtomicBool::new(false),
            candidates,
            max_bytes,
            state: std::sync::Mutex::new(None),
        }
    }

    fn flush_key_repeats(st: &mut ActivePlayback, max_bytes: u64) {
        let count = std::mem::take(&mut st.suppressed_key_repeats);
        if count > 0 {
            Self::write_capped(
                st,
                max_bytes,
                &format!("key: suppressed {count} held-key repeats"),
            );
        }
    }

    fn write_capped(st: &mut ActivePlayback, max_bytes: u64, raw_line: &str) {
        if st.truncated {
            return;
        }
        let formatted = format_playback_record(st.started_at, raw_line);
        let needed = (formatted.len() as u64).saturating_add(1);
        if st.bytes_written.saturating_add(needed) > max_bytes {
            let notice = format_playback_record(
                st.started_at,
                &format!("=== playback log truncated at {max_bytes} bytes ==="),
            );
            if let Ok(mut f) = open_readable_log(&st.path, false) {
                let _ = write_log_line(&mut f, &notice);
            }
            st.truncated = true;
            return;
        }
        if let Ok(mut f) = open_readable_log(&st.path, false) {
            if write_log_line(&mut f, &formatted).is_ok() {
                st.bytes_written = st.bytes_written.saturating_add(needed);
            }
        }
    }

    fn start(&self, session_key: &str, header: &str) -> Option<std::path::PathBuf> {
        let scrubbed_header = crate::eventlog::scrub::scrub_local(header);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = guard.as_mut() {
            if st.session_key == session_key {
                Self::flush_key_repeats(st, self.max_bytes);
                Self::write_capped(
                    st,
                    self.max_bytes,
                    &format!("=== reload: {scrubbed_header} ==="),
                );
                return Some(st.path.clone());
            }
        }
        let euid = unsafe { libc::geteuid() };
        for cur in &self.candidates {
            let Some(parent) = cur.parent() else { continue };
            if !parent.is_dir() {
                continue;
            }
            let prev = crate::paths::playback_log_prev_path(cur);
            let Ok(cur_exists) = is_safe_existing_file(cur, euid) else { continue };
            if is_safe_existing_file(&prev, euid).is_err() {
                continue;
            }
            if cur_exists {
                let _ = std::fs::rename(cur, &prev);
            }
            let Ok(mut f) = open_readable_log(cur, true) else { continue };
            let started_at = std::time::Instant::now();
            let first = format!("[+0ms] === start: {scrubbed_header} ===");
            let written = if write_log_line(&mut f, &first).is_ok() {
                (first.len() as u64).saturating_add(1)
            } else {
                continue;
            };
            *guard = Some(ActivePlayback {
                session_key: session_key.to_string(),
                path: cur.clone(),
                started_at,
                bytes_written: written,
                truncated: false,
                suppressed_key_repeats: 0,
            });
            self.active.store(true, std::sync::atomic::Ordering::Release);
            return Some(cur.clone());
        }
        *guard = None;
        self.active.store(false, std::sync::atomic::Ordering::Release);
        None
    }

    fn mirror(&self, scrubbed_line: &str) {
        if !self.active.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = guard.as_mut() {
            if st.truncated {
                return;
            }
            if is_redundant_displayed_cb(scrubbed_line) {
                return;
            }
            if is_held_key_repeat(scrubbed_line) {
                st.suppressed_key_repeats = st.suppressed_key_repeats.saturating_add(1);
                return;
            }
            Self::flush_key_repeats(st, self.max_bytes);
            Self::write_capped(st, self.max_bytes, scrubbed_line);
        }
    }

    fn end(&self, footer: &str) {
        if !self.active.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let scrubbed_footer = crate::eventlog::scrub::scrub_local(footer);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut st) = guard.take() {
            Self::flush_key_repeats(&mut st, self.max_bytes);
            Self::write_capped(
                &mut st,
                self.max_bytes,
                &format!("=== end: {scrubbed_footer} ==="),
            );
        }
        self.active.store(false, std::sync::atomic::Ordering::Release);
    }
}

fn playback_log() -> &'static PlaybackLog {
    static LOG: std::sync::OnceLock<PlaybackLog> = std::sync::OnceLock::new();
    LOG.get_or_init(|| {
        PlaybackLog::new(
            crate::paths::playback_log_candidates(),
            PLAYBACK_LOG_MAX_BYTES,
        )
    })
}

/// Begin mirroring [`log`] lines into the per-title playback log (`last-playback.log`), rotating
/// the previous title's log to `prev-playback.log` when `session_key` changes. Returns the chosen
/// file path so the caller may note it in the main event log outside the playback-log lock.
pub fn playback_log_start(session_key: &str, header: &str) -> Option<std::path::PathBuf> {
    let scrubbed = crate::eventlog::scrub::scrub_local(header);
    health_log().mirror(&scrubbed);
    playback_log().start(session_key, header)
}

/// Close the active per-title playback log after appending a summary footer.
pub fn playback_log_end(footer: &str) {
    let scrubbed = crate::eventlog::scrub::scrub_local(footer);
    health_log().mirror(&scrubbed);
    playback_log().end(footer);
}

/// The log's credential backstop. These run on the pure function, so they need no filesystem.
#[cfg(test)]
mod redact_tests {
    use super::redact_tokens;

    /// The exact line that shipped: a transcode URL with the token appended last.
    #[test]
    fn a_token_at_the_end_of_a_url_does_not_survive() {
        let line = "retranscode rk=42 -> http://10.0.0.2:32400/video/:/transcode/universal/start.mkv?protocol=http&X-Plex-Token=aBcD1234xyzQ";
        let out = redact_tokens(line);
        assert!(!out.contains("aBcD1234xyzQ"), "token survived: {out}");
        assert!(out.contains("X-Plex-Token=<redacted>"));
        assert!(
            out.contains("start.mkv"),
            "the diagnostic half must survive"
        );
    }

    /// A token in the MIDDLE keeps the parameters after it — the redaction ends at `&`, so a line
    /// is not silently truncated from the token onward (which would hide the very fields that make
    /// the line worth logging).
    #[test]
    fn a_token_mid_url_ends_at_the_ampersand() {
        let out = redact_tokens("GET /x?X-Plex-Token=SECRET&audio=3&sub=1 ok");
        assert!(!out.contains("SECRET"));
        assert!(out.contains("audio=3") && out.contains("sub=1") && out.ends_with(" ok"));
    }

    /// Jellyfin's query credential, mid-URL and last, is caught by the same backstop.
    #[test]
    fn a_jellyfin_api_key_does_not_survive() {
        let out = redact_tokens(
            "play -> http://10.0.0.2:8096/videos/x/stream.mkv?MediaSourceId=a&ApiKey=JFSECRET&EnableAudio=1",
        );
        assert!(!out.contains("JFSECRET"), "{out}");
        assert!(out.contains("ApiKey=<redacted>") && out.contains("EnableAudio=1"), "{out}");
        assert!(!redact_tokens("GET /Users/Me?ApiKey=LAST").contains("LAST"));
    }

    /// More than one occurrence on one line (two URLs logged together).
    #[test]
    fn every_occurrence_is_scrubbed_not_just_the_first() {
        let out = redact_tokens("a=?X-Plex-Token=AAA b=?X-Plex-Token=BBB");
        assert!(!out.contains("AAA") && !out.contains("BBB"), "{out}");
        assert_eq!(out.matches("<redacted>").count(), 2);
    }

    /// A token at the very end of the string (no trailing separator) must not panic or be missed.
    #[test]
    fn a_token_at_end_of_line_is_scrubbed() {
        let out = redact_tokens("tail X-Plex-Token=ZZZ");
        assert_eq!(out, "tail X-Plex-Token=<redacted>");
    }

    /// The common case is untouched and allocation-free.
    #[test]
    fn an_ordinary_line_is_borrowed_unchanged() {
        let line = "feed v#12 reply=Ok";
        assert!(matches!(redact_tokens(line), std::borrow::Cow::Borrowed(_)));
        assert_eq!(redact_tokens(line), line);
    }

    /// Multi-byte content must not panic the slicing (the app logs remote tokens and item titles).
    #[test]
    fn multibyte_text_around_a_token_does_not_panic() {
        let out = redact_tokens("séance ☃ ?X-Plex-Token=Q1 — après");
        assert!(!out.contains("Q1"));
        assert!(out.contains("séance") && out.contains("après"));
    }
}

#[cfg(test)]
mod private_log_tests {
    use super::{open_private_log_append, write_log_line};
    use std::io::Write;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn a_symlink_cannot_redirect_the_rust_log_sink() {
        let _g = crate::testlock::serial();
        let dir = std::env::temp_dir().join(format!("plx-rust-log-{}", std::process::id()));
        let _ = std::fs::create_dir(&dir);
        let victim = dir.join("victim");
        let sink = dir.join("sink");
        let _ = std::fs::remove_file(&sink);
        std::fs::write(&victim, b"unchanged").unwrap();
        symlink(&victim, &sink).unwrap();
        assert!(open_private_log_append(&sink).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"unchanged");
        let _ = std::fs::remove_file(&sink);

        std::fs::write(&sink, b"").unwrap();
        std::fs::set_permissions(&sink, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut file = open_private_log_append(&sink).unwrap();
        file.write_all(b"safe").unwrap();
        assert_eq!(
            std::fs::metadata(&sink).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let _ = std::fs::remove_file(sink);
        let _ = std::fs::remove_file(victim);
        let _ = std::fs::remove_dir(dir);
    }

    #[test]
    fn each_log_line_is_one_newline_terminated_write() {
        #[derive(Default)]
        struct Sink {
            calls: usize,
            bytes: Vec<u8>,
        }
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.calls += 1;
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut sink = Sink::default();
        write_log_line(&mut sink, "install: id=com.sostk.nativejelly.debug").unwrap();
        assert_eq!(sink.calls, 1);
        assert_eq!(sink.bytes, b"install: id=com.sostk.nativejelly.debug\n");
    }
}

#[cfg(test)]
mod playback_log_tests {
    use super::PlaybackLog;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nj-pblog-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rotates_on_new_title_keeps_prev_and_preserves_on_reload() {
        let dir = temp_dir("rotate");
        let cur = dir.join(crate::paths::PLAYBACK_LOG_NAME);
        let prev = crate::paths::playback_log_prev_path(&cur);
        let pbl = PlaybackLog::new(vec![cur.clone()], 64 * 1024);

        // Inactive mirror does not create the file.
        pbl.mirror("idle line");
        assert!(!cur.exists());

        assert_eq!(pbl.start("title-1", "hdr-1"), Some(cur.clone()));
        assert_eq!(
            std::fs::metadata(&cur).unwrap().permissions().mode() & 0o777,
            0o644
        );
        pbl.mirror("line-a");
        // Same session_key (reload) does NOT rotate.
        assert_eq!(pbl.start("title-1", "reload-hdr"), Some(cur.clone()));
        assert!(!prev.exists());
        pbl.mirror("line-b");
        pbl.end("stopped");

        // New title rotates title-1 to prev-playback.log.
        assert_eq!(pbl.start("title-2", "hdr-2"), Some(cur.clone()));
        pbl.mirror("line-c");
        let prev_text = std::fs::read_to_string(&prev).unwrap();
        let cur_text = std::fs::read_to_string(&cur).unwrap();
        assert!(prev_text.contains("hdr-1") && prev_text.contains("line-a"));
        assert!(prev_text.contains("=== reload: reload-hdr ==="));
        assert!(prev_text.contains("line-b") && prev_text.contains("=== end: stopped ==="));
        assert!(cur_text.contains("hdr-2") && cur_text.contains("line-c"));
        assert!(!cur_text.contains("title-1") && !cur_text.contains("line-a"));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn enforces_size_cap_and_rejects_symlinks() {
        let dir = temp_dir("cap-sym");
        let victim = dir.join("victim");
        std::fs::write(&victim, b"untouched").unwrap();
        let bad = dir.join("bad-last-playback.log");
        symlink(&victim, &bad).unwrap();
        let good = dir.join("good-last-playback.log");

        let pbl = PlaybackLog::new(vec![bad, good.clone()], 120);
        assert_eq!(pbl.start("title-1", "hdr"), Some(good.clone()));
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");

        for i in 0..20 {
            pbl.mirror(&format!("event line number {i} padding padding"));
        }
        let text = std::fs::read_to_string(&good).unwrap();
        assert!(text.contains("=== playback log truncated at 120 bytes ==="), "{text}");
        assert!(text.len() < 260, "log grew past cap notice: {}", text.len());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn events_mirror_rotates_and_rejects_symlinks() {
        let dir = temp_dir("evmirror");
        let victim = dir.join("victim");
        std::fs::write(&victim, b"untouched").unwrap();
        let bad = dir.join("bad-events.log");
        symlink(&victim, &bad).unwrap();
        let good = dir.join("good-events.log");
        let prev = crate::paths::events_mirror_prev_path(&good);

        let mirror = super::EventsMirror::new(vec![bad, good.clone()], 40);
        mirror.append("first line 1234567890");
        mirror.append("second line 1234567890");
        mirror.append("third line 1234567890");
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(
            std::fs::metadata(&good).unwrap().permissions().mode() & 0o777,
            0o644
        );
        let prev_text = std::fs::read_to_string(&prev).unwrap();
        let cur_text = std::fs::read_to_string(&good).unwrap();
        assert!(prev_text.contains("second line"), "{prev_text}");
        assert!(cur_text.contains("third line"), "{cur_text}");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn suppresses_held_key_repeats_and_redundant_displayed_callbacks() {
        let dir = temp_dir("noise");
        let cur = dir.join(crate::paths::PLAYBACK_LOG_NAME);
        let pbl = PlaybackLog::new(vec![cur.clone()], 64 * 1024);

        assert_eq!(pbl.start("title-1", "hdr"), Some(cur.clone()));
        pbl.mirror("[1] key type=0x300 raw=00030000d30e010001000000020000000100b3ff4f0000004f0000400000b3ff");
        pbl.mirror("[2] key type=0x300 raw=00030000d30e010001000000020000000101b3ff4f0000004f0000400000b3ff");
        pbl.mirror("[3] key type=0x300 raw=00030000d40e010001000000020000000101b3ff4f0000004f0000400000b3ff");
        pbl.mirror("smp_cb type=49 num=512 str=");
        pbl.mirror("sink: displayed=512 (type=49)");
        pbl.mirror("smp_cb type=47 num=24 str=");
        pbl.mirror("sink: displayed=24 (type=47)");
        pbl.mirror("smp_cb type=49 num=512 str=extra");
        pbl.mirror("[4] key type=0x301 raw=01030000d50e010001000000020000000000b3ff4f0000004f0000400000b3ff");
        pbl.end("eof");

        let text = std::fs::read_to_string(&cur).unwrap();
        assert!(text.contains("[1] key type=0x300"), "{text}");
        assert!(!text.contains("[2] key type=0x300"), "{text}");
        assert!(!text.contains("[3] key type=0x300"), "{text}");
        assert!(text.contains("key: suppressed 2 held-key repeats"), "{text}");
        assert!(!text.contains("smp_cb type=49 num=512 str=\n"), "{text}");
        assert!(!text.contains("smp_cb type=47 num=24 str=\n"), "{text}");
        assert!(text.contains("sink: displayed=512 (type=49)"), "{text}");
        assert!(text.contains("sink: displayed=24 (type=47)"), "{text}");
        assert!(text.contains("smp_cb type=49 num=512 str=extra"), "{text}");
        assert!(text.contains("[4] key type=0x301"), "{text}");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn health_log_filters_noise_rotates_prior_run_and_rejects_symlinks() {
        assert!(super::is_health_line("install: id=com.example"));
        assert!(super::is_health_line("lifecycle: register=ok"));
        assert!(super::is_health_line("SDL_QUIT received (route=player pos=12s)"));
        assert!(super::is_health_line("mem: rss_kb=100 hwm_kb=120 avail_kb=500 tex=1/2 reason=tick"));
        assert!(super::is_health_line("feed abi: cxx11 dtor=0 first_reply_len=21"));
        assert!(super::is_health_line("main-thread hang: 301ms in unlabeled"));
        assert!(super::is_health_line("=== end: pos=100 dur=200 presented=1 ==="));
        assert!(!super::is_health_line("sink: displayed=100 (type=49)"));
        assert!(!super::is_health_line("feed v#10 sz=100"));
        assert!(!super::is_health_line("assperf: window_ms=100"));
        assert!(!super::is_health_line("loop=60 route=player fps=60"));

        let dir = temp_dir("healthlog");
        let victim = dir.join("victim");
        std::fs::write(&victim, b"untouched").unwrap();
        let bad = dir.join("bad-health.log");
        symlink(&victim, &bad).unwrap();
        let good = dir.join("good-health.log");
        let prev = crate::paths::health_log_prev_path(&good);
        std::fs::write(&good, b"prior run\n").unwrap();

        let hlog = super::HealthLog::new(vec![bad, good.clone()], 4096);
        hlog.mirror("sink: displayed=1 (type=49)");
        hlog.mirror("lifecycle: register=ok");
        hlog.mirror("mem: rss_kb=10 hwm_kb=10 avail_kb=20 tex=0/0 reason=boot");
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(
            std::fs::metadata(&good).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(std::fs::read_to_string(&prev).unwrap(), "prior run\n");
        let cur_text = std::fs::read_to_string(&good).unwrap();
        assert!(!cur_text.contains("sink: displayed="), "{cur_text}");
        assert!(cur_text.contains("lifecycle: register=ok"), "{cur_text}");
        assert!(cur_text.contains("mem: rss_kb=10"), "{cur_text}");

        let _ = std::fs::remove_dir_all(dir);
    }
}
