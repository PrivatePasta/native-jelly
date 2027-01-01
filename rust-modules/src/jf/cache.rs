//! In-memory TTL + singleflight cache for Jellyfin read endpoints, keyed by `(origin, user_id)`.
//!
//! Eliminates duplicate concurrent requests (e.g. `metadata()` + `favourites::is_favourite()` +
//! `children()` all calling `GET /Items/{guid}` on Detail open) and repeated structural fetches
//! (`/UserViews`, `/System/Info/Public`) across a session.
//!
//! Only immutable or explicitly invalidated entries are cached. Watch-state writes (`scrobble`,
//! `unscrobble`, `favourites::set`, and playback progress/stop) evict the affected item.

use std::any::Any;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub(crate) const TTL_PUBLIC_INFO: Duration = Duration::from_secs(600);
pub(crate) const TTL_USER_VIEWS: Duration = Duration::from_secs(300);
pub(crate) const TTL_LIVETV_FORBIDDEN: Duration = Duration::from_secs(600);
pub(crate) const TTL_ITEM: Duration = Duration::from_secs(60);
pub(crate) const TTL_DETAIL_SIDE: Duration = Duration::from_secs(300);

const MAX_ENTRIES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Slot {
    PublicInfo,
    UserViews,
    LiveTvForbidden,
    ItemDto,
    MediaSegments,
    SpecialFeatures,
    LocalTrailers,
    Similar,
    CollectionsOf,
    SeriesSeasons,
    SeriesNextUp,
    SeasonEpisodes,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    origin: String,
    user: String,
    slot: Slot,
    id: String,
}

impl CacheKey {
    pub(crate) fn new(origin: &str, user: &str, slot: Slot, id: &str) -> Self {
        Self {
            origin: origin.to_ascii_lowercase(),
            user: user.to_string(),
            slot,
            id: id.to_string(),
        }
    }
}

type SharedValue = Arc<dyn Any + Send + Sync>;

struct Entry {
    value: SharedValue,
    stored_at: Instant,
    expires_at: Instant,
}

struct Inflight {
    done: Mutex<Option<Option<SharedValue>>>,
    cv: Condvar,
    stale: AtomicBool,
}

impl Inflight {
    fn new() -> Self {
        Self {
            done: Mutex::new(None),
            cv: Condvar::new(),
            stale: AtomicBool::new(false),
        }
    }

    fn mark_stale(&self) {
        self.stale.store(true, Ordering::Release);
    }

    fn is_stale(&self) -> bool {
        self.stale.load(Ordering::Acquire)
    }

    fn wait(&self) -> Option<SharedValue> {
        let mut guard = self.done.lock().unwrap_or_else(|e| e.into_inner());
        while guard.is_none() {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        guard.as_ref().and_then(Clone::clone)
    }

    fn finish(&self, value: Option<SharedValue>) {
        let mut guard = self.done.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(value);
        self.cv.notify_all();
    }
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<CacheKey, Entry>,
    inflight: HashMap<CacheKey, Arc<Inflight>>,
}

impl CacheState {
    fn insert(&mut self, key: CacheKey, value: SharedValue, ttl: Duration) {
        let now = Instant::now();
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(&key) {
            self.entries.retain(|_, e| now < e.expires_at);
            if self.entries.len() >= MAX_ENTRIES {
                if let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.stored_at)
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.entries.insert(
            key,
            Entry {
                value,
                stored_at: now,
                expires_at: now + ttl,
            },
        );
    }

    fn fresh(&self, key: &CacheKey, now: Instant) -> Option<SharedValue> {
        self.entries
            .get(key)
            .filter(|e| now < e.expires_at)
            .map(|e| Arc::clone(&e.value))
    }
}

struct Cache {
    state: Mutex<CacheState>,
}

impl Cache {
    fn new() -> Self {
        Self {
            state: Mutex::new(CacheState::default()),
        }
    }

    fn get_or_fetch<T: Clone + Send + Sync + 'static>(
        &self,
        key: CacheKey,
        ttl: Duration,
        label: &str,
        fetch: impl FnOnce() -> Option<T>,
    ) -> Option<T> {
        let _ = label;
        let (waiter, my_flight) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if let Some(v) = st.fresh(&key, now) {
                #[cfg(feature = "devtools")]
                nj_base::eventlog::log(&format!("api: cache hit {label}"));
                return v.downcast_ref::<T>().cloned();
            }
            if let Some(flight) = st.inflight.get(&key) {
                (Some(Arc::clone(flight)), None)
            } else {
                let flight = Arc::new(Inflight::new());
                st.inflight.insert(key.clone(), Arc::clone(&flight));
                (None, Some(flight))
            }
        };

        if let Some(flight) = waiter {
            #[cfg(feature = "devtools")]
            nj_base::eventlog::log(&format!("api: coalesced {label}"));
            return flight.wait().and_then(|v| v.downcast_ref::<T>().cloned());
        }
        let my_flight = my_flight.expect("leader always creates an inflight entry");

        struct Guard<'a> {
            cache: &'a Cache,
            key: CacheKey,
            flight: Arc<Inflight>,
            finished: bool,
        }
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                if !self.finished {
                    let mut st = self.cache.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st
                        .inflight
                        .get(&self.key)
                        .is_some_and(|f| Arc::ptr_eq(f, &self.flight))
                    {
                        st.inflight.remove(&self.key);
                    }
                    drop(st);
                    self.flight.finish(None);
                }
            }
        }

        let mut guard = Guard {
            cache: self,
            key,
            flight: my_flight,
            finished: false,
        };
        let result = fetch();
        let shared = result.clone().map(|v| Arc::new(v) as SharedValue);
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(v) = shared.as_ref().filter(|_| !guard.flight.is_stale()) {
                st.insert(guard.key.clone(), Arc::clone(v), ttl);
            }
            if st
                .inflight
                .get(&guard.key)
                .is_some_and(|f| Arc::ptr_eq(f, &guard.flight))
            {
                st.inflight.remove(&guard.key);
            }
        }
        guard.finished = true;
        guard.flight.finish(shared);
        result
    }

    fn get_fresh<T: Clone + Send + Sync + 'static>(&self, key: &CacheKey) -> Option<T> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.fresh(key, Instant::now())
            .and_then(|v| v.downcast_ref::<T>().cloned())
    }

    fn put<T: Send + Sync + 'static>(&self, key: CacheKey, value: T, ttl: Duration) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.insert(key, Arc::new(value), ttl);
    }

    fn remove(&self, key: &CacheKey) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.entries.remove(key);
        if let Some(flight) = st.inflight.remove(key) {
            flight.mark_stale();
        }
    }

    fn remove_matching(&self, pred: impl Fn(&CacheKey) -> bool) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.entries.retain(|k, _| !pred(k));
        st.inflight.retain(|k, flight| {
            if pred(k) {
                flight.mark_stale();
                false
            } else {
                true
            }
        });
    }

    fn clear(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.entries.clear();
        for (_, flight) in st.inflight.drain() {
            flight.mark_stale();
        }
    }
}

fn global() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(Cache::new)
}

pub(crate) fn get_or_fetch<T: Clone + Send + Sync + 'static>(
    key: CacheKey,
    ttl: Duration,
    label: &str,
    fetch: impl FnOnce() -> Option<T>,
) -> Option<T> {
    global().get_or_fetch(key, ttl, label, fetch)
}

pub(crate) fn livetv_is_forbidden(origin: &str, user: &str) -> bool {
    let key = CacheKey::new(origin, user, Slot::LiveTvForbidden, "");
    global().get_fresh::<bool>(&key).unwrap_or(false)
}

pub(crate) fn mark_livetv_forbidden(origin: &str, user: &str) {
    let key = CacheKey::new(origin, user, Slot::LiveTvForbidden, "");
    global().put(key, true, TTL_LIVETV_FORBIDDEN);
}

pub(crate) fn invalidate_item(origin: &str, user: &str, guid: &str) {
    if guid.is_empty() {
        return;
    }
    let origin = origin.to_ascii_lowercase();
    let prefix = format!("{guid}:");
    global().remove_matching(|k| {
        k.origin == origin
            && k.user == user
            && ((k.id == guid
                && matches!(
                    k.slot,
                    Slot::ItemDto
                        | Slot::MediaSegments
                        | Slot::SpecialFeatures
                        | Slot::LocalTrailers
                        | Slot::Similar
                        | Slot::CollectionsOf
                        | Slot::SeriesSeasons
                        | Slot::SeriesNextUp
                ))
                || (k.slot == Slot::SeasonEpisodes && k.id.starts_with(&prefix)))
    });
}

pub(crate) fn invalidate_item_dto(origin: &str, user: &str, guid: &str) {
    if guid.is_empty() {
        return;
    }
    global().remove(&CacheKey::new(origin, user, Slot::ItemDto, guid));
}

/// Invalidate an item's cached DTO plus any cached show Next Up / season episodes for the same
/// `(origin, user)`, because toggling watched/unwatched or stopping/pausing an episode changes
/// its parent series' Next Up and episode watched flags without supplying the series id here.
pub(crate) fn invalidate_watch_state(origin: &str, user: &str, guid: &str) {
    if guid.is_empty() {
        return;
    }
    let origin = origin.to_ascii_lowercase();
    global().remove_matching(|k| {
        k.origin == origin
            && k.user == user
            && ((k.slot == Slot::ItemDto && k.id == guid)
                || matches!(k.slot, Slot::SeriesNextUp | Slot::SeasonEpisodes))
    });
}

pub(crate) fn invalidate_for_refresh(origin: &str, guid: &str) {
    if guid.is_empty() {
        return;
    }
    let origin = origin.to_ascii_lowercase();
    let prefix = format!("{guid}:");
    global().remove_matching(|k| {
        k.origin == origin
            && ((k.id == guid && matches!(k.slot, Slot::ItemDto | Slot::SeriesNextUp))
                || (k.slot == Slot::SeasonEpisodes && k.id.starts_with(&prefix)))
    });
}

pub(crate) fn clear() {
    global().clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn caches_per_origin_and_user_and_invalidates() {
        let cache = Cache::new();
        let calls = AtomicUsize::new(0);
        let k1 = CacheKey::new("https://a.example", "u1", Slot::ItemDto, "g1");
        let k2 = CacheKey::new("https://a.example", "u2", Slot::ItemDto, "g1");
        let k1_case = CacheKey::new("HTTPS://A.EXAMPLE", "u1", Slot::ItemDto, "g1");

        assert_eq!(
            cache.get_or_fetch(k1.clone(), Duration::from_secs(60), "item", || {
                calls.fetch_add(1, Ordering::Relaxed);
                Some("v1".to_string())
            }),
            Some("v1".to_string())
        );
        assert_eq!(
            cache.get_or_fetch(k1_case, Duration::from_secs(60), "item", || {
                calls.fetch_add(1, Ordering::Relaxed);
                Some("v-dup".to_string())
            }),
            Some("v1".to_string())
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        assert_eq!(
            cache.get_or_fetch(k2, Duration::from_secs(60), "item", || {
                calls.fetch_add(1, Ordering::Relaxed);
                Some("v2".to_string())
            }),
            Some("v2".to_string())
        );
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        cache.remove(&k1);
        assert_eq!(
            cache.get_or_fetch(k1, Duration::from_secs(60), "item", || {
                calls.fetch_add(1, Ordering::Relaxed);
                Some("v3".to_string())
            }),
            Some("v3".to_string())
        );
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn coalesces_concurrent_fetches_into_one() {
        let cache = Arc::new(Cache::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let key = CacheKey::new("https://a.example", "u1", Slot::ItemDto, "g9");
        let c1 = Arc::clone(&cache);
        let c2 = Arc::clone(&cache);
        let n1 = Arc::clone(&calls);
        let n2 = Arc::clone(&calls);
        let k1 = key.clone();
        let k2 = key;

        let t1 = std::thread::spawn(move || {
            c1.get_or_fetch(k1, Duration::from_secs(60), "item", || {
                n1.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(40));
                Some(42u32)
            })
        });
        std::thread::sleep(Duration::from_millis(10));
        let t2 = std::thread::spawn(move || {
            c2.get_or_fetch(k2, Duration::from_secs(60), "item", || {
                n2.fetch_add(1, Ordering::Relaxed);
                Some(99u32)
            })
        });
        assert_eq!(t1.join().unwrap(), Some(42));
        assert_eq!(t2.join().unwrap(), Some(42));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn expires_and_never_caches_none() {
        let cache = Cache::new();
        let calls = AtomicUsize::new(0);
        let key = CacheKey::new("https://a.example", "u1", Slot::UserViews, "");

        assert_eq!(
            cache.get_or_fetch(key.clone(), Duration::from_millis(1), "views", || {
                calls.fetch_add(1, Ordering::Relaxed);
                None::<u32>
            }),
            None
        );
        assert_eq!(
            cache.get_or_fetch(key.clone(), Duration::from_millis(10), "views", || {
                calls.fetch_add(1, Ordering::Relaxed);
                Some(7u32)
            }),
            Some(7)
        );
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(
            cache.get_or_fetch(key, Duration::from_secs(60), "views", || {
                calls.fetch_add(1, Ordering::Relaxed);
                Some(8u32)
            }),
            Some(8)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn panic_in_fetch_wakes_waiters_and_clears_inflight() {
        let cache = Arc::new(Cache::new());
        let key = CacheKey::new("https://a.example", "u1", Slot::ItemDto, "boom");
        let c1 = Arc::clone(&cache);
        let c2 = Arc::clone(&cache);
        let k1 = key.clone();
        let k2 = key.clone();

        let t1 = std::thread::spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                c1.get_or_fetch(k1, Duration::from_secs(60), "item", || -> Option<u32> {
                    std::thread::sleep(Duration::from_millis(30));
                    panic!("boom");
                })
            }))
        });
        std::thread::sleep(Duration::from_millis(10));
        let t2 = std::thread::spawn(move || {
            c2.get_or_fetch(k2, Duration::from_secs(60), "item", || Some(1u32))
        });
        assert!(t1.join().unwrap().is_err());
        assert_eq!(t2.join().unwrap(), None);
        assert_eq!(
            cache.get_or_fetch(key, Duration::from_secs(60), "item", || Some(2u32)),
            Some(2)
        );
    }

    #[test]
    fn invalidation_prevents_inflight_fetch_from_caching_stale_value() {
        let cache = Arc::new(Cache::new());
        let key = CacheKey::new("https://a.example", "u1", Slot::ItemDto, "g1");
        let c1 = Arc::clone(&cache);
        let k1 = key.clone();

        let t1 = std::thread::spawn(move || {
            c1.get_or_fetch(k1, Duration::from_secs(60), "/Items/{guid}", || {
                std::thread::sleep(Duration::from_millis(40));
                Some("stale".to_string())
            })
        });
        std::thread::sleep(Duration::from_millis(10));
        cache.remove_matching(|k| k.slot == Slot::ItemDto && k.id == "g1");
        assert_eq!(t1.join().unwrap(), Some("stale".to_string()));
        assert_eq!(
            cache.get_or_fetch(key, Duration::from_secs(60), "/Items/{guid}", || {
                Some("fresh".to_string())
            }),
            Some("fresh".to_string())
        );
    }

    #[test]
    fn watch_state_and_refresh_invalidate_show_next_up_and_episodes() {
        let _guard = nj_base::testlock::serial();
        clear();
        let origin = "https://show.example";
        let user = "u1";
        let other_user = "u2";
        let put = |u: &str, slot: Slot, id: &str, v: &str| {
            let k = CacheKey::new(origin, u, slot, id);
            assert_eq!(
                global().get_or_fetch(k, Duration::from_secs(60), "t", || Some(v.to_string())),
                Some(v.to_string())
            );
        };
        let get = |u: &str, slot: Slot, id: &str| {
            global().get_fresh::<String>(&CacheKey::new(origin, u, slot, id))
        };

        put(user, Slot::ItemDto, "ep1", "e1");
        put(user, Slot::SeriesNextUp, "s1", "n1");
        put(user, Slot::SeasonEpisodes, "s1:sea1", "se1");
        put(user, Slot::SeriesSeasons, "s1", "ss1");
        put(other_user, Slot::SeriesNextUp, "s1", "other");
        invalidate_watch_state(origin, user, "ep1");
        assert_eq!(get(user, Slot::ItemDto, "ep1"), None);
        assert_eq!(get(user, Slot::SeriesNextUp, "s1"), None);
        assert_eq!(get(user, Slot::SeasonEpisodes, "s1:sea1"), None);
        assert_eq!(get(user, Slot::SeriesSeasons, "s1").as_deref(), Some("ss1"));
        assert_eq!(get(other_user, Slot::SeriesNextUp, "s1").as_deref(), Some("other"));

        put(user, Slot::ItemDto, "s1", "dto1");
        put(user, Slot::SeriesNextUp, "s1", "n2");
        put(user, Slot::SeasonEpisodes, "s1:sea1", "se2");
        put(user, Slot::SeasonEpisodes, "s2:sea2", "se_other");
        invalidate_for_refresh(origin, "s1");
        assert_eq!(get(user, Slot::ItemDto, "s1"), None);
        assert_eq!(get(user, Slot::SeriesNextUp, "s1"), None);
        assert_eq!(get(user, Slot::SeasonEpisodes, "s1:sea1"), None);
        assert_eq!(get(user, Slot::SeasonEpisodes, "s2:sea2").as_deref(), Some("se_other"));
        clear();
    }
}
