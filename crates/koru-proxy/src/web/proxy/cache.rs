//! The response cache: Pingora's cache layer, kept in memory.
//!
//! What is stored is what the upstream marks cacheable (`Cache-Control`,
//! `Expires`); there is no default lifetime. The lookup runs after
//! `request_filter`, so the firewall, bans, rate limits, passwords and the
//! browser challenge apply to every request, hit or not; the copy is taken
//! before `response_filter`, so response headers, the nonce, `substitute`
//! and compression are applied to each answer as it leaves.
//!
//! Never stored: answers with `Set-Cookie`; answers to requests with
//! `Authorization`; answers that vary by more than their encoding; anything
//! on a site or route behind a password, forward authentication or client
//! certificates (one user's answer must not reach another).
//!
//! The store is Pingora's `MemCache`, bounded by an LRU eviction manager of
//! `server.cache.size` bytes of bodies (headers are not counted). Pingora
//! marks `MemCache` as meant for tests; koru uses it with that bound and
//! says so. Its size is fixed when the cache is first used: a new size
//! needs a restart.

use super::*;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};

use pingora::cache::cache_control::CacheControl;
use pingora::cache::eviction::simple_lru::Manager;
use pingora::cache::lock::{CacheKeyLockImpl, CacheLock};
use pingora::cache::{CacheKey, CacheMetaDefaults, CachePhase, MemCache, NoCacheReason, RespCacheable};

static STORE: LazyLock<MemCache> = LazyLock::new(MemCache::new);
static EVICTION: OnceLock<Manager> = OnceLock::new();
/// One request fills an entry; the others wait for it rather than all
/// asking the upstream at once.
static LOCK: LazyLock<Box<CacheKeyLockImpl>> = LazyLock::new(|| CacheLock::new_boxed(Duration::from_secs(10)));
/// No default lifetime: only what the upstream says is kept.
const DEFAULTS: CacheMetaDefaults = CacheMetaDefaults::new(|_| None, 0, 0);

/// Each site's generation: a purge moves the site to the next one, and
/// what was stored under the old one is never found again (and is evicted
/// in its turn).
fn generations() -> &'static Mutex<HashMap<String, u64>> {
    static G: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
    G.get_or_init(Default::default)
}

fn generation(site: &str) -> u64 {
    generations().lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(site).copied().unwrap_or(0)
}

/// Forget everything stored for `site`.
pub fn purge(site: &str) {
    *generations().lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry(site.to_string()).or_insert(0) += 1;
}

static HITS: AtomicU64 = AtomicU64::new(0);
static MISSES: AtomicU64 = AtomicU64::new(0);
static STALE: AtomicU64 = AtomicU64::new(0);

/// Whether this request's answer may come from, and go into, the cache.
pub(super) fn wanted(site: &Site, route: Option<usize>, session: &Session) -> bool {
    let on = route.and_then(|i| site.routes.get(i)).and_then(|r| r.cache).unwrap_or(site.cache);
    if !on || site.basic_auth(route).is_some() || site.forward_auth(route).is_some() || site.client_ca.is_some() {
        return false;
    }
    let req = session.req_header();
    matches!(req.method, http::Method::GET | http::Method::HEAD) && !req.headers.contains_key(http::header::AUTHORIZATION) && !is_upgrade(req)
}

fn is_upgrade(req: &pingora::http::RequestHeader) -> bool {
    req.headers.contains_key(http::header::UPGRADE)
}

/// Turn the cache on for this request, when the site wants it.
pub(super) fn enable(rt: &Runtime, session: &mut Session, ctx: &mut Ctx) {
    let (Some(settings), Some(site)) = (rt.cache, ctx.site.clone()) else { return };
    if !wanted(&site, ctx.route, session) {
        return;
    }
    let eviction = EVICTION.get_or_init(|| Manager::new(settings.size));
    session.cache.enable(&*STORE, Some(eviction), None, Some(LOCK.as_ref()), None);
    session.cache.set_max_file_size_bytes(settings.max_object);
    ctx.cached = true;
}

/// The key: the site's generation, the upstreams the request goes to (so
/// routes that share a path, chosen by a header or cookie, never share an
/// entry), the host, and the path and query as forwarded.
pub(super) fn key(session: &Session, ctx: &Ctx) -> CacheKey {
    let site = ctx.site.as_deref();
    let name = site.map_or("", |s| s.name.as_str());
    let upstreams = site.and_then(|s| s.pool(ctx.route)).map(|p| p.upstreams().map(|u| u.to_string()).collect::<Vec<_>>().join(",")).unwrap_or_default();
    let host = request_host(session).unwrap_or_default().to_ascii_lowercase();
    let target = String::from_utf8_lossy(ctx.rewritten.as_deref().unwrap_or(session.req_header().raw_path())).into_owned();
    CacheKey::new(format!("{name}\0{}\0{upstreams}\0{host}\0{target}", generation(name)), "")
}

/// Whether an answer is stored: what the upstream marks cacheable, and
/// nothing that belongs to one user or varies by more than its encoding.
pub(super) fn cacheable(session: &Session, resp: &ResponseHeader) -> RespCacheable {
    if resp.headers.contains_key(http::header::SET_COOKIE) {
        return RespCacheable::Uncacheable(NoCacheReason::Custom("sets a cookie"));
    }
    for vary in resp.headers.get_all(http::header::VARY) {
        let names = vary.to_str().unwrap_or("*");
        if names.split(',').map(str::trim).any(|n| !n.eq_ignore_ascii_case("accept-encoding") && !n.is_empty()) {
            return RespCacheable::Uncacheable(NoCacheReason::Custom("varies by more than its encoding"));
        }
    }
    if resp.headers.contains_key(http::header::CONTENT_ENCODING) && !resp.headers.get(http::header::CONTENT_ENCODING).is_some_and(|e| e.as_bytes().eq_ignore_ascii_case(b"identity")) {
        // Asked for plain and sent compressed: it would reach clients that
        // cannot read it.
        return RespCacheable::Uncacheable(NoCacheReason::Custom("compressed by the upstream"));
    }
    let authorization = session.req_header().headers.contains_key(http::header::AUTHORIZATION);
    let cc = CacheControl::from_resp_headers(resp);
    pingora::cache::filters::resp_cacheable(cc.as_ref(), resp.clone(), authorization, &DEFAULTS)
}

/// What became of the request in the cache, for the access log: `hit`,
/// `miss`, `stale`, `revalidated`, or none when it was not cached.
pub(super) fn outcome(session: &Session, ctx: &Ctx) -> Option<&'static str> {
    if !ctx.cached {
        return None;
    }
    let (word, counter) = match session.cache.phase() {
        CachePhase::Hit => ("hit", &HITS),
        CachePhase::Stale | CachePhase::StaleUpdating => ("stale", &STALE),
        CachePhase::Revalidated | CachePhase::RevalidatedNoCache(_) => ("revalidated", &HITS),
        CachePhase::Miss | CachePhase::Expired => ("miss", &MISSES),
        _ => ("uncacheable", &MISSES),
    };
    counter.fetch_add(1, Ordering::Relaxed);
    Some(word)
}

/// The cache lines of the metrics page.
pub fn prometheus(on: bool) -> String {
    if !on {
        return String::new();
    }
    format!(
        "# HELP koru_cache_requests_total Requests to cached sites, by what the cache did.\n# TYPE koru_cache_requests_total counter\n\
         koru_cache_requests_total{{result=\"hit\"}} {}\nkoru_cache_requests_total{{result=\"stale\"}} {}\nkoru_cache_requests_total{{result=\"miss\"}} {}\n",
        HITS.load(Ordering::Relaxed),
        STALE.load(Ordering::Relaxed),
        MISSES.load(Ordering::Relaxed)
    )
}
