//! Koru's built-in data: lists that are knowledge, not logic, kept in
//! `data/*.ron` so that they can be read and extended without reading the
//! code that uses them. The files are part of the binary.
//!
//! To add a file: put it in `data/`, name it here, and read it with
//! [`parse`] where it is used. `every_file_reads` below checks them all.

use serde::de::DeserializeOwned;

/// Search-engine crawlers and the domains they come from (`access::challenge`).
pub const CRAWLERS: (&str, &str) = ("crawlers.ron", include_str!("../data/crawlers.ron"));
/// Paths only scanners ask for (`access::trap`).
pub const TRAPS: (&str, &str) = ("traps.ron", include_str!("../data/traps.ron"));
/// What a maze's pages are written from, and who is shown in at once (`access::maze`).
pub const MAZE: (&str, &str) = ("maze.ron", include_str!("../data/maze.ron"));
pub const AI_CRAWLERS: (&str, &str) = ("ai_crawlers.ron", include_str!("../data/ai_crawlers.ron"));
/// File extensions and their content types (`web::files`).
pub const CONTENT_TYPES: (&str, &str) = ("content_types.ron", include_str!("../data/content_types.ron"));
/// DNS providers whose API is three calls with a token, one file each
/// (`certs::dns01::rest`). In order of name.
pub const DNS_PROVIDERS: [(&str, &str); 7] = [
    ("dns/cloudflare.ron", include_str!("../data/dns/cloudflare.ron")),
    ("dns/digitalocean.ron", include_str!("../data/dns/digitalocean.ron")),
    ("dns/gandi.ron", include_str!("../data/dns/gandi.ron")),
    ("dns/godaddy.ron", include_str!("../data/dns/godaddy.ron")),
    ("dns/hetzner.ron", include_str!("../data/dns/hetzner.ron")),
    ("dns/linode.ron", include_str!("../data/dns/linode.ron")),
    ("dns/vultr.ron", include_str!("../data/dns/vultr.ron")),
];

/// Read one data file. The files are checked by the tests, so a file that
/// does not read is a defect of the build; it is said in the log and what
/// it would have held is left out, rather than stopping a proxy that runs.
pub fn parse<T: DeserializeOwned + Default>(file: (&str, &str)) -> T {
    try_parse(file).unwrap_or_else(|e| {
        log::error!("built-in data: {e}");
        T::default()
    })
}

/// Read one data file, or say what is wrong with it.
pub fn try_parse<T: DeserializeOwned>((name, text): (&str, &str)) -> Result<T, String> {
    ron::from_str(text).map_err(|e| format!("data/{name}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every file is valid RON; what each must hold is checked where it is used.
    #[test]
    fn every_file_reads() {
        for file in [CRAWLERS, CONTENT_TYPES, TRAPS, MAZE, AI_CRAWLERS].into_iter().chain(DNS_PROVIDERS) {
            try_parse::<ron::Value>(file).unwrap();
        }
        // Every file in the directory is named above.
        fn count(dir: &std::path::Path) -> usize {
            std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).map(|p| if p.is_dir() { count(&p) } else { usize::from(p.extension().is_some_and(|x| x == "ron")) }).sum()
        }
        assert_eq!(count(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data")), 5 + DNS_PROVIDERS.len(), "a file in data/ is not named in data.rs");
    }
}
