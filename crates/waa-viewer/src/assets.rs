//! The web UI, embedded at compile time and served from memory with exact-match routes.
//!
//! To serve another file, put it in `web/` and add one line to the table below, e.g.
//! `"/logo.svg" => "logo.svg" as "image/svg+xml"`. A test fails while any file in
//! `web/` has no route.

/// One embedded file.
#[derive(Debug)]
pub struct Asset {
    /// Exact request target, including any query string.
    pub route: &'static str,
    /// File name under `web/`.
    pub file: &'static str,
    /// Full `Content-Type` value (`<mime>; charset=utf-8`).
    pub content_type: &'static str,
    pub body: &'static [u8],
}

macro_rules! assets {
    ($($route:literal => $file:literal as $mime:literal),* $(,)?) => {
        /// Every route served by `GET`.
        pub const ASSETS: &[Asset] = &[$(Asset {
            route: $route,
            file: $file,
            content_type: concat!($mime, "; charset=utf-8"),
            body: include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/web/", $file)),
        }),*];
    };
}

assets! {
    "/" => "index.html" as "text/html",
    "/app.js" => "app.js" as "text/javascript",
    "/app.css" => "app.css" as "text/css",
    "/favicon.svg" => "favicon.svg" as "image/svg+xml",
}

/// The asset served at exactly `route`.
pub fn find(route: &str) -> Option<&'static Asset> {
    ASSETS.iter().find(|asset| asset.route == route)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::fs;
    use std::path::Path;

    #[test]
    fn every_web_file_is_served_once_with_its_bytes() {
        let web = Path::new(env!("CARGO_MANIFEST_DIR")).join("web");
        let mut files: Vec<String> = fs::read_dir(&web)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        let mut served: Vec<&str> = ASSETS.iter().map(|asset| asset.file).collect();
        served.sort();
        assert_eq!(files, served, "add new web/ files to the assets! table");

        let routes: HashSet<_> = ASSETS.iter().map(|asset| asset.route).collect();
        assert_eq!(routes.len(), ASSETS.len(), "routes are unique");
        for asset in ASSETS {
            assert_eq!(asset.body, fs::read(web.join(asset.file)).unwrap());
            assert!(asset.content_type.ends_with("; charset=utf-8"));
        }
    }

    #[test]
    fn lookups_are_exact() {
        assert_eq!(find("/").unwrap().file, "index.html");
        assert_eq!(
            find("/app.js").unwrap().content_type,
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            find("/app.css").unwrap().content_type,
            "text/css; charset=utf-8"
        );
        assert_eq!(
            find("/favicon.svg").unwrap().content_type,
            "image/svg+xml; charset=utf-8"
        );
        for missing in [
            "",
            "/index.html",
            "/app.js?v=1",
            "/APP.JS",
            "app.js",
            "/app.js/",
        ] {
            assert!(find(missing).is_none(), "{missing}");
        }
    }
}
