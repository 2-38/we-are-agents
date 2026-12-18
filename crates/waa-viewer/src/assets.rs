//! The web UI, embedded at compile time and served from memory with exact-match routes.
//!
//! To serve another file, put it in `web/` and add one line to the table below with its
//! full `Content-Type`, e.g. `"/logo.svg" => "logo.svg" as "image/svg+xml; charset=utf-8"`.
//! Text carries `; charset=utf-8`; binary types such as `font/woff2` do not. A test fails
//! while any file under `web/` has no route.

/// One embedded file.
#[derive(Debug)]
pub struct Asset {
    /// Exact request target, including any query string.
    pub route: &'static str,
    /// File name under `web/`.
    pub file: &'static str,
    /// Full `Content-Type` value: `<mime>; charset=utf-8` for text, the bare type for binary.
    pub content_type: &'static str,
    pub body: &'static [u8],
}

macro_rules! assets {
    ($($route:literal => $file:literal as $mime:literal),* $(,)?) => {
        /// Every route served by `GET`.
        pub const ASSETS: &[Asset] = &[$(Asset {
            route: $route,
            file: $file,
            content_type: $mime,
            body: include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/web/", $file)),
        }),*];
    };
}

assets! {
    "/" => "index.html" as "text/html; charset=utf-8",
    "/app.js" => "app.js" as "text/javascript; charset=utf-8",
    "/app.css" => "app.css" as "text/css; charset=utf-8",
    "/favicon.svg" => "favicon.svg" as "image/svg+xml; charset=utf-8",
    "/fonts/Geist-Variable.woff2" => "fonts/Geist-Variable.woff2" as "font/woff2",
    "/fonts/GeistMono-Variable.woff2" => "fonts/GeistMono-Variable.woff2" as "font/woff2",
    "/fonts/OFL.txt" => "fonts/OFL.txt" as "text/plain; charset=utf-8",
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
        // Every file under web/, as a path relative to it ("fonts/OFL.txt").
        fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let name = format!("{prefix}{}", entry.file_name().into_string().unwrap());
                if entry.file_type().unwrap().is_dir() {
                    walk(&entry.path(), &format!("{name}/"), out);
                } else {
                    out.push(name);
                }
            }
        }
        let mut files = Vec::new();
        walk(&web, "", &mut files);
        files.sort();
        let mut served: Vec<&str> = ASSETS.iter().map(|asset| asset.file).collect();
        served.sort();
        assert_eq!(files, served, "add new web/ files to the assets! table");

        let routes: HashSet<_> = ASSETS.iter().map(|asset| asset.route).collect();
        assert_eq!(routes.len(), ASSETS.len(), "routes are unique");
        for asset in ASSETS {
            assert_eq!(asset.body, fs::read(web.join(asset.file)).unwrap());
            // Text carries its charset; binary types (fonts) must not.
            let text = !asset.content_type.starts_with("font/");
            assert_eq!(
                asset.content_type.ends_with("; charset=utf-8"),
                text,
                "{}",
                asset.route
            );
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
        assert_eq!(
            find("/fonts/Geist-Variable.woff2").unwrap().content_type,
            "font/woff2"
        );
        assert_eq!(
            find("/fonts/OFL.txt").unwrap().content_type,
            "text/plain; charset=utf-8"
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
