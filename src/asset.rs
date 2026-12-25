//! Asset classification: turning a request path + HTTP version into the
//! categories the bot-score logic cares about.

use http::Version;
use serde::{Deserialize, Serialize};

/// Category of a static asset, derived from its file extension.
///
/// `from_path` returns `None` for anything that is *not* a tracked static
/// asset (HTML pages, JSON API calls, etc.). Those are counted separately as
/// "api" requests for the `DirectApiAccessWithoutAssets` signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetType {
    Jpg,
    Jpeg,
    Png,
    Webp,
    Gif,
    Svg,
    Ico,
    Css,
    Js,
    Font,
    /// Recognised static asset that doesn't fit a more specific bucket
    /// (e.g. `.mp4`, `.wasm`, `.map`).
    Other,
}

impl AssetType {
    /// Classify a request path. Returns `None` when the path is not a static
    /// asset (and should be treated as an API / document request instead).
    pub fn from_path(path: &str) -> Option<Self> {
        // Strip query string / fragment, then take the extension.
        let path = path.split(['?', '#']).next().unwrap_or(path);
        let ext = path.rsplit('.').next()?;
        // No extension at all -> not a static asset.
        if ext == path {
            return None;
        }
        Some(match ext.to_ascii_lowercase().as_str() {
            "jpg" => AssetType::Jpg,
            "jpeg" => AssetType::Jpeg,
            "png" => AssetType::Png,
            "webp" => AssetType::Webp,
            "gif" => AssetType::Gif,
            "svg" => AssetType::Svg,
            "ico" => AssetType::Ico,
            "css" => AssetType::Css,
            "js" | "mjs" => AssetType::Js,
            "woff" | "woff2" | "ttf" | "otf" | "eot" => AssetType::Font,
            // Modern image formats, audio, video, and other static assets — these
            // are real assets and must not be miscounted as API/document traffic
            // (which would falsely feed `DirectApiAccessWithoutAssets`).
            "avif" | "jxl" | "heic" | "heif" | "bmp" | "apng" | "tif" | "tiff" => AssetType::Other,
            "mp3" | "m4a" | "ogg" | "oga" | "opus" | "aac" | "flac" | "wav" => AssetType::Other,
            "mp4" | "webm" | "mov" | "mkv" | "m4v" | "avi" | "ogv" => AssetType::Other,
            "wasm" | "map" | "pdf" => AssetType::Other,
            // .json / .html / unknown -> treated as document/API, not an asset.
            _ => return None,
        })
    }

    pub fn is_image(&self) -> bool {
        matches!(
            self,
            AssetType::Jpg
                | AssetType::Jpeg
                | AssetType::Png
                | AssetType::Webp
                | AssetType::Gif
                | AssetType::Svg
                | AssetType::Ico
        )
    }

    pub fn is_js(&self) -> bool {
        matches!(self, AssetType::Js)
    }

    pub fn is_css(&self) -> bool {
        matches!(self, AssetType::Css)
    }
}

/// Negotiated HTTP protocol for the request. Drives which reset reason (`h2_*`
/// vs `h3_*`) is emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpProtocol {
    H1,
    H2,
    H3,
}

impl HttpProtocol {
    pub fn from_version(v: Version) -> Self {
        match v {
            Version::HTTP_2 => HttpProtocol::H2,
            Version::HTTP_3 => HttpProtocol::H3,
            // HTTP/0.9, /1.0, /1.1 and anything else -> treat as h1.
            _ => HttpProtocol::H1,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            HttpProtocol::H1 => "h1",
            HttpProtocol::H2 => "h2",
            HttpProtocol::H3 => "h3",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_assets() {
        assert_eq!(AssetType::from_path("/static/logo.jpg"), Some(AssetType::Jpg));
        assert_eq!(AssetType::from_path("/a/b.PNG"), Some(AssetType::Png));
        assert_eq!(AssetType::from_path("/app.js?v=3"), Some(AssetType::Js));
        assert_eq!(AssetType::from_path("/style.css"), Some(AssetType::Css));
        assert_eq!(AssetType::from_path("/f.woff2"), Some(AssetType::Font));
    }

    #[test]
    fn non_assets_are_none() {
        assert_eq!(AssetType::from_path("/api/users"), None);
        assert_eq!(AssetType::from_path("/"), None);
        assert_eq!(AssetType::from_path("/data.json"), None);
        assert_eq!(AssetType::from_path("/index.html"), None); // html not tracked as asset
    }
}
