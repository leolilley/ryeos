//! Web UI static asset provider.
//!
//! Embeds files from `crates/clients/rune/pkg/` at compile time via
//! `include_bytes!`. Implements the `StaticAssetProvider` trait defined
//! in `ryeos-api` so that generic static mode can resolve web assets
//! without the API crate knowing about web-specific paths.

use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use ryeos_api::routes::response_modes::static_mode::{StaticAsset, StaticAssetProvider};

/// Compute a SHA-256 ETag for the given bytes.
fn compute_etag(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let hash = hasher.finalize();
    // Quote the complete content digest so development assets have the same
    // ETag shape as manifest-pinned embedded assets.
    format!("\"{:x}\"", hash)
}

/// One member of the closed browser asset generation.
///
/// This type is deliberately private to the provider. The source of truth is
/// `web-assets.json`; `generate_asset_registry.py` validates it and emits the
/// literal `include_bytes!` table below.
pub(super) struct WebAssetEntry {
    route: &'static str,
    filename: &'static str,
    content_type: &'static str,
    cache_control: &'static str,
    sha256: &'static str,
    /// `Some("gzip")` when `bytes` are stored gzip-encoded and served so.
    encoding: Option<&'static str>,
    imports: &'static [&'static str],
    bytes: &'static [u8],
}

include!("generated_web_assets.rs");

/// Web UI static asset provider — owns the embedded web client assets.
pub struct WebAssetProvider;

impl StaticAssetProvider for WebAssetProvider {
    fn get(&self, path: &str) -> Option<StaticAsset> {
        debug_assert_eq!(ASSET_MANIFEST_SCHEMA, "ryeos.ui.asset-manifest.v1");
        debug_assert_eq!(
            ASSET_UI_BINDING_REVISION,
            ryeos_client_base::UI_BINDING_CONTRACT_REVISION
        );
        let entry = asset_entry(path)?;
        debug_assert!(entry.imports.iter().all(|imported| {
            WEB_ASSETS
                .iter()
                .any(|candidate| candidate.route == *imported)
        }));
        if let Some(root) = staged_root(std::env::var_os(ASSET_DIR_ENV)) {
            // Once an override is selected, absence fails visibly. Never mix a
            // staged source generation with embedded files from another one.
            if !dev_generation_is_complete(&root) {
                return None;
            }
            return dev_asset(&root, entry);
        }
        Some(StaticAsset {
            bytes: std::borrow::Cow::Borrowed(entry.bytes),
            content_type: entry.content_type,
            content_encoding: entry.encoding,
            etag: format!("\"{}\"", entry.sha256),
            cache_control: entry.cache_control,
        })
    }
}

/// The environment variable a development build reads to serve staged assets.
const ASSET_DIR_ENV: &str = "RYEOS_UI_ASSET_DIR";

/// The staged asset directory a request names, if this build honours one.
///
/// Only a build with the `dev-ui-assets` feature does. A release build never
/// serves assets from a directory the operator names: the files it embeds,
/// pinned by the signed manifest, are the only bytes served, including the page
/// where a person unlocks their key.
#[cfg(feature = "dev-ui-assets")]
fn staged_root(requested: Option<std::ffi::OsString>) -> Option<PathBuf> {
    requested.map(PathBuf::from)
}

/// A build without the `dev-ui-assets` feature ignores the request.
#[cfg(not(feature = "dev-ui-assets"))]
fn staged_root(requested: Option<std::ffi::OsString>) -> Option<PathBuf> {
    let _ = requested;
    None
}

/// Optional local development override for browser UI assets, honoured only
/// by a build with the `dev-ui-assets` feature.
///
/// Set `RYEOS_UI_ASSET_DIR=/path/to/crates/clients/rune/pkg` before starting
/// such a `ryeosd`, then `/ui` and `/ui/assets/*` are served from that directory
/// instead of the compile-time embedded bytes. Only filenames admitted by the
/// compiled manifest can be served. Selecting an override is generation-wide:
/// a missing staged member is an error, never permission to fall back to the
/// embedded member from a different generation.
fn dev_asset(root: &Path, entry: &WebAssetEntry) -> Option<StaticAsset> {
    let relative = PathBuf::from(entry.filename);
    let path = safe_join(root, &relative)?;
    let bytes = std::fs::read(&path).ok()?;
    let etag = compute_etag(&bytes);
    Some(StaticAsset {
        bytes: std::borrow::Cow::Owned(bytes),
        content_type: entry.content_type,
        content_encoding: entry.encoding,
        etag,
        cache_control: "no-store",
    })
}

fn dev_generation_is_complete(root: &Path) -> bool {
    WEB_ASSETS.iter().all(|entry| {
        safe_join(root, Path::new(entry.filename))
            .and_then(|path| std::fs::symlink_metadata(path).ok())
            .is_some_and(|metadata| metadata.file_type().is_file())
    })
}

fn asset_entry(path: &str) -> Option<&'static WebAssetEntry> {
    let trimmed = path.trim_start_matches('/');
    let route = match trimmed {
        "ui" | "ui/" | "index.html" | "ui/index.html" => "/ui".to_string(),
        value if value.starts_with("ui/assets/") => format!("/{value}"),
        value if !value.contains('/') => format!("/ui/assets/{value}"),
        _ => return None,
    };
    WEB_ASSETS.iter().find(|entry| entry.route == route)
}

fn safe_join(root: &Path, relative: &Path) -> Option<PathBuf> {
    if relative.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return None;
    }
    Some(root.join(relative))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[cfg(not(feature = "dev-ui-assets"))]
    #[test]
    fn a_build_without_the_dev_feature_ignores_a_named_asset_directory() {
        assert_eq!(staged_root(Some("/tmp/anywhere".into())), None);
        assert_eq!(staged_root(Some(String::new().into())), None);
        assert_eq!(staged_root(None), None);
        // The provider then serves the embedded, manifest-pinned bytes.
        let served = WebAssetProvider.get("ui").expect("the embedded page");
        let entry = asset_entry("ui").expect("the page is in the manifest");
        assert_eq!(served.bytes.as_ref(), entry.bytes);
        assert_eq!(served.etag, format!("\"{}\"", entry.sha256));
    }

    #[cfg(feature = "dev-ui-assets")]
    #[test]
    fn a_build_with_the_dev_feature_honours_a_named_asset_directory() {
        assert_eq!(
            staged_root(Some("/tmp/staged".into())),
            Some(PathBuf::from("/tmp/staged"))
        );
        assert_eq!(staged_root(None), None);
    }

    /// The variable is named in this one file and read through `staged_root`,
    /// which only the dev feature honours.
    #[test]
    fn no_other_production_source_reads_the_asset_directory_variable() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![src];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|ext| ext == "rs")
                    && path.file_name().is_some_and(|name| name != "assets.rs")
                {
                    let text = std::fs::read_to_string(&path).expect("read source");
                    assert!(
                        !text.contains("RYEOS_UI_ASSET_DIR"),
                        "{} reads the asset directory variable",
                        path.display()
                    );
                }
            }
        }
    }

    #[derive(Deserialize)]
    struct SourceManifest {
        schema_version: String,
        ui_binding_revision: String,
        assets: Vec<SourceAsset>,
    }

    #[derive(Deserialize)]
    struct SourceAsset {
        route: String,
        filename: String,
        mime: String,
        cache: String,
        sha256: String,
        #[serde(default)]
        encoding: Option<String>,
        imports: Vec<String>,
    }

    fn source_manifest() -> SourceManifest {
        serde_json::from_str(include_str!("../web-assets.json"))
            .expect("browser asset manifest must parse")
    }

    fn embedded(filename: &str) -> &'static [u8] {
        WEB_ASSETS
            .iter()
            .find(|entry| entry.filename == filename)
            .unwrap_or_else(|| panic!("missing embedded asset {filename}"))
            .bytes
    }

    #[test]
    fn get_index_html() {
        let provider = WebAssetProvider;
        let asset = provider
            .get("index.html")
            .expect("index.html must be embedded");
        assert!(!asset.bytes.is_empty());
        assert!(asset.content_type.contains("text/html"));
        assert!(asset.etag.starts_with('"'));
        assert!(asset.etag.ends_with('"'));
    }

    #[test]
    fn get_compiled_browser_assets() {
        let provider = WebAssetProvider;
        let boot = provider
            .get("ui/assets/ryeos_boot.js")
            .expect("ryeos_boot.js must be embedded");
        assert!(!boot.bytes.is_empty());
        assert!(boot.content_type.contains("javascript"));

        let glue = provider
            .get("ui/assets/ryeos_rune.js")
            .expect("ryeos_rune.js must be embedded");
        assert!(!glue.bytes.is_empty());
        assert!(glue.content_type.contains("javascript"));

        // The renderer and the coverage fonts are stored and served gzip-encoded.
        let wasm = provider
            .get("ui/assets/ryeos_rune_bg.wasm")
            .expect("ryeos_rune_bg.wasm must be embedded");
        assert!(wasm.content_type.contains("wasm"));
        assert_eq!(wasm.content_encoding, Some("gzip"));
        assert!(wasm.bytes.starts_with(&[0x1f, 0x8b]));
        // The coverage fonts the boot module hands over, and the full Inter
        // faces the renderer fetches after its first frame.
        for font in [
            "ui/assets/ryeos-cjk.ttf",
            "ui/assets/ryeos-emoji.ttf",
            "ui/assets/Inter-Regular.ttf",
            "ui/assets/Inter-Medium.ttf",
            "ui/assets/Inter-SemiBold.ttf",
        ] {
            let font = provider.get(font).expect("font must be embedded");
            assert_eq!(font.content_type, "font/ttf");
            assert_eq!(font.content_encoding, Some("gzip"));
        }
    }

    #[test]
    fn packaged_asset_inventory_equals_the_closed_registry() {
        let package = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/rune/pkg");
        let mut packaged = std::fs::read_dir(package)
            .expect("read authored web package")
            .map(|entry| entry.expect("read authored web package entry").path())
            .filter(|path| {
                matches!(
                    path.extension().and_then(|value| value.to_str()),
                    Some("html" | "js" | "css" | "wasm" | "png" | "svg" | "ico" | "ttf" | "gz")
                )
            })
            .map(|path| {
                path.file_name()
                    .and_then(|value| value.to_str())
                    .expect("browser asset filename must be UTF-8")
                    .to_string()
            })
            .collect::<Vec<_>>();
        packaged.sort();
        let mut admitted = WEB_ASSETS
            .iter()
            .map(|entry| entry.filename.to_string())
            .collect::<Vec<_>>();
        admitted.sort();
        assert_eq!(packaged, admitted);
    }

    #[test]
    fn source_manifest_and_generated_registry_are_identical() {
        let source = source_manifest();
        assert_eq!(source.schema_version, ASSET_MANIFEST_SCHEMA);
        assert_eq!(source.ui_binding_revision, ASSET_UI_BINDING_REVISION);
        assert_eq!(source.assets.len(), WEB_ASSETS.len());
        for (source, generated) in source.assets.iter().zip(WEB_ASSETS) {
            assert_eq!(source.route, generated.route);
            assert_eq!(source.filename, generated.filename);
            assert_eq!(source.mime, generated.content_type);
            assert_eq!(source.cache, generated.cache_control);
            assert_eq!(source.sha256, generated.sha256);
            assert_eq!(source.encoding.as_deref(), generated.encoding);
            assert_eq!(
                source
                    .imports
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                generated.imports
            );
        }
    }

    #[test]
    fn embedded_bytes_match_manifest_and_import_closure_is_closed() {
        assert_eq!(
            ASSET_UI_BINDING_REVISION,
            ryeos_client_base::UI_BINDING_CONTRACT_REVISION
        );
        for entry in WEB_ASSETS {
            assert_eq!(compute_etag(entry.bytes), format!("\"{}\"", entry.sha256));
            for imported in entry.imports {
                assert!(
                    WEB_ASSETS
                        .iter()
                        .any(|candidate| candidate.route == *imported),
                    "{} imports unregistered route {imported}",
                    entry.route
                );
            }
        }
    }

    #[test]
    fn development_override_is_closed_and_never_falls_back() {
        let directory = tempfile::tempdir().expect("create staged asset directory");
        let index = asset_entry("/ui").expect("index is admitted");
        assert!(!dev_generation_is_complete(directory.path()));
        assert!(dev_asset(directory.path(), index).is_none());
        assert!(asset_entry("/ui/assets/not-admitted.js").is_none());

        for entry in WEB_ASSETS {
            std::fs::write(directory.path().join(entry.filename), entry.bytes)
                .expect("write complete staged asset generation");
        }
        assert!(dev_generation_is_complete(directory.path()));
        std::fs::write(directory.path().join(index.filename), b"development index")
            .expect("write staged index");
        let staged = dev_asset(directory.path(), index).expect("read admitted staged asset");
        assert_eq!(&*staged.bytes, b"development index");
        assert_eq!(staged.cache_control, "no-store");
    }

    #[test]
    fn generated_wasm_glue_exports_the_compiled_runtime_surface() {
        // The boot module initialises the wasm-bindgen glue, hands it the
        // coverage fonts and calls its start export. If the glue and the boot
        // module drift apart, the page fails before drawing anything.
        let glue = std::str::from_utf8(embedded("ryeos_rune.js"))
            .expect("generated wasm glue must be UTF-8");
        assert!(
            glue.contains("export function start("),
            "generated wasm glue does not export `start`"
        );
        assert!(glue.contains("export function add_font("));
        assert!(glue.contains("__wbg_init as default"));
        let boot = std::str::from_utf8(embedded("ryeos_boot.js")).expect("boot module is UTF-8");
        assert!(boot.contains(r#"import init, { add_font, start } from "./ryeos_rune.js";"#));
    }

    #[test]
    fn get_asset_leading_slash_stripped() {
        let provider = WebAssetProvider;
        assert!(provider.get("/index.html").is_some());
    }

    #[test]
    fn get_unknown_asset_returns_none() {
        let provider = WebAssetProvider;
        assert!(provider.get("nonexistent.css").is_none());
    }

    #[test]
    fn etag_is_deterministic() {
        let provider = WebAssetProvider;
        let a1 = provider.get("index.html").unwrap();
        let a2 = provider.get("index.html").unwrap();
        assert_eq!(a1.etag, a2.etag);
    }
}
