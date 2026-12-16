//! The RyeOS shell over an in-memory presentation, for drawing checks without
//! a node or a seat:
//!
//!     cargo run -p ryeos-client-rune --example fixture -- --snap shell.png --size 1280x800
//!
//! `RYEOS_FIXTURE_THEME` picks the colours (`night`, `paper` or `gruvbox`;
//! night by default). `RYEOS_FIXTURE_SCENE` picks the scene by name: the file
//! `fixtures/scenes/<name>.json` is loaded and the shell is built from it (the
//! default scene when unset). See `fixtures/presentation.rs` for the format.
//! `RYEOS_FIXTURE_FONTS` adds colon-separated font files (native Rune has no
//! IBM Plex Mono of its own; without it the data face falls back).
//!
//! Lab: `RYEOS_FIXTURE_THEME_FILE` names a whole theme file (values, then
//! prose) and wins over `RYEOS_FIXTURE_THEME`. Its font files are read from
//! beside it. With `RYEOS_FIXTURE_PICTURES_DIR` (a bundle's `.ryeos/pictures`)
//! the picture it binds to the scene's Surface is drawn as the ground, from
//! `RYEOS_FIXTURE_ART_DIR`.

#[path = "../fixtures/presentation.rs"]
mod presentation;

use std::sync::OnceLock;

/// The font files, read once and held for the life of the process: the app
/// spec borrows them for `'static`.
static FONT_FILES: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
static FONTS: OnceLock<Vec<&'static [u8]>> = OnceLock::new();

/// Lab: the theme file `RYEOS_FIXTURE_THEME_FILE` names, with its folder.
fn theme_file() -> Option<(ryeos_client_base::theme_look::ThemeFile, std::path::PathBuf)> {
    let path = std::path::PathBuf::from(std::env::var("RYEOS_FIXTURE_THEME_FILE").ok()?);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        eprintln!("theme file {}: {error}", path.display());
        std::process::exit(2);
    });
    let theme = ryeos_client_base::theme_look::ThemeFile::parse(&text).unwrap_or_else(|error| {
        eprintln!("theme file {}: {error}", path.display());
        std::process::exit(2);
    });
    let folder = path.parent().map(std::path::Path::to_path_buf)?;
    Some((theme, folder))
}

/// Lab: the hash of the rendition a picture binding names, read from the
/// picture item in `RYEOS_FIXTURE_PICTURES_DIR`.
fn rendition(binding: &ryeos_client_base::art::PictureBinding) -> Option<String> {
    let dir = std::env::var("RYEOS_FIXTURE_PICTURES_DIR").ok()?;
    let id = binding.picture.strip_prefix("picture:")?;
    let text = std::fs::read_to_string(format!("{dir}/{id}.yaml")).ok()?;
    let item: serde_yaml::Value = serde_yaml::from_str(&text).ok()?;
    let role = binding.role.as_deref().unwrap_or("hero");
    item.get("renditions")?
        .as_sequence()?
        .iter()
        .find(|rendition| rendition.get("role").and_then(|value| value.as_str()) == Some(role))?
        .get("sha256")?
        .as_str()
        .map(str::to_owned)
}

fn main() {
    let scene = std::env::var("RYEOS_FIXTURE_SCENE").unwrap_or_default();
    let theme = theme_file();
    let files = FONT_FILES.get_or_init(|| {
        let named = std::env::var("RYEOS_FIXTURE_FONTS").unwrap_or_default();
        let mut files: Vec<Vec<u8>> = named
            .split(':')
            .filter(|path| !path.is_empty())
            .filter_map(|path| std::fs::read(path).ok())
            .collect();
        if let Some((theme, folder)) = &theme {
            for file in &theme.look.lettering.files {
                match std::fs::read(folder.join(file)) {
                    Ok(bytes) => files.push(bytes),
                    Err(error) => {
                        eprintln!("theme font {file}: {error}");
                        std::process::exit(2);
                    }
                }
            }
        }
        files
    });
    let fonts = FONTS.get_or_init(|| files.iter().map(Vec::as_slice).collect());
    if let Some((theme, _)) = &theme {
        let ground = presentation::surface_ref(&scene)
            .and_then(|surface| theme.surface_grounds.get(&surface))
            .and_then(rendition);
        ryeos_client_rune::select_theme_file(theme, ground);
    } else if let Ok(name) = std::env::var("RYEOS_FIXTURE_THEME")
        && !ryeos_client_rune::select_theme(&name)
    {
        eprintln!("unknown theme {name}: night, paper or gruvbox");
        std::process::exit(2);
    }
    ryeos_client_rune::start_fixture(
        presentation::core(&scene),
        presentation::dress(&scene),
        fonts.as_slice(),
    );
}
