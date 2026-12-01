//! The one way RyeOS hands Rune a link target.
//!
//! Rune's semantic mirror writes a link's target into a real `<a href>`. Rune
//! sets only web, mail and same-origin path targets there, and RyeOS does not
//! lean on that alone: every target RyeOS passes to Rune is built here, an
//! absolute path on this page's own origin, resolved against the page into an
//! `http` or `https` URL. Nothing else in this crate
//! calls Rune's `href`, and nothing makes text-run links; a source-scanning
//! test in the client base crate holds both.

use rune::El;

/// A link target on this page's own origin. The only constructor is
/// [`SameOriginHref::resolve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SameOriginHref(String);

impl SameOriginHref {
    /// `path` resolved by `resolve_on_page`, which answers the absolute URL
    /// of `path` on the page's own origin, or nothing when it lands on another
    /// origin. `None` when `path` is not an origin path, when the page does
    /// not resolve it, or when the answer is not an `http` or `https` URL.
    pub fn resolve(
        path: &str,
        resolve_on_page: impl FnOnce(&str) -> Option<String>,
    ) -> Option<Self> {
        if !is_origin_path(path) {
            return None;
        }
        let url = resolve_on_page(path)?;
        let web = url.starts_with("https://") || url.starts_with("http://");
        (web && !url.chars().any(|ch| ch.is_control() || ch.is_whitespace())).then_some(Self(url))
    }
}

/// An absolute path on the current origin: one leading `/` that is not
/// followed by another `/` or a `\` (either would name another host), and no
/// backslash, whitespace or control character anywhere (a browser strips or
/// reinterprets those before it parses the address).
pub fn is_origin_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
        && !path.chars().any(|ch| ch.is_control() || ch.is_whitespace())
}

/// `el` as a link to `href`.
pub fn link_to(el: El, href: &SameOriginHref) -> El {
    el.href(href.0.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(path: &str) -> Option<String> {
        Some(format!("https://node.example{path}"))
    }

    #[test]
    fn an_origin_path_resolves_to_the_pages_own_url() {
        let href = SameOriginHref::resolve(
            "/ui/?presentation_id=0b7c1a52-1d4e-4c1f-9a39-3f1f2b0f9d11",
            page,
        )
        .expect("an origin path");
        assert_eq!(
            href.0,
            "https://node.example/ui/?presentation_id=0b7c1a52-1d4e-4c1f-9a39-3f1f2b0f9d11"
        );
    }

    #[test]
    fn anything_but_an_origin_path_is_refused_before_the_page_is_asked() {
        for path in [
            "javascript:alert(1)",
            "data:text/html,<p>",
            "https://elsewhere.example/",
            "//elsewhere.example/ui/",
            "/\\elsewhere.example/",
            "ui/relative",
            "/ui/\tx",
            "/ui/\nx",
            " /ui/",
            "",
        ] {
            let asked = std::cell::Cell::new(false);
            let href = SameOriginHref::resolve(path, |path| {
                asked.set(true);
                page(path)
            });
            assert!(href.is_none(), "{path:?} was accepted");
            assert!(!asked.get(), "{path:?} reached the page");
        }
    }

    #[test]
    fn a_page_answer_that_is_off_origin_or_not_web_is_refused() {
        assert!(SameOriginHref::resolve("/ui/", |_| None).is_none());
        for answer in [
            "javascript:alert(1)",
            "data:text/html,x",
            "blob:https://node.example/1",
            "https://node.example/ui/\u{0}",
        ] {
            assert!(
                SameOriginHref::resolve("/ui/", |_| Some(answer.to_owned())).is_none(),
                "{answer:?} was accepted"
            );
        }
    }
}
