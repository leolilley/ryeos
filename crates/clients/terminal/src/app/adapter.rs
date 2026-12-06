//! The effects only a host can perform. The terminal implements the clipboard
//! (through the terminal's own OSC 52 escape); every other one is a definite
//! failure naming the missing capability, never a success the core would
//! record as done.

use std::rc::Rc;

use ryeos_client_base::ui::{RyeosEffect, RyeosEffectKind};
use ryeos_client_runtime::RuntimeError;
use ryeos_client_runtime::effects::{AdapterFuture, AdapterHandler};

fn missing_capability(kind: &RyeosEffectKind) -> RuntimeError {
    let capability = match kind {
        RyeosEffectKind::OpenNewPresentationDocument { .. }
        | RyeosEffectKind::ShowPreparedPresentationDocument { .. } => {
            "independent document hosting"
        }
        RyeosEffectKind::SetLocationHash { .. } => "location hash navigation",
        RyeosEffectKind::OpenUrl { .. } => "external URL opening",
        _ => "this effect",
    };
    RuntimeError::BindingRequest(format!("Native terminal does not implement {capability}."))
}

/// Hand `text` to the terminal emulator's clipboard with the OSC 52 escape.
/// The emulator decides whether to honour it; the write is all the terminal
/// can know.
fn copy_to_terminal_clipboard(text: String) -> Result<Option<serde_json::Value>, RuntimeError> {
    crossterm::execute!(
        std::io::stdout(),
        crossterm::clipboard::CopyToClipboard::to_clipboard_from(text)
    )
    .map_err(|error| {
        RuntimeError::BindingRequest(format!("Terminal clipboard write failed: {error}."))
    })?;
    Ok(None)
}

/// The terminal's handler for host-owned effects.
pub fn terminal_adapter() -> AdapterHandler {
    Rc::new(|effect: RyeosEffect| -> AdapterFuture {
        Box::pin(async move {
            match effect.kind {
                RyeosEffectKind::CopyToClipboard { text } => copy_to_terminal_clipboard(text),
                other => Err(missing_capability(&other)),
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_client_base::ui::RyeosEffectResultKind;
    use ryeos_client_runtime::effects::failure_result;

    #[test]
    fn unsupported_native_capabilities_are_definite_failures_not_success() {
        let handler = terminal_adapter();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("test runtime");
        for kind in [
            RyeosEffectKind::OpenNewPresentationDocument {
                expected_session_id: "fixture-session".into(),
                root_binding: ryeos_client_base::ui::UiBindingAttachmentCoordinate {
                    binding_attachment_id: "fixture-root".into(),
                    binding_generation: 1,
                    binding_digest: "ab".repeat(32),
                },
            },
            RyeosEffectKind::ShowPreparedPresentationDocument {
                presentation_id: "11111111-1111-4111-8111-111111111111".into(),
            },
            RyeosEffectKind::SetLocationHash {
                hash: "#fixture".into(),
            },
            RyeosEffectKind::OpenUrl {
                url: "https://example.invalid/".into(),
            },
        ] {
            let effect = RyeosEffect { id: 42, kind };
            let outcome = runtime.block_on(handler(effect.clone()));
            let error = outcome.expect_err("the terminal implements none of these host effects");
            let result = failure_result(&effect, &error);
            assert_eq!(result.id, effect.id);
            assert_eq!(result.kind, RyeosEffectResultKind::BrowserOnly);
            assert!(!result.ok);
            assert!(result.data.is_none());
            let error = result.error.unwrap();
            assert_eq!(error.code, "platform_effect_failed");
            assert!(error.message.contains("does not implement"));
        }
    }
}
