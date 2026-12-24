//! ryeosd integration tests: directive model-provider turns: bad turns, images, reasoning, prompt cache and provider secrets.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. A new test file here must be declared
//! below; `classify-merge-gate.py --check-e2e-coverage` refuses one that is not.

#[path = "../common/stub_rig.rs"]
mod stub_rig;

mod directive_context_pin_e2e;
mod directive_provider_secret_injection_e2e;
mod empty_reply_resume_e2e;
mod image_input_e2e;
mod prompt_cache_e2e;
mod provider_bad_turn_e2e;
mod provider_review_e2e;
mod reasoning_roundtrip_e2e;
