//! The provider record the mock model provider helper writes loads through the
//! same provider-record loader the shipped providers pass: it deserializes,
//! validates for its model, projects as a `ryeos setup` tier with both tiers
//! resolved, and carries a spend tariff that supports a finite `limits.spend`.
//! The helper is run in its `--bundle-only` mode, which starts nothing.

use std::path::{Path, PathBuf};
use std::process::Command;

use ryeos_directive_definition::ProviderConfig;

const TABLE: &str = "| Node | Track name | Owning thread | Init profile | Host class | Bind | Needs root-provisioned scopes | Removal (rulings 1.37, 1.39) | Throwaway | Build profile | Mock model |
|---|---|---|---|---|---|---|---|---|---|---|
| proof | `t-ok` | x | standard | local | 127.0.0.1:1 | no | own-history-only | yes | release | no |
";

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("repository root")
        .to_path_buf()
}

#[test]
fn the_helper_writes_a_provider_the_shipped_loader_accepts_as_a_finite_spend_tier() {
    let work = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("mock-provider-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("work dir");
    let root = work.join("root");
    std::fs::create_dir_all(root.join("t-ok")).unwrap();
    let table = work.join("table.md");
    std::fs::write(&table, TABLE).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&table, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let script = work.join("script.yaml");
    std::fs::write(&script, "steps: []\n").unwrap();
    let helper =
        repository().join(".ryeos/tools/ryeos/development/dev-host/lib/mock-model-provider.sh");
    let output = Command::new("bash")
        .arg(&helper)
        .arg("t-ok")
        .args(["--node-root"])
        .arg(&root)
        .arg("--node-table")
        .arg(&table)
        .arg("--script")
        .arg(&script)
        .arg("--record")
        .arg(work.join("record.jsonl"))
        .arg("--bundle-only")
        .output()
        .expect("run the helper");
    assert!(
        output.status.success(),
        "the helper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let record = root.join(
        "t-ok/mock-provider/bundle/.ryeos/config/ryeos-runtime/model-providers/mock-tariff.yaml",
    );
    let value: serde_json::Value =
        serde_yaml::from_str(&std::fs::read_to_string(&record).expect("provider record"))
            .expect("provider record YAML");
    let provider: ProviderConfig = serde_json::from_value(value).expect("provider config");

    provider
        .resolve_for_model("mock-model")
        .validate(" for the mock model")
        .unwrap_or_else(|error| panic!("invalid mock provider config: {error:#}"));
    assert!(
        provider
            .finite_spend_support("mock-model")
            .supports_finite_spend(),
        "the mock tariff does not support a finite limits.spend"
    );
    let projection = provider
        .setup_projection("mock-tariff")
        .expect("the mock provider projects as a setup tier");
    for wanted in ["general", "high"] {
        let tier = projection
            .tiers
            .iter()
            .find(|tier| tier.tier == wanted)
            .unwrap_or_else(|| panic!("no {wanted} tier in the setup projection"));
        assert_eq!(tier.model, "mock-model");
        assert!(
            tier.spend.supports_finite_spend(),
            "the {wanted} tier does not support a finite limits.spend"
        );
    }
    let _ = std::fs::remove_dir_all(&work);
}
