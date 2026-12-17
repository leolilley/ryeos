//! Measurement run for the external_content limits (throwaway; never merged).
//!
//! For each limit family it applies the shipped profile's `external_content`
//! limits to a daemon node, imports synthetic files and trees through the
//! node's own `service:external-content/import`, scrubs through
//! `service:external-content/scrub`, and prints plain `X23A` lines.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use common::DaemonHarness;
use common::fast_fixture::FastFixture;
use serde_json::{Value, json};

const ROOT: &str = "x23a-inputs";

struct Limits {
    max_depth: usize,
    max_entries: usize,
    max_file_bytes: u64,
    max_total_bytes: u64,
    store_budget_bytes: u64,
    minimum_free_bytes: u64,
}

fn profile_limits(profile: &str) -> Result<Limits> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/.ryeos/node/init/profiles")
        .join(format!("{profile}.yaml"));
    let text = lillux::signature::strip_signature_lines(&std::fs::read_to_string(&path)?);
    let doc: serde_yaml::Value = serde_yaml::from_str(&text)?;
    let l = &doc["policies"]["external_content"]["limits"];
    let n = |k: &str| -> Result<u64> {
        l[k].as_u64()
            .with_context(|| format!("{profile}: no limit {k}"))
    };
    Ok(Limits {
        max_depth: n("max_depth")? as usize,
        max_entries: n("max_entries")? as usize,
        max_file_bytes: n("max_file_bytes")?,
        max_total_bytes: n("max_total_bytes")?,
        store_budget_bytes: n("store_budget_bytes")?,
        minimum_free_bytes: n("minimum_free_bytes")?,
    })
}

fn admit(state: &Path, fixture: &FastFixture, input_root: &Path, limits: &Limits) -> Result<()> {
    use ryeos_node_runtime::node_policy::sections::external_content::{
        ExternalContentImportPolicyRecord, ExternalContentImportRoot,
    };
    let root = lillux::PinnedDirectory::open(input_root)?.context("import root is absent")?;
    let path = state.join(".ryeos/node/policies/external_content.yaml");
    let mut policy: ExternalContentImportPolicyRecord = serde_yaml::from_str(
        &lillux::signature::strip_signature_lines(&std::fs::read_to_string(&path)?),
    )?;
    policy.limits.max_depth = limits.max_depth;
    policy.limits.max_entries = limits.max_entries;
    policy.limits.max_file_bytes = limits.max_file_bytes;
    policy.limits.max_total_bytes = limits.max_total_bytes;
    policy.limits.store_budget_bytes = limits.store_budget_bytes;
    policy.limits.minimum_free_bytes = limits.minimum_free_bytes;
    policy.roots.insert(
        ROOT.into(),
        ExternalContentImportRoot {
            path: input_root.to_path_buf(),
            root_identity: root.identity()?,
            in_place: None,
        },
    );
    policy.validate()?;
    std::fs::write(
        path,
        lillux::signature::sign_content_at(
            &serde_yaml::to_string(&policy)?,
            &fixture.node,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(())
}

async fn call(h: &DaemonHarness, item_ref: &str, parameters: Value) -> Result<(bool, Value)> {
    let (status, response) = tokio::time::timeout(
        Duration::from_secs(1800),
        h.post_execute(item_ref, ".", parameters),
    )
    .await
    .with_context(|| format!("{item_ref} timed out"))??;
    Ok((status.is_success(), response))
}

/// Deterministic incompressible bytes written in 8 MiB pieces.
fn write_file(path: &Path, bytes: u64) -> Result<()> {
    use std::io::Write as _;
    let mut file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut state = 0x2545_F491_4F6C_DD1D_u64;
    let mut left = bytes;
    let mut piece = vec![0u8; 8 << 20];
    while left > 0 {
        for chunk in piece.chunks_exact_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        let take = left.min(piece.len() as u64) as usize;
        file.write_all(&piece[..take])?;
        left -= take as u64;
    }
    file.flush()?;
    Ok(())
}

fn mib_s(bytes: u64, elapsed: Duration) -> f64 {
    bytes as f64 / (1 << 20) as f64 / elapsed.as_secs_f64().max(1e-9)
}

async fn measure_file(
    h: &DaemonHarness,
    dir: &Path,
    family: &str,
    name: &str,
    bytes: u64,
    max: u64,
) -> Result<()> {
    write_file(&dir.join(name), bytes)?;
    let t = Instant::now();
    let (ok, response) = call(
        h,
        "service:external-content/import",
        json!({"source":"filesystem","root":ROOT,"path":name,"shape":"file",
               "storage":"large_content","maximum_bytes":max}),
    )
    .await?;
    let import = t.elapsed();
    if !ok {
        println!("X23A file family={family} bytes={bytes} import=REFUSED response={response}");
        std::fs::remove_file(dir.join(name))?;
        return Ok(());
    }
    let t = Instant::now();
    let (sok, scrubbed) = call(h, "service:external-content/scrub", json!({})).await?;
    let scrub = t.elapsed();
    println!(
        "X23A file family={family} bytes={bytes} import_s={:.2} import_mib_s={:.1} scrub_ok={sok} scrub_s={:.2} scrub_mib_s={:.1} scrub_result={}",
        import.as_secs_f64(),
        mib_s(bytes, import),
        scrub.as_secs_f64(),
        mib_s(bytes, scrub),
        scrubbed
            .pointer("/result")
            .map(|v| v.to_string().chars().take(200).collect::<String>())
            .unwrap_or_default(),
    );
    std::fs::remove_file(dir.join(name))?;
    Ok(())
}

async fn measure_tree(
    h: &DaemonHarness,
    dir: &Path,
    family: &str,
    entries: usize,
    depth: usize,
    max: u64,
) -> Result<()> {
    let name = format!("tree-{entries}-{depth}");
    let base = dir.join(&name);
    let mut leaf = base.clone();
    for level in 0..depth.saturating_sub(1) {
        leaf = leaf.join(format!("d{level}"));
    }
    std::fs::create_dir_all(&leaf)?;
    for index in 0..entries {
        std::fs::write(
            leaf.join(format!("f{index:06}.txt")),
            format!("entry {index}\n").repeat(40),
        )?;
    }
    let t = Instant::now();
    let (ok, response) = call(
        h,
        "service:external-content/import",
        json!({"source":"filesystem","root":ROOT,"path":name,"shape":"tree",
               "storage":"content","maximum_bytes":max}),
    )
    .await?;
    let import = t.elapsed();
    let summary: String = response.to_string().chars().take(300).collect();
    println!(
        "X23A tree family={family} entries={entries} depth={depth} ok={ok} import_s={:.2} response={summary}",
        import.as_secs_f64()
    );
    std::fs::remove_dir_all(&base)?;
    Ok(())
}

async fn run_family(profile: &str, files: &[u64], trees: &[(usize, usize)]) -> Result<()> {
    let limits = profile_limits(profile)?;
    println!(
        "X23A limits family={profile} max_depth={} max_entries={} max_file_bytes={} max_total_bytes={} store_budget_bytes={} minimum_free_bytes={}",
        limits.max_depth,
        limits.max_entries,
        limits.max_file_bytes,
        limits.max_total_bytes,
        limits.store_budget_bytes,
        limits.minimum_free_bytes
    );
    let inputs = tempfile::tempdir()?;
    let root = inputs.path().to_path_buf();
    let setup = Limits { ..limits };
    let (h, _fixture) = DaemonHarness::start_fast_with(
        move |state, _u, fixture| admit(state, fixture, &root, &setup),
        |_| {},
    )
    .await?;
    let max_total = limits.max_total_bytes;
    for &bytes in files {
        measure_file(
            &h,
            inputs.path(),
            profile,
            &format!("file-{bytes}.bin"),
            bytes,
            max_total,
        )
        .await?;
    }
    for &(entries, depth) in trees {
        measure_tree(&h, inputs.path(), profile, entries, depth, max_total).await?;
    }
    ensure!(true);
    Ok(())
}

const MIB: u64 = 1 << 20;

#[tokio::test(flavor = "multi_thread")]
async fn measure_small_family() -> Result<()> {
    // core: 64 entries, 256 MiB file, 512 MiB total.
    run_family(
        "core",
        &[64 * MIB, 128 * MIB, 256 * MIB, 256 * MIB + 1],
        &[(64, 8), (65, 8)],
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn measure_local_inference_family() -> Result<()> {
    run_family(
        "local-inference",
        &[256 * MIB, 1024 * MIB, 1503300328, 1503300329],
        &[(4480, 11), (4481, 11)],
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn measure_large_family() -> Result<()> {
    run_family(
        "development",
        &[1024 * MIB],
        &[(4480, 11), (65536, 11), (65537, 11)],
    )
    .await
}

/// The real Qwen3-0.6B release artifacts the local-inference limits were
/// sized for: download, check the digest, extract, and import the extracted
/// tree through the node. Nothing is paid for; the release is this repository's.
#[tokio::test(flavor = "multi_thread")]
async fn measure_qwen3_artifacts() -> Result<()> {
    use std::process::Command;
    let limits = profile_limits("local-inference")?;
    let work = tempfile::tempdir()?;
    let inputs = tempfile::tempdir()?;
    let root = inputs.path().to_path_buf();
    let setup = Limits { ..limits };
    let (h, _fixture) = DaemonHarness::start_fast_with(
        move |state, _u, fixture| admit(state, fixture, &root, &setup),
        |_| {},
    )
    .await?;
    let base = "https://github.com/leolilley/ryeos/releases/download/local-inference-qwen3-0.6b-v1";
    let artifacts = [
        (
            "runtime",
            "ryeos-local-inference-qwen3-0.6b-runtime-v1",
            "content",
            "7d6239902fb584ef27aee8c97f5e9a0e66409750611f74d7e16235ddd4278eef",
        ),
        (
            "model",
            "ryeos-local-inference-qwen3-0.6b-model-v1",
            "large_content",
            "fe0ace6724a2d8e83f3f051a3b5d8c4c792cdf2108c26be1b6bcca7bfb2d9e20",
        ),
    ];
    for (id, stem, storage, sha) in artifacts {
        let archive = work.path().join(format!("{stem}.tar.gz"));
        let started = Instant::now();
        let mut curl = Command::new("curl");
        curl.args(["-sSL", "--fail", "-o"])
            .arg(&archive)
            .arg(format!("{base}/{stem}.tar.gz"));
        if let Ok(token) = std::env::var("GITHUB_TOKEN") {
            curl.args(["-H", &format!("Authorization: Bearer {token}")]);
        }
        let status = curl.status()?;
        println!(
            "X23A qwen3 artifact={id} download_ok={} download_s={:.1}",
            status.success(),
            started.elapsed().as_secs_f64()
        );
        if !status.success() {
            continue;
        }
        let bytes = std::fs::read(&archive)?;
        println!(
            "X23A qwen3 artifact={id} compressed_bytes={} sha256_matches={}",
            bytes.len(),
            lillux::sha256_hex(&bytes) == sha
        );
        drop(bytes);
        let target = inputs.path().join(id);
        std::fs::create_dir_all(&target)?;
        let status = Command::new("tar")
            .arg("-xzf")
            .arg(&archive)
            .arg("-C")
            .arg(&target)
            .status()?;
        ensure!(status.success(), "extract {id}");
        std::fs::remove_file(&archive)?;
        let t = Instant::now();
        let (ok, response) = call(
            &h,
            "service:external-content/import",
            json!({"source":"filesystem","root":ROOT,"path":id,"shape":"tree",
                   "storage":storage,"maximum_bytes":limits.max_total_bytes}),
        )
        .await?;
        let summary: String = response.to_string().chars().take(400).collect();
        println!(
            "X23A qwen3 artifact={id} storage={storage} import_ok={ok} import_s={:.2} response={summary}",
            t.elapsed().as_secs_f64()
        );
        let t = Instant::now();
        let (sok, scrubbed) = call(&h, "service:external-content/scrub", json!({})).await?;
        println!(
            "X23A qwen3 artifact={id} scrub_ok={sok} scrub_s={:.2} result={}",
            t.elapsed().as_secs_f64(),
            scrubbed
                .pointer("/result")
                .map(|v| v.to_string().chars().take(200).collect::<String>())
                .unwrap_or_default()
        );
    }
    Ok(())
}

/// Where the profile limit stops being the bound: flat trees at and past the
/// node's own entry ceiling, on both storage tiers.
#[tokio::test(flavor = "multi_thread")]
async fn measure_entry_ceilings() -> Result<()> {
    let limits = profile_limits("development")?;
    let inputs = tempfile::tempdir()?;
    let root = inputs.path().to_path_buf();
    let setup = Limits { ..limits };
    let (h, _fixture) = DaemonHarness::start_fast_with(
        move |state, _u, fixture| admit(state, fixture, &root, &setup),
        |_| {},
    )
    .await?;
    for (storage, counts) in [
        ("content", vec![9000usize, 9980, 9989, 9990, 10000]),
        ("large_content", vec![9000, 20000, 65000, 65535]),
    ] {
        for entries in counts {
            let name = format!("flat-{storage}-{entries}");
            let dir = inputs.path().join(&name);
            std::fs::create_dir_all(&dir)?;
            for index in 0..entries {
                std::fs::write(dir.join(format!("f{index:06}.txt")), b"x")?;
            }
            let t = Instant::now();
            let (ok, response) = call(
                &h,
                "service:external-content/import",
                json!({"source":"filesystem","root":ROOT,"path":name,"shape":"tree",
                       "storage":storage,"maximum_bytes":limits.max_total_bytes}),
            )
            .await?;
            let summary: String = response.to_string().chars().take(220).collect();
            println!(
                "X23A ceiling storage={storage} flat_entries={entries} ok={ok} import_s={:.2} response={summary}",
                t.elapsed().as_secs_f64()
            );
            std::fs::remove_dir_all(&dir)?;
        }
    }
    Ok(())
}

fn free_bytes(path: &Path) -> u64 {
    let out = std::process::Command::new("df")
        .args(["--output=avail", "-B1"])
        .arg(path)
        .output()
        .expect("df");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .nth(1)
        .and_then(|l| l.trim().parse().ok())
        .unwrap_or(0)
}

/// The node lives on a small tmpfs so the volume's free space crosses the
/// core profile's `minimum_free_bytes` as 64 MiB files are imported.
#[tokio::test(flavor = "multi_thread")]
async fn measure_free_space() -> Result<()> {
    use std::process::Command;
    let limits = profile_limits("core")?;
    let volume = Path::new("/tmp/x23a-small-volume");
    std::fs::create_dir_all(volume)?;
    let size = limits.minimum_free_bytes + 3072 * MIB;
    let image = Path::new("/tmp/x23a-small-volume.img");
    ensure!(
        Command::new("fallocate")
            .arg("-l")
            .arg(size.to_string())
            .arg(image)
            .status()?
            .success(),
        "allocate the volume image"
    );
    ensure!(
        Command::new("sudo")
            .args(["mkfs.ext4", "-q", "-F"])
            .arg(image)
            .status()?
            .success(),
        "make the volume filesystem"
    );
    let status = Command::new("sudo")
        .args(["mount", "-o", "loop"])
        .arg(image)
        .arg(volume)
        .status()?;
    let owner = format!(
        "{}:{}",
        std::env::var("USER").unwrap_or("runner".into()),
        std::env::var("USER").unwrap_or("runner".into())
    );
    ensure!(
        Command::new("sudo")
            .args(["chown", "-R", &owner])
            .arg(volume)
            .status()?
            .success(),
        "own the volume"
    );
    println!(
        "X23A free mount_ok={} volume_bytes={size}",
        status.success()
    );
    ensure!(status.success(), "mount the small volume");
    // SAFETY: this test runs alone (--test-threads=1) before any other thread reads the variable.
    unsafe { std::env::set_var("TMPDIR", volume) };
    let inputs = tempfile::tempdir()?;
    let root = inputs.path().to_path_buf();
    let setup = Limits { ..limits };
    let (h, _fixture) = DaemonHarness::start_fast_with(
        move |state, _u, fixture| admit(state, fixture, &root, &setup),
        |_| {},
    )
    .await?;
    let started_free = free_bytes(volume);
    println!("X23A free after_start_free_bytes={started_free}");
    // A ballast file leaves the volume 320 MiB above the profile's floor.
    let target = limits.minimum_free_bytes + 768 * MIB;
    ensure!(
        started_free > target,
        "volume too small to leave the target free"
    );
    let ballast = volume.join("ballast.bin");
    let status = Command::new("fallocate")
        .arg("-l")
        .arg((started_free - target).to_string())
        .arg(&ballast)
        .status()?;
    ensure!(status.success(), "fallocate the ballast");
    println!(
        "X23A free ballast_set free_bytes={} floor={}",
        free_bytes(volume),
        limits.minimum_free_bytes
    );
    for round in 0..10u64 {
        let name = format!("free-{round}.bin");
        write_file(&inputs.path().join(&name), 64 * MIB)?;
        let before = free_bytes(volume);
        let (ok, response) = call(
            &h,
            "service:external-content/import",
            json!({"source":"filesystem","root":ROOT,"path":name,"shape":"file",
                   "storage":"large_content","maximum_bytes":limits.max_total_bytes}),
        )
        .await?;
        let summary: String = response.to_string().chars().take(200).collect();
        println!(
            "X23A free round={round} free_before={before} free_after={} ok={ok} response={summary}",
            free_bytes(volume)
        );
        std::fs::remove_file(inputs.path().join(&name))?;
        if !ok {
            break;
        }
    }
    drop(h);
    let _ = std::fs::remove_file(&ballast);
    let _ = Command::new("sudo").arg("umount").arg(volume).status();
    Ok(())
}
