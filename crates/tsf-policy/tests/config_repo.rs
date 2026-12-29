use tsf_policy::config::{
    CheckTier, ConfigError, ProjectsConfig, RepoConfig, RunnerCache, RunnerPool,
    ScheduledTicketPolicy, repo_config_json_schema,
};

const FULL_REPO_TOML: &str = r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 25
caches = ["zig", "cargo"]
task_pools = { scout = "linux-standard", explore = "linux-standard" }

[git]
base_branch = "main"
branch_prefix = "tsf/"

[preflight]
require_bins = ["zig"]
commands = ["zig version"]

[[checks]]
name = "unit-and-integration"
tier = "hermetic"
cmd = "zig build test --summary all"

[adversarial]
enabled = true
test_globs = ["src/**/*test*.zig", "tests/**/*.zig"]
allow_untested_globs = ["docs/**", "README.md"]
probe = "autonomous_only"

[evidence]
require_pr_screenshots_on_globs = ["**/*View.swift"]
max_screenshots = 5

[triage]
flaky_reruns = 1

[[climbs]]
name = "ga-sdk-parity"
metric_cmd = "scripts/parity-check.sh --json"
direction = "maximize"
min_delta = 1.0
samples = 3
target_score = 54.0
immutable_globs = ["scripts/parity-check*.sh", ".tsf.toml"]

[[schedules]]
name = "weekly-sdk-core-drift"
cron = "0 9 * * 1"
timezone = "America/New_York"
task = "scout"
climb = ""
prompt_file = ".tsf/scouts/sdk-core-drift.md"
pool = "linux-standard"
ticket_policy = "intake"
allow_noop = true

[[schedules]]
name = "nightly-parity-ratchet"
cron = "0 3 * * *"
timezone = "America/New_York"
task = "ratchet"
climb = "ga-sdk-parity"
prompt_file = ".tsf/ratchets/parity.md"
pool = "linux-standard"
allow_noop = true
"#;

#[test]
fn valid_repo_config_parses_all_sections() {
    let cfg = RepoConfig::from_toml_str(FULL_REPO_TOML).expect("valid .tsf.toml should parse");
    assert_eq!(cfg.version, 1);
    assert_eq!(cfg.runner.pool, RunnerPool::LinuxStandard);
    assert_eq!(cfg.runner.timeout_minutes, 25);
    assert_eq!(
        cfg.runner.caches,
        vec![RunnerCache::Zig, RunnerCache::Cargo]
    );
    assert_eq!(cfg.checks.len(), 1);
    assert_eq!(cfg.checks[0].tier, CheckTier::Hermetic);
    assert_eq!(cfg.triage.flaky_reruns, 1);
    assert_eq!(cfg.climbs.len(), 1);
    assert_eq!(cfg.schedules.len(), 2);
}

#[test]
fn repo_config_rejects_unknown_fields() {
    let with_extra = format!("{FULL_REPO_TOML}\nunknown_top_level = 1\n");
    let err = RepoConfig::from_toml_str(&with_extra).expect_err("unknown field must fail");
    assert!(matches!(err, ConfigError::Parse(_)));
}

#[test]
fn repo_config_rejects_empty_checks() {
    let explicit_empty = r#"
version = 1
checks = []

[runner]
pool = "linux-standard"
timeout_minutes = 20

[git]
base_branch = "main"
branch_prefix = "tsf/"
"#;
    let err = RepoConfig::from_toml_str(explicit_empty).expect_err("empty checks = [] must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    let omitted_checks = r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 20

[git]
base_branch = "main"
branch_prefix = "tsf/"
"#;
    let err = RepoConfig::from_toml_str(omitted_checks).expect_err("omitted [[checks]] must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn repo_config_rejects_timeout_exceeding_host_or_project_ceiling() {
    let above_host = FULL_REPO_TOML.replace("timeout_minutes = 25", "timeout_minutes = 65");
    let err = RepoConfig::from_toml_str(&above_host).expect_err("timeout_minutes > 60 must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    let repo_cfg = RepoConfig::from_toml_str(FULL_REPO_TOML).expect("valid standalone");
    let projects_toml = r#"
version = 1

[[projects]]
project_id = "tight-ceiling"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 20
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "tight"
role = "primary"
"#;
    let projects = ProjectsConfig::from_toml_str(projects_toml).expect("valid projects.toml");
    let err = repo_cfg
        .validate_against_project(&projects.projects[0])
        .expect_err("repo timeout exceeding project max_timeout_minutes must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn repo_config_rejects_disallowed_cache_name() {
    let bad_cache =
        FULL_REPO_TOML.replace(r#"caches = ["zig", "cargo"]"#, r#"caches = ["docker"]"#);
    let err = RepoConfig::from_toml_str(&bad_cache).expect_err("unknown cache must fail");
    assert!(matches!(err, ConfigError::Parse(_)));
}

#[test]
fn repo_config_rejects_simulator_devices_on_linux_pool() {
    let linux_with_sim = format!(
        "{FULL_REPO_TOML}\n[[simulator.devices]]\nname = \"iPhone 17\"\ndevice_type = \"com.apple.CoreSimulator.SimDeviceType.iPhone-17\"\nruntime = \"com.apple.CoreSimulator.SimRuntime.iOS-27-2\"\npaired = false\nboot = true\n"
    );
    let err = RepoConfig::from_toml_str(&linux_with_sim)
        .expect_err("simulator.devices on linux pool must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn repo_config_rejects_flaky_reruns_over_one_and_invalid_ratchet_schedule() {
    let too_many_reruns = FULL_REPO_TOML.replace("flaky_reruns = 1", "flaky_reruns = 2");
    let err = RepoConfig::from_toml_str(&too_many_reruns).expect_err("flaky_reruns > 1 must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    let missing_climb = FULL_REPO_TOML.replace(r#"climb = "ga-sdk-parity""#, r#"climb = """#);
    let err = RepoConfig::from_toml_str(&missing_climb)
        .expect_err("ratchet schedule without climb must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn schedule_ticket_policy_only_downward_clamps_project_policy() {
    assert_eq!(
        RepoConfig::effective_ticket_policy(
            ScheduledTicketPolicy::Intake,
            Some(ScheduledTicketPolicy::AutoReady),
        ),
        ScheduledTicketPolicy::Intake
    );
    assert_eq!(
        RepoConfig::effective_ticket_policy(
            ScheduledTicketPolicy::AutoReady,
            Some(ScheduledTicketPolicy::Intake),
        ),
        ScheduledTicketPolicy::Intake
    );
    assert_eq!(
        RepoConfig::effective_ticket_policy(ScheduledTicketPolicy::AutoReady, None),
        ScheduledTicketPolicy::AutoReady
    );
}

#[test]
fn repo_config_json_schema_is_valid_and_disallows_additional_properties() {
    let schema = repo_config_json_schema();
    assert!(
        schema.get("$schema").is_some(),
        "schema must declare $schema"
    );
    assert_eq!(schema.get("type").and_then(|v| v.as_str()), Some("object"));
    assert_eq!(
        schema.get("additionalProperties").and_then(|v| v.as_bool()),
        Some(false)
    );
    let props = schema
        .get("properties")
        .and_then(|v| v.as_object())
        .expect("schema must have properties");
    for key in ["version", "runner", "git", "checks"] {
        assert!(props.contains_key(key), "schema missing property '{key}'");
    }
}

#[test]
fn git_merge_method_defaults_to_rebase_and_accepts_rebase_merge_squash() {
    use tsf_policy::config::MergeMethod;

    let base_toml = |merge_line: &str| {
        format!(
            r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 25
[git]
base_branch = "main"
branch_prefix = "tsf/"
{merge_line}
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test"
"#
        )
    };

    let cfg_default = RepoConfig::from_toml_str(&base_toml("")).expect("default merge_method");
    assert_eq!(cfg_default.git.merge_method, MergeMethod::Rebase);

    let cfg_rebase =
        RepoConfig::from_toml_str(&base_toml(r#"merge_method = "rebase""#)).expect("rebase");
    assert_eq!(cfg_rebase.git.merge_method, MergeMethod::Rebase);
    assert_eq!(cfg_rebase.git.merge_method.as_str(), "rebase");

    let cfg_merge =
        RepoConfig::from_toml_str(&base_toml(r#"merge_method = "merge""#)).expect("merge");
    assert_eq!(cfg_merge.git.merge_method, MergeMethod::Merge);
    assert_eq!(cfg_merge.git.merge_method.as_str(), "merge");

    let cfg_squash =
        RepoConfig::from_toml_str(&base_toml(r#"merge_method = "squash""#)).expect("squash");
    assert_eq!(cfg_squash.git.merge_method, MergeMethod::Squash);
    assert_eq!(cfg_squash.git.merge_method.as_str(), "squash");

    assert!(RepoConfig::from_toml_str(&base_toml(r#"merge_method = "fast_forward""#)).is_err());
}

#[test]
fn repo_config_v2_parses_check_groups_maps_v1_losslessly_and_rejects_arbitrary_images() {
    use tsf_policy::config::{ResourceTier, RunnerOs};

    // 1. Version 1 maps losslessly to a single "default" check group via portable_requirements_from_v1_pool.
    let v1 = RepoConfig::from_toml_str(FULL_REPO_TOML).expect("v1 parses");
    let v1_groups = v1.effective_check_groups();
    assert_eq!(v1_groups.len(), 1);
    assert_eq!(v1_groups[0].name, "default");
    assert_eq!(v1_groups[0].os, Some(RunnerOs::Linux));
    assert_eq!(v1_groups[0].resources, Some(ResourceTier::Standard));
    assert_eq!(v1_groups[0].checks.len(), 1);
    let v1_req = v1.effective_runner_requirements(Some("scout"));
    assert_eq!(v1_req.os, "linux");
    assert_eq!(v1_req.timeout_minutes, 25);

    // 2. Version 2 parses Spec §3.2 shelfarr multi-group config (with prep_commands and without [git] or runner.pool).
    let v2_toml = r#"
version = 2

[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
timeout_minutes = 35
caches = ["cargo", "npm"]

[[check_groups]]
name = "rust-and-web"
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
prep_commands = ["cd web && npm ci --offline || npm ci"]
checks = [
  { name = "web-build", tier = "hermetic", cmd = "cd web && npm run typecheck && npm run build" },
  { name = "rust-checks", tier = "hermetic", cmd = "cargo test --workspace --locked" }
]

[[check_groups]]
name = "playwright-e2e"
os = "linux"
resources = "heavy"
requires = ["rust", "node22", "playwright-chromium"]
checks = [
  { name = "e2e", tier = "host", cmd = "cd web && npm run test:e2e" }
]
artifacts_on_failure = ["web/test-results/**", "web/playwright-report/**"]

[[check_groups]]
name = "container-verify"
os = "linux"
resources = "heavy"
requires = ["docker-build", "docker-run", "container-verify"]
checks = [
  { name = "docker-verify", tier = "host", cmd = "docker buildx build --load -t shelfarr:ci . && ./scripts/verify-container.sh shelfarr:ci" }
]
"#;
    let v2 = RepoConfig::from_toml_str(v2_toml).expect("v2 parses cleanly");
    assert_eq!(v2.version, 2);
    assert_eq!(v2.runner.pool, RunnerPool::LinuxHeavy);
    let groups = v2.effective_check_groups();
    assert_eq!(groups.len(), 3);
    assert_eq!(groups[0].name, "rust-and-web");
    assert_eq!(groups[0].prep_commands.len(), 1);
    assert_eq!(groups[1].name, "playwright-e2e");
    assert_eq!(groups[1].artifacts_on_failure.len(), 2);
    assert_eq!(groups[2].name, "container-verify");
    let req = v2.effective_runner_requirements(None);
    assert_eq!(req.os, "linux");
    assert_eq!(req.resources, ResourceTier::Heavy);
    assert_eq!(req.timeout_minutes, 35);
    assert!(req.requires.iter().any(|c| c.as_str() == "node22"));

    // 3. Repositories NEVER specify arbitrary Docker/VM image names (deny_unknown_fields).
    let with_runner_image = v2_toml.replace(
        "os = \"linux\"\nresources = \"heavy\"",
        "os = \"linux\"\nimage = \"evil/runner:latest\"\nresources = \"heavy\"",
    );
    assert!(matches!(
        RepoConfig::from_toml_str(&with_runner_image),
        Err(ConfigError::Parse(_))
    ));

    let with_group_base_image = v2_toml.replace(
        "name = \"container-verify\"",
        "name = \"container-verify\"\nbase_image = \"evil/vm:latest\"",
    );
    assert!(matches!(
        RepoConfig::from_toml_str(&with_group_base_image),
        Err(ConfigError::Parse(_))
    ));

    // 4. Version 1 rejects [[check_groups]] and omitted runner.pool; Version 2 rejects duplicate group names & invalid caps.
    let v1_with_groups = format!(
        "{FULL_REPO_TOML}\n[[check_groups]]\nname = \"g1\"\nchecks = [{{ name = \"c1\", tier = \"hermetic\", cmd = \"true\" }}]\n"
    );
    assert!(matches!(
        RepoConfig::from_toml_str(&v1_with_groups),
        Err(ConfigError::Validation(_))
    ));

    let v1_missing_pool = FULL_REPO_TOML.replacen("pool = \"linux-standard\"\n", "", 1);
    assert!(matches!(
        RepoConfig::from_toml_str(&v1_missing_pool),
        Err(ConfigError::Validation(_))
    ));

    let dup_group = v2_toml.replace("name = \"playwright-e2e\"", "name = \"rust-and-web\"");
    assert!(matches!(
        RepoConfig::from_toml_str(&dup_group),
        Err(ConfigError::Validation(_))
    ));

    let bad_cap = v2_toml.replace("\"node22\"", "\"BAD CAP!\"");
    assert!(matches!(
        RepoConfig::from_toml_str(&bad_cap),
        Err(ConfigError::Validation(_))
    ));
}

#[test]
fn git_branch_prefix_defaults_to_empty_and_rejects_invalid_ref_chars() {
    let omitted = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test"
"#;
    let cfg_omitted = RepoConfig::from_toml_str(omitted).expect("omitted branch_prefix is valid");
    assert_eq!(cfg_omitted.git.branch_prefix, "");

    let explicit_empty = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = ""
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test"
"#;
    let cfg_empty =
        RepoConfig::from_toml_str(explicit_empty).expect("empty branch_prefix is valid");
    assert_eq!(cfg_empty.git.branch_prefix, "");

    for bad in ["/leading-slash/", "has space/", "bad..dots/", "bad~tilde/"] {
        let raw = explicit_empty.replace("branch_prefix = \"\"", &format!("branch_prefix = \"{bad}\""));
        assert!(
            matches!(RepoConfig::from_toml_str(&raw), Err(ConfigError::Validation(_))),
            "expected invalid branch_prefix '{bad}' to be rejected"
        );
    }
}

#[test]
fn repo_config_stage_models_parse_validate_and_resolve_with_host_override() {
    use tsf_policy::config::RunnerCache;
    use tsf_policy::harness::{
        HarnessKind, ModelFamily, QuotaPool, ReasoningEffort, StageModelsConfig,
    };

    let raw = r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 20
caches = ["blood", "cargo"]

[git]
base_branch = "main"
branch_prefix = ""

[[checks]]
name = "test"
tier = "hermetic"
cmd = "blood test"

[models]
default = "gemini-4-neon-high"
rework_escalation = ["gemini-4-carbon-high", "gemini-4-carbon-medium"]
automated_review = "agy/gemini-4-carbon-high"
adversarial_verify = { model = "gemini-4-carbon-high", harness = "agy", effort = "high" }
explore = "gemini-helium-high"
simplify = ["gemini-helium-high", "gemini-4-neon-high"]
judgement_call_arbiter = "gemini-helium-medium"
"#;

    let cfg = RepoConfig::from_toml_str(raw).expect("valid .tsf.toml with [models] and blood cache");
    assert_eq!(cfg.runner.caches, vec![RunnerCache::Blood, RunnerCache::Cargo]);
    let repo_models = cfg.models.as_ref().expect("[models] parsed");

    // Implement falls back to `default` -> agy / gemini-4-neon-high
    let impl_cands = StageModelsConfig::resolve_layered(None, Some(repo_models), Some("implement"));
    assert_eq!(impl_cands.len(), 1);
    assert_eq!(impl_cands[0].harness, HarnessKind::Agy);
    assert_eq!(impl_cands[0].model, "gemini-4-neon-high");
    assert_eq!(impl_cands[0].family, ModelFamily::Gemini);
    assert_eq!(impl_cands[0].pool, QuotaPool::AgyGemini);
    assert_eq!(impl_cands[0].effort, ReasoningEffort::High);

    // Rework escalation resolves explicit Carbon High -> Carbon Medium fallback list
    let esc_cands =
        StageModelsConfig::resolve_layered(None, Some(repo_models), Some("rework_escalation"));
    assert_eq!(esc_cands.len(), 2);
    assert_eq!(esc_cands[0].model, "gemini-4-carbon-high");
    assert_eq!(esc_cands[0].effort, ReasoningEffort::High);
    assert_eq!(esc_cands[1].model, "gemini-4-carbon-medium");
    assert_eq!(esc_cands[1].effort, ReasoningEffort::Medium);

    // Cold review & adversarial resolve to Carbon (supporting both snake_case and legacy lowercase)
    let rev_cands =
        StageModelsConfig::resolve_layered(None, Some(repo_models), Some("automatedreview"));
    assert_eq!(rev_cands[0].model, "gemini-4-carbon-high");
    let adv_cands =
        StageModelsConfig::resolve_layered(None, Some(repo_models), Some("adversarial_verify"));
    assert_eq!(adv_cands[0].model, "gemini-4-carbon-high");

    // Simplify resolves ordered fallback list; arbiter infers Medium effort from `-medium` suffix
    let simp_cands = StageModelsConfig::resolve_layered(None, Some(repo_models), Some("simplify"));
    assert_eq!(simp_cands.len(), 2);
    assert_eq!(simp_cands[0].model, "gemini-helium-high");
    assert_eq!(simp_cands[1].model, "gemini-4-neon-high");
    let arb_cands = StageModelsConfig::resolve_layered(
        None,
        Some(repo_models),
        Some("judgement_call_arbiter"),
    );
    assert_eq!(arb_cands[0].model, "gemini-helium-medium");
    assert_eq!(arb_cands[0].effort, ReasoningEffort::Medium);

    // Host `projects.toml` override takes precedence over repo `.tsf.toml`
    let host_models: StageModelsConfig = toml::from_str(
        r#"
automated_review = "claude/claude-opus-5-6"
"#,
    )
    .expect("host models override parses");
    host_models.validate().expect("host models override validates");
    let overridden = StageModelsConfig::resolve_layered(
        Some(&host_models),
        Some(repo_models),
        Some("automated_review"),
    );
    assert_eq!(overridden[0].harness, HarnessKind::Claude);
    assert_eq!(overridden[0].model, "claude-opus-5-6");
    assert_eq!(overridden[0].effort, ReasoningEffort::Medium);
    // Unoverridden roles still inherit repo `.tsf.toml`
    let non_overridden =
        StageModelsConfig::resolve_layered(Some(&host_models), Some(repo_models), Some("explore"));
    assert_eq!(non_overridden[0].model, "gemini-helium-high");

    // Reject unknown role keys and unrecognizable model strings
    let bad_role = raw.replace("explore = \"gemini-helium-high\"", "bogus_stage = \"gemini-helium-high\"");
    assert!(matches!(
        RepoConfig::from_toml_str(&bad_role),
        Err(ConfigError::Validation(_))
    ));
    let bad_model = raw.replace("explore = \"gemini-helium-high\"", "explore = \"unknown-vendor-model\"");
    assert!(matches!(
        RepoConfig::from_toml_str(&bad_model),
        Err(ConfigError::Validation(_))
    ));
}
