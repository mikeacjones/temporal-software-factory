use tsf_policy::config::{
    AutonomyMode, ConfigError, ProjectsConfig, RepoRole, ScheduledTicketPolicy,
};

const VALID_PROJECTS_TOML: &str = r#"
version = 1

[[projects]]
project_id = "audiobookshelf-ios"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "audiobookshelf-ios"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "audiobookshelf-companion"
role = "companion_working"

[[projects.repos]]
owner = "mikeacjones"
name = "SpokenShelf"
role = "public_release"

[projects.public_sanitization]
include_paths = ["SpokenShelf/**", "project.yml"]
public_owned_paths = ["LICENSE", "README.md"]
forbidden_patterns = ["audiobookshelf-ios", ".tsf.toml"]
public_pages_urls = ["https://mikeacjones.github.io/SpokenShelf/"]
ingest_public_issues = true

[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 25
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "auto_ready"

[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#;

#[test]
fn valid_projects_config_supports_multi_role_and_single_repo_projects() {
    let cfg = ProjectsConfig::from_toml_str(VALID_PROJECTS_TOML)
        .expect("valid projects.toml should parse");
    assert_eq!(cfg.version, 1);
    assert_eq!(cfg.projects.len(), 2);

    let abs = &cfg.projects[0];
    assert_eq!(abs.project_id, "audiobookshelf-ios");
    assert_eq!(abs.autonomy_mode, AutonomyMode::HumanMerge);
    assert_eq!(abs.scheduled_ticket_policy, ScheduledTicketPolicy::Intake);
    assert_eq!(abs.repos.len(), 3);
    assert_eq!(abs.repos[0].role, RepoRole::Primary);
    assert_eq!(abs.repos[1].role, RepoRole::CompanionWorking);
    assert_eq!(abs.repos[2].role, RepoRole::PublicRelease);
    assert!(abs.public_sanitization.is_some());

    let zig = &cfg.projects[1];
    assert_eq!(zig.autonomy_mode, AutonomyMode::AutonomousSquash);
    assert_eq!(
        zig.scheduled_ticket_policy,
        ScheduledTicketPolicy::AutoReady
    );
    assert!(zig.public_sanitization.is_none());

    let (found_project, found_repo) = cfg
        .find_enrolled_repo("mikeacjones", "SpokenShelf")
        .expect("SpokenShelf should be enrolled");
    assert_eq!(found_project.project_id, "audiobookshelf-ios");
    assert_eq!(found_repo.role, RepoRole::PublicRelease);
    assert!(cfg.find_enrolled_repo("mikeacjones", "unknown").is_none());
}

#[test]
fn projects_config_rejects_unknown_fields() {
    let with_extra = format!("{VALID_PROJECTS_TOML}\nrogue_flag = 123\n");
    let err = ProjectsConfig::from_toml_str(&with_extra).expect_err("unknown field must fail");
    assert!(matches!(err, ConfigError::Parse(_)));
}

#[test]
fn projects_config_rejects_timeout_exceeding_host_ceiling() {
    let too_long =
        VALID_PROJECTS_TOML.replace("max_timeout_minutes = 35", "max_timeout_minutes = 61");
    let err =
        ProjectsConfig::from_toml_str(&too_long).expect_err("max_timeout_minutes > 60 must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn projects_config_rejects_public_release_without_sanitization() {
    let missing_sanitization = r#"
version = 1

[[projects]]
project_id = "leaky"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "private-app"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "public-app"
role = "public_release"
"#;
    let err = ProjectsConfig::from_toml_str(missing_sanitization)
        .expect_err("public_release without public_sanitization must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn projects_config_rejects_missing_or_multiple_primary_repos() {
    let no_primary = r#"
version = 1

[[projects]]
project_id = "no-primary"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 20
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 1
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "sidecar"
role = "companion_working"
"#;
    let err = ProjectsConfig::from_toml_str(no_primary)
        .expect_err("project without primary repo must fail");
    assert!(matches!(err, ConfigError::Validation(_)));

    let two_primaries = r#"
version = 1

[[projects]]
project_id = "two-primaries"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 20
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 1
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "repo-a"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "repo-b"
role = "primary"
"#;
    let err = ProjectsConfig::from_toml_str(two_primaries)
        .expect_err("project with 2 primary repos must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn projects_config_rejects_duplicate_project_ids_and_duplicate_repos() {
    let dup_repo = r#"
version = 1

[[projects]]
project_id = "proj-a"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 20
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 1
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "shared"
role = "primary"

[[projects]]
project_id = "proj-b"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 20
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 1
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "shared"
role = "primary"
"#;
    let err = ProjectsConfig::from_toml_str(dup_repo)
        .expect_err("duplicate owner/repo across projects must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn projects_config_to_toml_string_validates_and_exposes_canonical_pool_and_cache_names() {
    use tsf_policy::config::{RunnerCache, RunnerPool};

    let mut cfg = ProjectsConfig::from_toml_str(VALID_PROJECTS_TOML).expect("valid projects.toml");
    let rendered = cfg.to_toml_string().expect("valid config serializes");
    assert!(rendered.contains("project_id = \"audiobookshelf-ios\""));

    // Mutating to an invalid version or timeout must fail `to_toml_string()` (single validated serializer).
    cfg.projects[0].max_timeout_minutes = 99;
    let err = cfg
        .to_toml_string()
        .expect_err("invalid config must not serialize");
    assert!(matches!(err, ConfigError::Validation(_)));

    assert_eq!(RunnerPool::LinuxStandard.as_str(), "linux-standard");
    assert_eq!(RunnerPool::LinuxHeavy.as_str(), "linux-heavy");
    assert_eq!(RunnerPool::MacosXcode.as_str(), "macos-xcode");
    assert_eq!(RunnerCache::Swiftpm.as_str(), "swiftpm");
    assert_eq!(RunnerCache::Cargo.as_str(), "cargo");
}

#[test]
fn projects_config_supports_ci_publish_base_checks_ticket_tracker_and_repository_refs() {
    use tsf_policy::identity::{GitHostId, RepositoryRef, TicketTrackerId};

    // 1. Legacy projects.toml defaults ci.publish_base_checks = false, ticket_tracker = "github", git_host = "github".
    let legacy = ProjectsConfig::from_toml_str(VALID_PROJECTS_TOML).expect("legacy parses");
    assert!(!legacy.projects[0].ci.publish_base_checks);
    assert_eq!(
        legacy.projects[0].effective_ticket_tracker_id(),
        TicketTrackerId::github()
    );
    assert_eq!(
        legacy.projects[0].repos[0].effective_git_host_id(),
        GitHostId::github()
    );
    assert_eq!(
        legacy.projects[0].repos[0].canonical_repository(),
        "mikeacjones/audiobookshelf-ios"
    );
    let legacy_ref = legacy.projects[0].repos[0]
        .to_repository_ref(Some("https://github.com/mikeacjones/audiobookshelf-ios".into()))
        .expect("to_repository_ref");
    assert_eq!(legacy_ref.git_host, GitHostId::github());
    assert_eq!(legacy_ref.repository, "mikeacjones/audiobookshelf-ios");

    // 2. Phase 4 multi-provider projects.toml with [projects.ci], ticket_tracker, git_host, repository.
    let phase4_toml = r#"
version = 1

[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"

[projects.ci]
publish_base_checks = true

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/shelfarr"
role = "primary"

[[projects]]
project_id = "shelfarr-mirror"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"
ticket_tracker_repository = "mikeacjones/shelfarr-mirror-tickets"

[[projects.repos]]
git_host = "forgejo_local"
repository = "mikeacjones/shelfarr"
role = "primary"
"#;
    let parsed = ProjectsConfig::from_toml_str(phase4_toml).expect("phase4 projects.toml parses");
    assert_eq!(parsed.projects.len(), 2);
    assert!(parsed.projects[0].ci.publish_base_checks);
    assert_eq!(
        parsed.projects[0].effective_ticket_tracker_id(),
        TicketTrackerId::new("forgejo_local").unwrap()
    );
    assert_eq!(
        parsed.projects[0].repos[0].canonical_repository(),
        "mikeacjones/shelfarr"
    );
    assert_eq!(
        parsed.projects[0].repos[0].effective_owner_and_name(),
        Some(("mikeacjones", "shelfarr"))
    );

    // Lookup by RepositoryRef cleanly disambiguates identical repo slugs across distinct Git hosts.
    let gh_ref = RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap();
    let fg_ref = RepositoryRef::new(
        GitHostId::new("forgejo_local").unwrap(),
        "mikeacjones/shelfarr",
        None,
    )
    .unwrap();
    assert_eq!(
        parsed.find_enrolled_repo_ref(&gh_ref).map(|(p, _)| p.project_id.as_str()),
        Some("shelfarr")
    );
    assert_eq!(
        parsed.find_enrolled_repo_ref(&fg_ref).map(|(p, _)| p.project_id.as_str()),
        Some("shelfarr-mirror")
    );

    // 3. Conflicting (owner, name) vs repository MUST fail validation.
    let conflicting = r#"
version = 1

[[projects]]
project_id = "bad-conflict"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 20
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 1
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "repo-a"
repository = "mikeacjones/repo-b"
role = "primary"
"#;
    assert!(matches!(
        ProjectsConfig::from_toml_str(conflicting),
        Err(ConfigError::Validation(_))
    ));

    // 4. Missing both (owner, name) and repository MUST fail validation.
    let empty_repo = r#"
version = 1

[[projects]]
project_id = "bad-empty"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 20
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 1
scheduled_ticket_policy = "intake"

[[projects.repos]]
role = "primary"
"#;
    assert!(matches!(
        ProjectsConfig::from_toml_str(empty_repo),
        Err(ConfigError::Validation(_))
    ));
}

#[test]
fn resolve_repo_for_host_disambiguates_and_rejects_ambiguous_same_slug_repos() {
    use tsf_policy::identity::GitHostId;
    let toml = r#"
version = 1

[[projects]]
project_id = "dual-host"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mike"
name = "app"
role = "primary"

[[projects.repos]]
git_host = "forgejo_local"
repository = "mike/app"
role = "companion_working"

[[projects.repos]]
repository = "mike/unique-companion"
role = "companion_working"
"#;
    let parsed = ProjectsConfig::from_toml_str(toml).expect("dual-host project parses");
    let project = &parsed.projects[0];

    // 1. Bare (owner, name) across multiple git_hosts MUST fail closed with AmbiguousRepoError.
    let ambig = project
        .resolve_repo_for_host(None, "mike", "app")
        .expect_err("bare (owner, name) must fail closed when same slug exists on multiple hosts");
    assert_eq!(ambig.project_id, "dual-host");
    assert_eq!(ambig.owner, "mike");
    assert_eq!(ambig.name, "app");
    assert!(ambig.hosts.contains("github") && ambig.hosts.contains("forgejo_local"));

    // 2. Explicit git_host disambiguates cleanly (including `repository = "owner/repo"` entries).
    let gh = project
        .resolve_repo_for_host(Some(&GitHostId::github()), "mike", "app")
        .expect("explicit github lookup succeeds")
        .expect("github entry found");
    assert_eq!(gh.role, RepoRole::Primary);

    let fg_id = GitHostId::new("forgejo_local").unwrap();
    let fg = project
        .resolve_repo_for_host(Some(&fg_id), "mike", "app")
        .expect("explicit forgejo lookup succeeds")
        .expect("forgejo entry found");
    assert_eq!(fg.role, RepoRole::CompanionWorking);

    // 3. Unique `repository = "owner/repo"` entry resolves cleanly even with `git_host = None`.
    let uniq = project
        .resolve_repo_for_host(None, "mike", "unique-companion")
        .expect("unique repo lookup succeeds")
        .expect("unique entry found");
    assert_eq!(uniq.role, RepoRole::CompanionWorking);
    assert_eq!(
        uniq.effective_owner_and_name(),
        Some(("mike", "unique-companion"))
    );
}
