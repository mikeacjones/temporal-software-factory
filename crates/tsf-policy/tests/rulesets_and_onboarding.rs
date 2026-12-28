use tsf_policy::config::{
    AutonomyMode, ConfigError, ProjectEntry, ProjectRepoEntry, ProjectsConfig,
    PublicSanitizationConfig, RepoRole, ScheduledTicketPolicy,
};

#[test]
fn projects_config_slug_parsing_upsert_and_pause_resume_work() {
    let parsed = ProjectRepoEntry::parse_slug("mikeacjones/temporal-sdk-zig", RepoRole::Primary)
        .expect("valid slug");
    assert_eq!(parsed.owner, "mikeacjones");
    assert_eq!(parsed.name, "temporal-sdk-zig");
    assert_eq!(parsed.full_name(), "mikeacjones/temporal-sdk-zig");

    for bad in [
        "",
        "noslash",
        "/repo",
        "owner/",
        "a/b/c",
        "../evil",
        "owner/..",
        "owner/repo name",
    ] {
        assert!(
            ProjectRepoEntry::parse_slug(bad, RepoRole::Primary).is_err(),
            "slug '{bad}' must be rejected"
        );
    }

    let mut cfg = ProjectsConfig {
        version: 1,
        projects: Vec::new(),
    };
    let entry = ProjectEntry {
        project_id: "audiobookshelf-ios".into(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: 35,
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: false,
        max_scheduled_runs_per_day: 4,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        repos: vec![
            ProjectRepoEntry::parse_slug("mikeacjones/audiobookshelf-ios", RepoRole::Primary)
                .unwrap(),
            ProjectRepoEntry::parse_slug("mikeacjones/SpokenShelf", RepoRole::PublicRelease)
                .unwrap(),
        ],
        public_sanitization: Some(PublicSanitizationConfig {
            include_paths: vec!["SpokenShelf/**".into()],
            public_owned_paths: vec!["LICENSE".into()],
            forbidden_patterns: vec!["audiobookshelf-ios".into()],
            public_pages_urls: vec![],
            ingest_public_issues: true,
            asset_copies: vec![],
        }),
        testflight: None,
        feature_planning: None,
        ci: Default::default(),
        ticket_tracker: None,
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: None,
    };

    cfg.upsert_project(entry.clone())
        .expect("initial upsert succeeds");
    assert_eq!(cfg.projects.len(), 1);

    // Re-upserting same project_id replaces in place cleanly.
    let mut updated = entry.clone();
    updated.max_timeout_minutes = 30;
    cfg.upsert_project(updated)
        .expect("idempotent re-upsert succeeds");
    assert_eq!(cfg.projects.len(), 1);
    assert_eq!(cfg.projects[0].max_timeout_minutes, 30);

    // Pause and resume toggle enabled state cleanly.
    let was_enabled = cfg
        .set_project_enabled("audiobookshelf-ios", false)
        .expect("pause succeeds");
    assert!(was_enabled);
    assert!(!cfg.projects[0].enabled);
    assert!(
        cfg.find_enrolled_repo("mikeacjones", "audiobookshelf-ios")
            .is_none(),
        "paused project must not match find_enrolled_repo"
    );

    let was_enabled = cfg
        .set_project_enabled("audiobookshelf-ios", true)
        .expect("resume succeeds");
    assert!(!was_enabled);
    assert!(cfg.projects[0].enabled);

    // Unknown project errors cleanly.
    assert!(matches!(
        cfg.set_project_enabled("nonexistent", false),
        Err(ConfigError::Validation(_))
    ));

    // Multiple public_release repos in one project are rejected.
    let mut two_public = entry;
    two_public.project_id = "two-public".into();
    two_public.repos = vec![
        ProjectRepoEntry::parse_slug("mikeacjones/priv-two", RepoRole::Primary).unwrap(),
        ProjectRepoEntry::parse_slug("mikeacjones/pub-a", RepoRole::PublicRelease).unwrap(),
        ProjectRepoEntry::parse_slug("mikeacjones/pub-b", RepoRole::PublicRelease).unwrap(),
    ];
    assert!(matches!(
        cfg.upsert_project(two_public),
        Err(ConfigError::Validation(_))
    ));
}
