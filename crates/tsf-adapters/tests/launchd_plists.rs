use std::fs;
use std::path::PathBuf;
use std::process::Command;

use tempfile::TempDir;
use tsf_adapters::launchd::{
    INGRESS_AGENT_LABEL, LaunchAgentConfig, LaunchAgentSpec, TEMPORAL_AGENT_LABEL,
    WORKER_AGENT_LABEL, all_factory_launch_agents, install_launch_agents, render_plist_xml,
};

fn sample_config(dir: &TempDir) -> LaunchAgentConfig {
    LaunchAgentConfig {
        tsf_bin: dir.path().join("bin/tsf"),
        temporal_bin: PathBuf::from("/opt/homebrew/bin/temporal"),
        state_dir: dir.path().join("Application Support/tsf & dev"),
        logs_dir: dir.path().join("Logs/tsf"),
        include_state_dir_arg: true,
        temporal_config_file: None,
        temporal_profile: None,
    }
}

#[test]
fn temporal_launch_agent_plist_enforces_wal_fullfsync_and_isolated_ports() {
    let dir = TempDir::new().unwrap();
    let cfg = sample_config(&dir);
    let spec = LaunchAgentSpec::temporal(&cfg);

    assert_eq!(spec.label, TEMPORAL_AGENT_LABEL);
    assert_eq!(spec.process_type, "Standard");
    assert_eq!(spec.exit_timeout_secs, 30);
    assert!(spec.keep_alive);
    assert_eq!(spec.abandon_process_group, None);

    let xml = render_plist_xml(&spec);
    assert!(xml.contains("<string>com.mikeacjones.tsf.temporal</string>"));
    assert!(xml.contains("<string>/opt/homebrew/bin/temporal</string>"));
    assert!(xml.contains("<string>start-dev</string>"));
    assert!(xml.contains("<string>127.0.0.1</string>"));
    assert!(xml.contains("<string>7333</string>"));
    assert!(xml.contains("<string>8333</string>"));
    assert!(xml.contains("<string>9333</string>"));
    assert!(xml.contains("<string>factory</string>"));
    assert!(xml.contains("<string>journal_mode=WAL</string>"));
    assert!(xml.contains("<string>synchronous=FULL</string>"));
    assert!(xml.contains("<string>fullfsync=ON</string>"));
    assert!(xml.contains("<string>busy_timeout=5000</string>"));
    assert!(xml.contains("<key>ExitTimeOut</key>\n    <integer>30</integer>"));
    assert!(xml.contains("<key>ProcessType</key>\n    <string>Standard</string>"));
    // Special XML characters in paths must be properly escaped.
    assert!(xml.contains("Application Support/tsf &amp; dev/temporal.db"));
    assert!(!xml.contains("EnableTransactions"));
}

#[test]
fn worker_launch_agent_sets_interactive_45m_exit_timeout_and_omits_enable_transactions() {
    let dir = TempDir::new().unwrap();
    let cfg = sample_config(&dir);
    let spec = LaunchAgentSpec::worker(&cfg);

    assert_eq!(spec.label, WORKER_AGENT_LABEL);
    assert_eq!(spec.process_type, "Interactive");
    assert_eq!(spec.exit_timeout_secs, 2700);
    assert_eq!(spec.abandon_process_group, Some(false));
    assert!(spec.keep_alive);

    let xml = render_plist_xml(&spec);
    assert!(xml.contains("<string>com.mikeacjones.tsf.worker</string>"));
    assert!(xml.contains("<string>worker</string>"));
    assert!(xml.contains("<key>ProcessType</key>\n    <string>Interactive</string>"));
    assert!(xml.contains("<key>ExitTimeOut</key>\n    <integer>2700</integer>"));
    assert!(xml.contains("<key>AbandonProcessGroup</key>\n    <false/>"));
    assert!(
        !xml.contains("EnableTransactions"),
        "EnableTransactions MUST be omitted on macOS LaunchAgents for non-XPC binaries"
    );
}

#[test]
fn ingress_launch_agent_spec_matches_standard_15s_contract() {
    let dir = TempDir::new().unwrap();
    let cfg = sample_config(&dir);
    let spec = LaunchAgentSpec::ingress(&cfg);

    assert_eq!(spec.label, INGRESS_AGENT_LABEL);
    assert_eq!(spec.process_type, "Standard");
    assert_eq!(spec.exit_timeout_secs, 15);
    assert!(spec.keep_alive);

    let xml = render_plist_xml(&spec);
    assert!(xml.contains("<string>com.mikeacjones.tsf.ingress</string>"));
    assert!(xml.contains("<string>ingress</string>"));
    assert!(xml.contains("<key>ExitTimeOut</key>\n    <integer>15</integer>"));
    assert!(!xml.contains("EnableTransactions"));
}

#[test]
fn install_launch_agents_writes_valid_plists_into_target_dir() {
    let dir = TempDir::new().unwrap();
    let cfg = sample_config(&dir);
    let agents_dir = dir.path().join("LaunchAgents");
    let specs = all_factory_launch_agents(&cfg);
    assert_eq!(specs.len(), 3);

    let installed = install_launch_agents(&agents_dir, &specs).expect("install_launch_agents");
    assert_eq!(installed.len(), 3);

    for path in &installed {
        assert!(path.exists(), "plist should exist: {}", path.display());
        let content = fs::read_to_string(path).unwrap();
        assert!(content.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(!content.contains("EnableTransactions"));

        #[cfg(target_os = "macos")]
        {
            let output = Command::new("/usr/bin/plutil")
                .args(["-lint", path.to_str().unwrap()])
                .output()
                .expect("run plutil -lint");
            assert!(
                output.status.success(),
                "plutil -lint failed for {}: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

#[test]
fn explicit_temporal_config_file_propagates_to_worker_and_ingress_launch_agents() {
    let dir = TempDir::new().unwrap();
    let custom_cfg = dir.path().join("custom-temporal/factory-temporal.toml");
    let mut cfg = sample_config(&dir);
    cfg.temporal_config_file = Some(custom_cfg.clone());

    let worker = LaunchAgentSpec::worker(&cfg);
    let ingress = LaunchAgentSpec::ingress(&cfg);
    assert_eq!(
        worker.environment_variables.get("TEMPORAL_CONFIG_FILE").map(String::as_str),
        Some(custom_cfg.to_str().unwrap())
    );
    assert_eq!(
        ingress.environment_variables.get("TEMPORAL_CONFIG_FILE").map(String::as_str),
        Some(custom_cfg.to_str().unwrap())
    );

    let worker_xml = render_plist_xml(&worker);
    let ingress_xml = render_plist_xml(&ingress);
    assert!(worker_xml.contains(&format!("<string>{}</string>", custom_cfg.display())));
    assert!(ingress_xml.contains(&format!("<string>{}</string>", custom_cfg.display())));
}

#[test]
fn custom_temporal_profile_propagates_to_worker_and_ingress_launch_agents() {
    let dir = TempDir::new().unwrap();
    let mut cfg = sample_config(&dir);
    cfg.temporal_profile = Some("custom-staging".to_string());

    let worker = LaunchAgentSpec::worker(&cfg);
    let ingress = LaunchAgentSpec::ingress(&cfg);
    assert!(
        worker
            .program_arguments
            .windows(2)
            .any(|w| w == ["--profile", "custom-staging"]),
        "worker LaunchAgent must pass --profile custom-staging, got: {:?}",
        worker.program_arguments
    );
    assert!(
        ingress
            .program_arguments
            .windows(2)
            .any(|w| w == ["--profile", "custom-staging"]),
        "ingress LaunchAgent must pass --profile custom-staging, got: {:?}",
        ingress.program_arguments
    );

    let worker_xml = render_plist_xml(&worker);
    let ingress_xml = render_plist_xml(&ingress);
    assert!(worker_xml.contains("<string>--profile</string>\n        <string>custom-staging</string>"));
    assert!(ingress_xml.contains("<string>--profile</string>\n        <string>custom-staging</string>"));
}
