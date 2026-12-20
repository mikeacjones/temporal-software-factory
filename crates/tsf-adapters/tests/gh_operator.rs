use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use tsf_adapters::gh_operator::{
    GhCliOperatorClient, GhOperatorError, OperatorGitHubClient, OperatorPrMergeMethod,
    OperatorPrMergeRequest, OperatorPrReviewDecision, OperatorPrReviewRequest,
};
use tsf_policy::implement::compute_issue_body_sha256;

fn write_fake_gh_script(dir: &Path, login: &str, log_file: &Path) -> PathBuf {
    let script_path = dir.join("fake-gh");
    let script = format!(
        r#"#!/bin/sh
set -eu
LOG_FILE="{log}"
LOGIN="{login}"

ARGS="$*"
BODY=""
case "$ARGS" in
  *"--input -"*)
    BODY="$(cat)"
    ;;
esac
printf '%s | %s\n' "$ARGS" "$BODY" >> "$LOG_FILE"

case "$ARGS" in
  "api --method GET user"|"api user")
    printf '{{"login":"%s"}}\n' "$LOGIN"
    ;;
  "api --method GET repos/mikeacjones/demo/issues/44")
    printf '{{"number":44,"state":"open","title":"Add UI HITL","body":"Spec body v1","labels":[{{"name":"tsf:intake"}},{{"name":"needs-human"}}]}}\n'
    ;;
  "api --method GET repos/mikeacjones/demo/issues/44/comments?per_page=100")
    printf '[{{"id":10,"user":{{"login":"tsf-factory[bot]"}},"body":"<!-- tsf-clarification: prompt_rev=2 issue_body_sha256=deadbeef -->\\n@mikeacjones Question?"}}]\n'
    ;;
  "api --method GET repos/mikeacjones/demo/pulls/12")
    printf '{{"number":12,"state":"open","draft":false,"merged":false,"body":"<!-- tsf-workitem: issue/44 -->\\nCloses #44","head":{{"sha":"head-sha-12","ref":"tsf/issue-44-ui"}},"base":{{"sha":"base-sha-12"}}}}\n'
    ;;
  "api --method POST repos/mikeacjones/demo/issues/44/comments --input -")
    printf '{{"id":99001,"html_url":"https://github.com/mikeacjones/demo/issues/44#issuecomment-99001","user":{{"login":"%s"}}}}\n' "$LOGIN"
    ;;
  "api --method POST repos/mikeacjones/demo/issues/44/labels --input -")
    printf '[{{"name":"tsf:ready"}}]\n'
    ;;
  "api --method DELETE repos/mikeacjones/demo/issues/44/labels/tsf%3Aintake")
    printf '[]\n'
    ;;
  "api --method POST repos/mikeacjones/demo/pulls/12/reviews --input -")
    printf '{{"id":77002,"state":"APPROVED","html_url":"https://github.com/mikeacjones/demo/pull/12#pullrequestreview-77002","user":{{"login":"%s"}}}}\n' "$LOGIN"
    ;;
  "api --method PUT repos/mikeacjones/demo/pulls/12/merge --input -")
    case "$BODY" in
      *"stale-sha"*)
        printf '409 Conflict: Head branch was modified\n' >&2
        exit 1
        ;;
      *)
        printf '{{"sha":"merged-sha-999","merged":true,"message":"Pull Request successfully merged"}}\n'
        ;;
    esac
    ;;
  *)
    printf 'unexpected gh invocation: %s\n' "$ARGS" >&2
    exit 1
    ;;
esac
"#,
        log = log_file.display(),
        login = login,
    );
    fs::write(&script_path, script).unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).unwrap();
    script_path
}

#[test]
fn gh_cli_operator_client_rejects_bot_identity_and_executes_all_hitl_mutations_as_mikeacjones() {
    let dir = TempDir::new().unwrap();

    // 1. Strictly reject bot or non-operator identities before mutating GitHub!
    let bot_log = dir.path().join("bot.log");
    let bot_gh = write_fake_gh_script(dir.path(), "tsf-factory[bot]", &bot_log);
    let bot_client = GhCliOperatorClient::new(&bot_gh, "mikeacjones");
    let err = bot_client
        .post_issue_comment("mikeacjones", "demo", 44, "/tsf retry")
        .unwrap_err();
    assert!(
        matches!(err, GhOperatorError::UnauthorizedIdentity { .. }),
        "expected UnauthorizedIdentity for tsf-factory[bot], got {err:?}"
    );
    let bot_calls = fs::read_to_string(&bot_log).unwrap();
    assert!(
        !bot_calls.contains("/comments"),
        "must never post comment when gh identity is tsf-factory[bot]: {bot_calls}"
    );

    // 2. Execute all write-through operations as `mikeacjones`
    let op_log = dir.path().join("operator.log");
    let op_gh = write_fake_gh_script(dir.path(), "mikeacjones", &op_log);
    let client = GhCliOperatorClient::new(&op_gh, "mikeacjones");

    assert_eq!(client.verify_operator_identity().unwrap(), "mikeacjones");

    let issue = client.fetch_issue_state("mikeacjones", "demo", 44).unwrap();
    assert_eq!(issue.number, 44);
    assert_eq!(issue.body_sha256, compute_issue_body_sha256("Spec body v1"));
    assert_eq!(
        issue.latest_clarification_marker,
        Some((2, "deadbeef".to_string()))
    );

    let pr = client
        .fetch_pull_request_state("mikeacjones", "demo", 12)
        .unwrap();
    assert_eq!(pr.head_sha, "head-sha-12");
    assert_eq!(pr.linked_issue, Some(44));

    let comment = client
        .post_issue_comment("mikeacjones", "demo", 44, "/tsf retry")
        .unwrap();
    assert_eq!(comment.comment_id, 99_001);
    assert_eq!(comment.author, "mikeacjones");

    let promo = client
        .promote_intake_to_ready("mikeacjones", "demo", 44)
        .unwrap();
    assert_eq!(promo.added_label, "tsf:ready");
    assert!(promo.removed_intake);
    assert_eq!(promo.actor, "mikeacjones");

    // RequestChanges without a body is rejected before spawning gh
    let empty_rc = client.submit_pull_request_review(&OperatorPrReviewRequest {
        owner: "mikeacjones".into(),
        repo: "demo".into(),
        pr_number: 12,
        decision: OperatorPrReviewDecision::RequestChanges,
        body: Some("   ".into()),
        expected_head_sha: None,
    });
    assert!(matches!(empty_rc, Err(GhOperatorError::Validation(_))));

    let review = client
        .submit_pull_request_review(&OperatorPrReviewRequest {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            pr_number: 12,
            decision: OperatorPrReviewDecision::Approve,
            body: Some("LGTM from tsf ui".into()),
            expected_head_sha: Some("head-sha-12".into()),
        })
        .unwrap();
    assert_eq!(review.review_id, 77_002);
    assert_eq!(review.author, "mikeacjones");

    // Merge with stale expected_head_sha surfaces GhOperatorError::Conflict
    let stale_merge = client.merge_pull_request(&OperatorPrMergeRequest {
        owner: "mikeacjones".into(),
        repo: "demo".into(),
        pr_number: 12,
        merge_method: OperatorPrMergeMethod::Squash,
        expected_head_sha: Some("stale-sha".into()),
        commit_title: None,
        commit_message: None,
    });
    assert!(matches!(stale_merge, Err(GhOperatorError::Conflict(_))));

    let merged = client
        .merge_pull_request(&OperatorPrMergeRequest {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            pr_number: 12,
            merge_method: OperatorPrMergeMethod::Squash,
            expected_head_sha: Some("head-sha-12".into()),
            commit_title: None,
            commit_message: None,
        })
        .unwrap();
    assert!(merged.merged);
    assert_eq!(merged.merge_commit_sha, "merged-sha-999");
    assert_eq!(merged.actor, "mikeacjones");
}

#[test]
fn gh_cli_operator_client_rejects_wrong_login_before_repo_pr_release_and_token_ops() {
    let dir = TempDir::new().unwrap();
    let log_file = dir.path().join("wrong-login.log");
    let script_path = dir.path().join("fake-gh-wrong");
    let script = format!(
        r#"#!/bin/sh
set -eu
LOG_FILE="{log}"
ARGS="$*"
printf '%s\n' "$ARGS" >> "$LOG_FILE"
case "$ARGS" in
  "api --method GET user"|"api user")
    printf '{{"login":"wrong-human"}}\n'
    ;;
  "auth token")
    printf 'gho_wrong_user_token\n'
    ;;
  *)
    printf 'SHOULD_NEVER_MUTATE: %s\n' "$ARGS" >&2
    exit 99
    ;;
esac
"#,
        log = log_file.display()
    );
    fs::write(&script_path, script).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    let client = GhCliOperatorClient::new(&script_path, "mikeacjones");

    assert!(matches!(
        client.create_repository("mikeacjones", "new-repo", "--private"),
        Err(GhOperatorError::UnauthorizedIdentity { .. })
    ));
    assert!(matches!(
        client.open_or_find_pull_request(
            "mikeacjones",
            "demo",
            "main",
            "tsf/branch",
            "Title",
            "Body",
            true,
        ),
        Err(GhOperatorError::UnauthorizedIdentity { .. })
    ));
    assert!(matches!(
        client.ensure_release("mikeacjones", "demo", "v1.0.0", "Notes"),
        Err(GhOperatorError::UnauthorizedIdentity { .. })
    ));
    assert!(matches!(
        client.create_pull_request_url(
            "mikeacjones",
            "demo",
            "main",
            "tsf/branch",
            "Title",
            "Body",
        ),
        Err(GhOperatorError::UnauthorizedIdentity { .. })
    ));
    assert!(matches!(
        client.operator_auth_token(),
        Err(GhOperatorError::UnauthorizedIdentity { .. })
    ));

    let logged = fs::read_to_string(&log_file).unwrap();
    assert!(!logged.contains("repo create"), "must not run repo create: {logged}");
    assert!(!logged.contains("pr create"), "must not run pr create: {logged}");
    assert!(!logged.contains("pr list"), "must not run pr list: {logged}");
    assert!(!logged.contains("release create"), "must not run release create: {logged}");
    assert!(!logged.contains("release view"), "must not run release view: {logged}");
}

#[test]
fn r2_p1_1_operator_client_never_caches_identity_across_consecutive_mutations() {
    let dir = TempDir::new().unwrap();
    let login_file = dir.path().join("active_login.txt");
    let log_file = dir.path().join("switch.log");
    fs::write(&login_file, "mikeacjones\n").unwrap();

    let script_path = dir.path().join("switchable-gh");
    let script = format!(
        r#"#!/bin/sh
set -eu
LOGIN="$(tr -d '\r\n' < "{login_file}")"
ARGS="$*"
BODY=""
case "$ARGS" in
  *"--input -"*)
    BODY="$(cat)"
    ;;
esac
printf '%s | %s\n' "$ARGS" "$BODY" >> "{log_file}"
case "$ARGS" in
  "api --method GET user"|"api user")
    printf '{{"login":"%s"}}\n' "$LOGIN"
    ;;
  "api --method POST repos/mikeacjones/demo/issues/44/comments --input -")
    printf '{{"id":99001,"html_url":"https://github.com/mikeacjones/demo/issues/44#issuecomment-99001","user":{{"login":"%s"}}}}\n' "$LOGIN"
    ;;
  *)
    printf 'unexpected gh invocation: %s\n' "$ARGS" >&2
    exit 1
    ;;
esac
"#,
        login_file = login_file.display(),
        log_file = log_file.display(),
    );
    fs::write(&script_path, script).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    let client = GhCliOperatorClient::new(&script_path, "mikeacjones");

    // 1. First mutation succeeds when active gh session is `mikeacjones`.
    let receipt = client
        .post_issue_comment("mikeacjones", "demo", 44, "first comment")
        .expect("first mutation succeeds as mikeacjones");
    assert_eq!(receipt.author, "mikeacjones");

    // 2. Switch active `gh` account between calls on the SAME client instance.
    fs::write(&login_file, "wrong-account\n").unwrap();

    let err = client
        .post_issue_comment("mikeacjones", "demo", 44, "second comment must fail")
        .expect_err("second mutation MUST fail closed after gh account switch");
    assert!(
        matches!(err, GhOperatorError::UnauthorizedIdentity { .. }),
        "expected UnauthorizedIdentity after account switch, got: {err:?}"
    );

    let logged = fs::read_to_string(&log_file).unwrap();
    let comment_posts = logged
        .lines()
        .filter(|l| l.contains("POST repos/mikeacjones/demo/issues/44/comments"))
        .count();
    assert_eq!(
        comment_posts, 1,
        "second POST must never execute after identity switched: {logged}"
    );

    // 3. Empty/whitespace expected login must also fail closed.
    let empty_client = GhCliOperatorClient::new(&script_path, "   ");
    assert!(matches!(
        empty_client.verify_operator_identity(),
        Err(GhOperatorError::UnauthorizedIdentity { .. })
    ));
}

#[test]
fn r3_p2_1_compound_operator_methods_reverify_identity_before_each_mutating_subprocess() {
    let dir = TempDir::new().unwrap();
    let login_file = dir.path().join("active_login.txt");
    let log_file = dir.path().join("compound.log");

    let script_path = dir.path().join("flip-mid-op-gh");
    let script = format!(
        r#"#!/bin/sh
set -eu
LOGIN="$(tr -d '\r\n' < "{login_file}")"
ARGS="$*"
printf '%s\n' "$ARGS" >> "{log_file}"
case "$ARGS" in
  "api --method GET user"|"api user")
    printf '{{"login":"%s"}}\n' "$LOGIN"
    ;;
  "pr list --repo mikeacjones/demo"*)
    # Flip active gh login AFTER read-only `pr list` BEFORE `pr create`!
    printf 'wrong-account\n' > "{login_file}"
    printf '[]\n'
    ;;
  "release view v1.2.3 --repo mikeacjones/demo"*)
    # Flip active gh login AFTER read-only `release view` BEFORE `release create`!
    printf 'wrong-account\n' > "{login_file}"
    exit 1
    ;;
  "api --method POST repos/mikeacjones/demo/issues/77/labels --input -")
    cat >/dev/null
    # Flip active gh login AFTER first POST BEFORE second DELETE!
    printf 'wrong-account\n' > "{login_file}"
    printf '[{{"name":"tsf:ready"}}]\n'
    ;;
  *)
    printf 'FORBIDDEN_MUTATION: %s\n' "$ARGS" >&2
    exit 99
    ;;
esac
"#,
        login_file = login_file.display(),
        log_file = log_file.display(),
    );
    fs::write(&script_path, script).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    let client = GhCliOperatorClient::new(&script_path, "mikeacjones");

    // 1. `open_or_find_pull_request`: login flips after `pr list` -> MUST NOT spawn `pr create`.
    fs::write(&login_file, "mikeacjones\n").unwrap();
    let pr_err = client
        .open_or_find_pull_request(
            "mikeacjones",
            "demo",
            "main",
            "tsf/feature",
            "Title",
            "Body",
            true,
        )
        .expect_err("pr create must fail closed when gh account switched after pr list");
    assert!(matches!(pr_err, GhOperatorError::UnauthorizedIdentity { .. }));

    // 2. `ensure_release`: login flips after `release view` -> MUST NOT spawn `release create`.
    fs::write(&login_file, "mikeacjones\n").unwrap();
    let rel_err = client
        .ensure_release("mikeacjones", "demo", "v1.2.3", "notes")
        .expect_err("release create must fail closed when gh account switched after release view");
    assert!(matches!(rel_err, GhOperatorError::UnauthorizedIdentity { .. }));

    // 3. `promote_intake_to_ready`: login flips after POST labels -> MUST NOT spawn DELETE label.
    fs::write(&login_file, "mikeacjones\n").unwrap();
    let promo_err = client
        .promote_intake_to_ready("mikeacjones", "demo", 77)
        .expect_err("DELETE label must fail closed when gh account switched after POST labels");
    assert!(matches!(promo_err, GhOperatorError::UnauthorizedIdentity { .. }));

    let logged = fs::read_to_string(&log_file).unwrap();
    assert!(!logged.contains("pr create"), "pr create must never execute: {logged}");
    assert!(!logged.contains("release create"), "release create must never execute: {logged}");
    assert!(
        !logged.contains("DELETE repos/mikeacjones/demo/issues/77/labels/tsf%3Aintake"),
        "DELETE intake label must never execute after identity switch: {logged}"
    );
}
