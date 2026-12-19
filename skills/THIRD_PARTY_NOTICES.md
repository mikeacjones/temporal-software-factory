# Third-Party Notices — TSF Embedded Engineering Skills Pack

The Temporal Software Factory compile-time embedded **Engineering Skills Pack** (`v1.0.0`, 22 skills) includes 17 vendored skills from `mattpocock/skills` (`MIT` license) alongside 5 TSF-native skills (`pr`, `tsf-host-onboarding`, `tsf-repo-onboarding`, `tsf-pipeline-authoring`, `tsf-troubleshooting`).

## `mattpocock/skills` (MIT License)

- **Upstream Repository**: `https://github.com/mattpocock/skills`
- **Vendored Revision**: `3e16bfa`
- **Copyright**: `Copyright (c) 2026 Matt Pocock`
- **License Text**: [LICENSES/MIT-mattpocock-skills.txt](LICENSES/MIT-mattpocock-skills.txt)

### Included Vendored Skills (17)

- **Tier 1 (`skills/runner-core/`)**:
  - `tdd`
  - `codebase-design`
  - `domain-modeling`
  - `diagnosing-bugs` *(omits `scripts/hitl-loop.template.sh` to remain pure Markdown)*
  - `code-review` *(patched to reference repository `AGENTS.md` / `docs/agents/` instead of `/setup-matt-pocock-skills`)*
  - `grilling`
  - `research`
- **Tier 2 (`skills/interactive-engineering/`)**:
  - `prototype`
  - `writing-for-agents`
  - `wizard` *(`template.sh` audited as non-executable reference template only)*
  - `wayfinder` *(patched to reference `AGENTS.md` / `docs/agents/`)*
  - `to-spec` *(patched to reference `AGENTS.md` / `docs/agents/`)*
  - `to-tickets` *(patched to reference `AGENTS.md` / `docs/agents/`)*
  - `retro`
  - `grill-me`
  - `improve-codebase-architecture`
  - `triage` *(patched to reference `AGENTS.md` / `docs/agents/`)*
