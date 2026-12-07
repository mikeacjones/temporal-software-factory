# Build the Orchestrator with the Go Temporal SDK

We will build the **Orchestrator** in Go using `go.temporal.io/sdk` (v1.52.0+, single Go module and single compiled `tsf` binary) rather than Rust, Java, or .NET. Go is the only non-Python, non-TypeScript native-binary Temporal SDK with full late-2026 GA parity across every primitive the factory depends on—specifically pure-Go in-process time-skipping workflow tests (`testsuite.TestWorkflowEnvironment`), an official static determinism analyzer (`go tool workflowcheck ./...`), per-workflow `VersioningBehavior`, GA Nexus and OpenTelemetry support, and 1–3 second incremental `arm64` macOS rebuilds with low idle RSS.

## Considered Options

- **Rust (`temporalio-sdk` v1.3.0)**: Officially GA since September 2026 with strong algebraic types for state machines, but as of December 2026 still lacks a time-skipping workflow test environment (`temporalio/sdk-rust#1732`), per-workflow `VersioningBehavior` wiring on workflow completions, a static determinism analyzer, and GA Nexus/OTel support.
- **Java (`sdk-java` v1.41.1) and .NET (`sdk-dotnet` 1.22.0)**: Full GA parity, but heavier local Mac Studio footprints (JVM memory overhead or brittle GraalVM reflection/proxy metadata for Java; no NativeAOT/trimming and a native Rust C-bridge `.dylib` plus non-thread-safe subprocess time-skipping tests for .NET).

## Consequences

- Pure policy logic (`internal/policy`) is isolated from Temporal and I/O via CI-enforced Go package import rules, while `internal/workflows` is gated by `go tool workflowcheck ./...`, `testsuite.TestWorkflowEnvironment`, and `WorkflowReplayer`.
- Temporal Cloud portability requires zero code changes via `go.temporal.io/sdk/contrib/envconfig`.
- Keeping `tsf` strictly out of macOS TCC-gated GUI APIs avoids CDHash permission churn on local ad-hoc rebuilds (with an optional local-cert `codesign` hook if ever needed).
