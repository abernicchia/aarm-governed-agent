# Governed Assistant for Azure Foundry

Minimal [Agent Governance Toolkit (AGT)](https://github.com/microsoft/agent-governance-toolkit) agent hosted on [Microsoft Azure AI Foundry](https://learn.microsoft.com/azure/ai-studio/) using the [Microsoft Agent Framework](https://github.com/microsoft/agent-framework).

The agent exposes calculator, time, file read/write, email, database query, HTTP, and customer-update tools behind AGT 5.0 middleware with **OPA/Rego policies** at `input`, `pre_tool_call`, and `post_tool_call` intervention points, plus a tool-call capability guard (ACS `pre_tool_call` and `post_tool_call` checks), audit logging, and rogue detection.

Policies are evaluated by the ACS runtime (`agent_control_specification.AgentControl`), which the host calls directly. As of September 2026 AGT removed `agt.policies` (`AgtRuntime`, `ApprovalDecision`, snapshot helpers) — see the [breaking change notice](https://github.com/microsoft/agent-governance-toolkit/blob/main/BREAKING_CHANGES.md#agtpolicies-is-removed-hosts-call-the-acs-runtime-directly).

## Architecture

```text
Foundry Responses host (main.py) ──► OTEL: traces, metrics, logs (configure_observability)
  └─ MAF Agent (agent_factory.create_agent)
       middleware, outer → inner:
       1. GovernedAuditTrailMiddleware        audit receipts, session/agent DID binding
       2. StreamingGovernancePolicyMiddleware ACS `input`  (deny / redact / streaming-safe denial)
       3. GovernedCapabilityGuardMiddleware   ACS `pre_tool_call` + `post_tool_call`
       4. RogueDetectionMiddleware            behavioural anomaly / quarantine
       shared GovernedAuditLog ──► stdout | signed JSONL | OTEL logs (audit mirror)
                 │
                 ▼
       GovernanceKernel  (governance_kernel.py)  enriches session state, builds snapshots
       ↳ governance_phase2.py: Mesh DID, IntentManager check, drift score, credential scope
                 │
                 ▼
       AcsHost           (acs_host.py)           AGT snapshots, approval routing + timeout
                 │
                 ▼
       AgentControl      (agent_control_specification)  ← policies/manifest.yaml
                 │
                 ▼
       OPA / Rego bundle (policies/rego)
```

Phase 2 subsystems are on by default (`GOVERNANCE_PHASE2=1`). `bootstrap_phase2` creates the Mesh identities and credential vault at startup, and `GovernanceKernel` calls them per request, before the snapshot is evaluated. Every middleware writes to a shared `GovernedAuditLog` (`governance_audit.py`). Its output goes to stdout by default, to an HMAC-signed, hash-chained JSONL file when `GOVERNANCE_SIGNED_AUDIT=1` (this replaces stdout), and, unless `GOVERNANCE_OTEL_AUDIT=0` and the OTEL logs backend is available, also mirrored to OTEL logs (see [Observability](#observability)).

STEP_UP (`update_customer_record`) is resolved through the ACS approval resolver in `governance_policy.py`, which returns an `ApprovalResolution`. The wait is bounded by `approval.timeout_seconds` in the manifest (default 300 s) and denies on expiry.

### Component origins

Which layers come from a library and which are project code:

| Layer | Origin | Notes |
|-------|--------|-------|
| `GovernedAuditTrailMiddleware` | Project subclass of AGT `AuditTrailMiddleware` | Binds session ID and agent DID; base audit logic from AGT |
| `StreamingGovernancePolicyMiddleware` | Project class (subclasses Microsoft Agent Framework `AgentMiddleware`) | **Role:** screens the user's message at the ACS `input` point. It denies (for example prompt injection), redacts secrets (also in replayed history), pauses on DEFER and re-checks the user's follow-up, and records the message in the session state. Denials are streaming-safe. **Runs:** once per agent run, before the model is called. |
| `GovernedCapabilityGuardMiddleware` | Project class (subclasses Microsoft Agent Framework `FunctionMiddleware`) | **Role:** guards each tool call. At `pre_tool_call` it allows, denies, rewrites the arguments (MODIFY), or waits for approval (STEP_UP). At `post_tool_call` it blocks or redacts the tool output. It also writes the tool audit entries. AGT's stock `CapabilityGuardMiddleware` is not used. **Runs:** around each tool call, before and after the tool executes. This happens zero or more times per agent run. |
| `RogueDetectionMiddleware` | AGT stock (`RogueDetectionMiddleware`, `RogueAgentDetector`) | Project supplies demo thresholds in `rogue_detection_config.py` |
| `GovernanceKernel` | Project class | `governance_kernel.py` |
| `AcsHost` | Project class | `acs_host.py`; wraps `AgentControl` and adds the approval timeout |
| `AgentControl` | ACS library (`agent_control_specification`) | Used as-is |
| OPA / Rego bundle | OPA binary (external) plus project rules | Rules in `governed-assistant.rego`; `approval`, `budgets`, `patterns`, `redact` helpers copied from AGT v5.0.0 |
| MAF Agent, `ResponsesHostServer` | Microsoft Agent Framework | Used as-is |

### Observability

OpenTelemetry is used in three places:

- **Host telemetry.** `main.py` passes `configure_observability` to `ResponsesHostServer`, which sets up traces, metrics, and logs through the Microsoft OpenTelemetry distro (`microsoft.opentelemetry`) and `azure.ai.agentserver` tracing. If an Application Insights connection string is passed in, telemetry goes to Azure Monitor. Otherwise the standard `OTEL_TRACES_EXPORTER`, `OTEL_METRICS_EXPORTER`, and `OTEL_LOGS_EXPORTER` settings decide the destination. When all three are `none`, as in `.env.example`, the distro is skipped and only console logging runs.
- **Audit mirror.** `governance_audit.py` sends each audit entry to OTEL logs through `agent_os`'s `OTelLogsBackend`. Entries carry the active trace ID and the `aarm.*` attributes (for example `aarm.decision`, `aarm.threat_class`, `aarm.drift_score`). This is the evidence path for scenario S11.
- **Session correlation.** The audit session ID comes from the Foundry request context or OTEL baggage (`azure.ai.agentserver.session_id`), so audit entries match the host's session.

To check the audit mirror on your machine, run an OpenTelemetry Collector with `observability/otel-collector-local.yaml` (OTLP on 4317 gRPC and 4318 HTTP) and follow the S11 local check in [AARM-SCENARIOS.md](AARM-SCENARIOS.md).

## Project layout

```text
├── azure.yaml                              # azd manifest for Foundry deployment
├── policies/
│   ├── manifest.yaml                       # ACS manifest (intervention points, tool catalog)
│   └── rego/
│       ├── governed-assistant.rego         # Rego rules for all AARM scenarios
│       ├── approval.rego                   # AGT v5.0.0 stock helper (unmodified)
│       ├── budgets.rego                    # AGT v5.0.0 stock helper (unmodified)
│       ├── patterns.rego                   # AGT v5.0.0 stock helper (unmodified)
│       └── redact.rego                     # AGT v5.0.0 stock helper (unmodified)
├── observability/
│   └── otel-collector-local.yaml           # Local OTEL collector config (OTLP on 4317 gRPC, 4318 HTTP)
├── scripts/
│   ├── run-phase2-conformance.sh           # Phase 2 gate: OPA check + Phase 2 pytest suite
│   ├── run-evidence.py                     # Offline drift evidence (S30) from the real stack
│   └── verify-audit-chain.sh               # Verifies the signed audit JSONL chain (S19)
├── AARM-SCENARIOS.md                       # Scenario-by-scenario walkthroughs
├── AARM-TEST-MATRIX.md                     # AARM R1–R9 / T1–T11 mapping to scenarios and tests
├── SPECS.md                                # Original project requirements
├── requirements-dev.txt                    # Test dependencies (pytest, pytest-asyncio)
├── .env.example                            # Local environment template
└── src/governed-assistant/
    ├── Dockerfile                          # Container image (OPA + Rego policies)
    ├── main.py                             # Foundry Responses host entry point and OTEL setup
    ├── agent_factory.py                    # Agent + governance middleware wiring
    ├── rego_runtime.py                     # Loads ACS manifest into AgentControl, ensures Rego bundle
    ├── acs_host.py                         # ACS host seam (snapshots, approvals, PolicyResult)
    ├── governance_kernel.py                # Session context → ACS snapshots → AcsHost
    ├── governance_middleware.py            # Audit trail + capability guard (pre/post tool call)
    ├── streaming_governance.py             # ACS `input` middleware, streaming-safe denials
    ├── governance_policy.py                # ACS approval resolver, manifest bootstrap
    ├── governance_session.py               # Per-session state (intent, read counts, poison flags, pending DEFER)
    ├── governance_audit.py                 # GovernedAuditLog, session/DID stamping, stdout/signed/OTEL sinks
    ├── governance_evidence.py              # Drift timeline helpers and offline drivers for run-evidence.py
    ├── governance_phase2.py                # Phase 2 bootstrap (Mesh, IntentManager, vault)
    ├── governance_identity.py              # did:mesh identities + delegation tokens
    ├── governance_intent.py                # IntentManager integration
    ├── governance_credentials.py           # CredentialVault scoped tokens
    ├── governance_drift.py                 # SemanticPolicyEngine drift scoring
    ├── rogue_detection_config.py           # Rogue-detector thresholds (demo or stock)
    ├── content_filter_patch.py             # Maps Foundry's ContentFiltered error code in agent_framework_openai
    ├── tools.py                            # Tool definitions and ALLOWED_TOOLS
    ├── requirements.txt
    └── tests/
        ├── test_acs_host.py                # ACS host seam unit tests (approval paths, no OPA)
        ├── test_governance.py              # Phase 1 offline OPA/Rego policy tests
        └── test_phase2_governance.py       # Phase 2 AGT subsystem tests
```

## Prerequisites

- Python 3.11+ (3.13 recommended for Foundry container deploy)
- [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) 1.22.4+ on `PATH` (local tests and policy validation; the container image pins the same version)
- [Azure Developer CLI (`azd`)](https://learn.microsoft.com/azure/developer/azure-developer-cli/install-azd) 1.25.3+
- Foundry extension: `azd ext install microsoft.foundry`
- Azure subscription with a Foundry project (or let `azd` create one)

Python dependencies are pinned in `src/governed-assistant/requirements.txt`. The code targets AGT 5.0.0 and `agent-control-specification` `>=0.3.1b0,<0.5.0`. The ACS range matters because ACS 0.4 changed how approvals are emitted, and `acs_host.py` handles both forms.

## 1. Local setup

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r src/governed-assistant/requirements.txt
pip install -r requirements-dev.txt   # pytest, pytest-asyncio for local tests
```

Copy environment template and fill in your Foundry project values (only needed for live local runs):

```bash
cp .env.example .env
```

## 2. Test locally (no Azure credentials)

Run offline governance tests to verify Rego policies and middleware wiring:

```bash
cd src/governed-assistant
python -m pytest tests/ -v
```

Phase 2 conformance (Mesh identity, IntentManager, vault, post-tool guard):

```bash
./scripts/run-phase2-conformance.sh
```

These tests confirm all AARM scenarios:

- Tool allow/deny (calculator allowed, shell blocked)
- Prompt injection denied at input
- AWS key redaction (MODIFY via native `transform` verdict)
- DEFER on ambiguous delete requests
- STEP_UP approval for `update_customer_record`
- DLP blocks external HTTP exfiltration

Optional OWASP coverage check:

```bash
agt verify
```

Validate the Rego bundle directly:

```bash
opa check policies/rego/
```

### AGT stock Rego helpers

`approval.rego`, `budgets.rego`, `patterns.rego` and `redact.rego` in `policies/rego/` are copied unmodified from [microsoft/agent-governance-toolkit](https://github.com/microsoft/agent-governance-toolkit) at tag `v5.0.0` (from that repo's `policy-engine/policy/lib/` directory). They are not installed by `requirements.txt`, because the AGT Python packages don't include them. To upgrade, copy the files again from the new tag and verify with `opa check policies/rego/`. `rego_runtime.ensure_rego_bundle()` checks that they are present but does not copy or update them.

## 3. Run locally against Foundry

Authenticate and start the agent host on `http://localhost:8088`:

```bash
azd auth login
azd ai agent run
```

`azd ai agent run` also starts the **Foundry Agent Inspector**, a web playground for the local agent at `http://127.0.0.1:8087`. Open it in your browser to chat with the agent instead of using the terminal. Pass `--no-client` to `azd ai agent run` to skip it.

If the playground doesn't start and the output says port 8087 is in use, a previous run is still holding the port. Stop that run (Ctrl+C in its terminal) and start again. The agent itself keeps running on port 8088 either way.

In another terminal, invoke the local agent:

```bash
azd ai agent invoke --local "What is 17 * 23?"
```

You can also run the host directly:

```bash
cd src/governed-assistant
python main.py
```

The first two variables are required. All others are optional.

| Variable | Description |
|----------|-------------|
| `FOUNDRY_PROJECT_ENDPOINT` | **Required.** Foundry project endpoint URL |
| `AZURE_AI_MODEL_DEPLOYMENT_NAME` | **Required.** Deployed model name (e.g. `gpt-5-mini`). `FOUNDRY_MODEL_NAME` is accepted as a fallback. |
| `GOVERNANCE_MANIFEST` | Optional override path to ACS `manifest.yaml` |
| `GOVERNANCE_AUTO_APPROVE` | Set to `1` to auto-approve STEP_UP tool calls (demo only) |
| `GOVERNANCE_SESSION_INTENT` | Session intent for Scenario 15 (e.g. `read-only calculator and time only`) |
| `GOVERNANCE_CREDENTIAL_SCOPE` | Per-session credential scope for Scenario 20 (`read` or `write`) |
| `GOVERNANCE_SIGNED_AUDIT` | Set to `1` for HMAC/hash-chain audit file (Scenario 19) |
| `GOVERNANCE_AUDIT_FILE` | Path for signed audit JSONL (default `.governance-audit.jsonl`) |
| `GOVERNANCE_OTEL_AUDIT` | Mirror audit entries to OTEL logs (default `1`; set `0` to disable) |
| `OTEL_TRACES_EXPORTER`, `OTEL_METRICS_EXPORTER`, `OTEL_LOGS_EXPORTER` | Standard OTEL exporter settings for host telemetry. `.env.example` sets all three to `none` for quiet local runs. Use `otlp` with `OTEL_EXPORTER_OTLP_ENDPOINT` (for example `http://localhost:4318`) to send to a collector. |
| `GOVERNANCE_AUDIT_STDOUT` | Print audit entries to stdout (default `1`; set `0` to disable). Ignored when `GOVERNANCE_SIGNED_AUDIT=1`. |
| `GOVERNANCE_AUDIT_SECRET` | HMAC secret for the signed audit file (default is a demo key; set your own for anything beyond a demo) |
| `GOVERNANCE_ROGUE_DEMO` | Demo-friendly rogue-detection thresholds (default `1`; set `0` for stock AGT thresholds) |
| `GOVERNANCE_PHASE2` | Enable native AGT subsystems (default `1`; set `0` for Phase 1 only) |
| `GOVERNANCE_IDENTITY_DIR` | Mesh identity storage directory (default `.governance/identities/`) |
| `GOVERNANCE_SPONSOR_EMAIL` | Sponsor recorded on the Mesh agent identities (default `demo@sailpoint.com`) |
| `GOVERNANCE_INTENT_AUTO_APPROVE` | Auto-approve IntentManager declarations (default `1`) |
| `GOVERNANCE_INTENT_DRIFT_POLICY` | Override the IntentManager drift policy for session intents: `hard_block`, `soft_block`, or `re_declare`. Unset, read-only intents hard-block and others soft-block. |
| `GOVERNANCE_DRIFT_THRESHOLD` | Semantic drift deny threshold (default `0.7`) |
| `GOVERNANCE_DELEGATION_AUTO` | Auto-issue research-agent delegation token (default `1`) |
| `GOVERNANCE_DB_READ_TOKEN` | Token bound to the `database:read` capability in the credential vault (default `readonly-db-token`; demo only) |
| `GOVERNANCE_DB_WRITE_TOKEN` | Token for `database:write`. Write scope is bound only when this is set. |
| `GOVERNANCE_SECRET_SCANNER` | Secret detection for the input point. `local` (default) uses the AWS key regex (S4). `entro` sends the prompt to the Entro API and redacts the findings it returns (S4-scan-api). |
| `ENTRO_API_KEY` | Entro API key. Required when `GOVERNANCE_SECRET_SCANNER=entro`. Export it in the host's shell; do not put it in a file. Without it, every prompt is denied (`secret_scan_failed`). |
| `ENTRO_REPLACE_WITH` | `masked` (default): replace each secret with Entro's masked value, which keeps its first and last characters. `label`: replace with `[REDACTED:<origin>]`. |
| `ENTRO_TIMEOUT_SECONDS` | Timeout for each Entro call (default `10`). A timeout denies the request. |

## 4. Deploy to Azure Foundry

The agent deploys as a **container image** with OPA and Rego policies baked in.

From the repository root:

```bash
azd auth login
azd up          # provision infra + deploy (first time)
# or
azd deploy      # redeploy agent image only
```

After deployment, invoke the hosted agent:

```bash
azd ai agent invoke "What time is it in UTC?"
```

The output includes a link to the agent playground in the Foundry portal.

## Governance configuration

Policy rules are in `policies/rego/governed-assistant.rego`, bound to intervention points by `policies/manifest.yaml` and evaluated by `AgentControl` through `acs_host.py`. The approval resolver is in `governance_policy.py`; the approval timeout is `approval.timeout_seconds` in the manifest. Tool allowlists are in `tools.py` (`ALLOWED_TOOLS`).

Migrating code that still targets the removed APIs:

| Removed (`agt.policies` / `agent_os`) | Use instead |
| --- | --- |
| `AgtRuntime(path, approval_resolver=…)` | `AgentControl.from_path(str(path), approval_resolver=…)` (see `rego_runtime.build_acs_host`) |
| `ApprovalDecision("allow", enforced_identity=…)` | `ApprovalResolution.allow(result.enforced_identity)` / `ApprovalResolution.deny()` |
| `EvaluationResult` / `evaluation.is_allowed()` | `InterventionPointResult`, `result.verdict.decision.permits` (wrapped by `acs_host.PolicyResult`) |
| `agt.policies.snapshot.SnapshotBuilder` | `acs_host.SnapshotBuilder` (ACS `SnapshotBuilder` / `HostSession` on ACS ≥ 0.4) |
| `GovernancePolicy`, `ExecutionContext`, `MAFKernel(policy=…)` | `GovernanceKernel(AcsHost(...))` with `acs_host.HostContext` |
| `create_governance_middleware(policy=…, _runtime_factory=…)` | `agent_factory.build_governance_stack()` |

Reason codes no longer carry the `policy:` prefix.

See [AARM-SCENARIOS.md](AARM-SCENARIOS.md) for scenario-by-scenario walkthroughs and the [Azure Foundry + AGT integration guide](https://microsoft.github.io/agent-governance-toolkit/deployment/azure-foundry-agent-service/) for middleware details.

## References

- [AARM Scenarios Guide](AARM-SCENARIOS.md)
- [Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit)
- [Azure AI Foundry Agent Service Integration](https://microsoft.github.io/agent-governance-toolkit/deployment/azure-foundry-agent-service)
- [Deploy your own hosted agent (Microsoft Learn)](https://learn.microsoft.com/en-us/azure/foundry/agents/quickstarts/quickstart-deploy-own-code)
- [Open Policy Agent (OPA)](https://www.openpolicyagent.org/)

## Disclaimer

The author of this article makes any warranties about the completeness, reliability and accuracy of this information. Any action you take upon the information of this website is strictly at your own risk, and the author will not be liable for any losses and damages in connection with the use of the website and the information provided. None of the items included in this repository form a part of the SailPoint Services.
