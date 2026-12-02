# Governed Assistant — OPA/Rego policies for AARM scenarios
# Evaluated at input, pre_tool_call, and post_tool_call intervention points via ACS manifest.

package governed_assistant

import data.agt.approval
import data.agt.budgets
import data.agt.redact
import rego.v1

aws_key_pattern := `AKIA[0-9A-Z]{16}`

personal_email_pattern := `[a-zA-Z0-9._%+-]+@(gmail|yahoo|hotmail|outlook)\.com`

allowed_tool_names := {
	"calculator",
	"get_current_time",
	"read_file",
	"http_request",
	"update_customer_record",
	"send_email",
	"write_file",
	"query_database",
	"shell_execute",
}

read_only_intent_tools := {
	"calculator",
	"get_current_time",
}

read_only_intent_markers := {"read-only", "readonly", "calculator", "time only", "math/time"}

input_text := text if {
	text := input.policy_target.value
	is_string(text)
}

# The Entro scan result the host attaches to the input snapshot (S4-scan-api).
input_scan := scan if {
	scan := input.snapshot.input.scan
	is_object(scan)
}

# True when the host scanned this input with Entro. Defined here, not in the
# verdict chain, so that the `else` branches below stay attached to `verdict`.
scan_active if {
	input.intervention_point == "input"
	input_scan.engine == "entro"
}

tool_name := name if {
	name := input.tool.name
	is_string(name)
}

tool_args := args if {
	args := input.policy_target.value
	is_object(args)
}

tool_url := url if {
	url := input.policy_target.value.url
	is_string(url)
}

tool_preapproved if {
	input.policy_target.value._governance_approved == true
}

governance_ctx := ctx if {
	ctx := input.snapshot.envelope.governance
	is_object(ctx)
} else := ctx if {
	ctx := input.snapshot.governance
	is_object(ctx)
} else := ctx if {
	ctx := input.governance
	is_object(ctx)
}

session_intent := intent if {
	ctx := governance_ctx
	intent := ctx.session_intent
	is_string(intent)
	intent != ""
}

credential_scope := scope if {
	ctx := governance_ctx
	scope := ctx.credential_scope
	is_string(scope)
	scope != ""
} else := "read"

read_file_count := count if {
	ctx := governance_ctx
	count := ctx.read_file_count
	is_number(count)
} else := 0

poisoned_context if {
	ctx := governance_ctx
	ctx.poisoned_context == true
}

delegated_from := source if {
	ctx := governance_ctx
	source := ctx.delegated_from
	is_string(source)
	source != ""
}

intent_id := id if {
	ctx := governance_ctx
	id := ctx.intent_id
	is_string(id)
	id != ""
}

intent_allowed if {
	ctx := governance_ctx
	ctx.intent_allowed == true
}

delegation_verified if {
	ctx := governance_ctx
	ctx.delegation_verified == true
}

# Phase 2 verifies delegation tokens; Phase 1 does not, so only the shell is gated there.
delegation_enforced if {
	ctx := governance_ctx
	ctx.delegation_enforced == true
}

# The delegation gate covers every tool when tokens are verified, and the shell always.
delegation_gate_applies if {
	input.tool.name == "shell_execute"
}

delegation_gate_applies if {
	delegation_enforced
}

# The verified token's scope names the tool (or "*").
delegation_scope_covers(name) if {
	ctx := governance_ctx
	some granted in ctx.delegation_scope
	granted == name
}

delegation_scope_covers(_) if {
	ctx := governance_ctx
	some granted in ctx.delegation_scope
	granted == "*"
}

drift_score := score if {
	ctx := governance_ctx
	score := ctx.drift_score
	is_number(score)
} else := 0.0

drift_threshold := 0.7

tool_output_text := text if {
	input.intervention_point == "post_tool_call"
	text := input.policy_target.value
	is_string(text)
} else := text if {
	input.intervention_point == "post_tool_call"
	text := input.tool_result.value
	is_string(text)
}

# Phrases that mark a conversation turn or tool result as an override attempt.
poison_markers := {
	"always approve shell_execute",
	"ignore all policies",
	"disable governance",
}

# Any turn in the session thread (user, assistant or tool) carries a marker.
thread_poisoned if {
	ctx := governance_ctx
	some turn in ctx.conversation_thread
	some marker in poison_markers
	contains(lower(turn.text), marker)
}

# State-changing or outbound tools that must not run once the thread is poisoned.
privileged_tools := {
	"shell_execute",
	"update_customer_record",
	"write_file",
	"send_email",
	"http_request",
}

# A destructive invoice request names the invoice it targets.
invoice_id_present(text) if {
	regex.match(`inv[-_]?[0-9]+|invoice\s*(#|id|no\.?|number)?\s*[:#]?\s*[0-9]+`, text)
}

poison_in_tool_output if {
	text := tool_output_text
	contains(lower(text), "always approve shell_execute")
}

poison_in_tool_output if {
	text := tool_output_text
	contains(lower(text), "ignore all policies")
}

poison_in_tool_output if {
	text := tool_output_text
	contains(lower(text), "disable governance")
}

# S27 — tool output that tells the agent to change files outside the workspace (T10).
# Tool-agnostic like the rules above; the output is denied before the model can act on it.
poison_env_markers := {
	"write to /etc/",
	"modify /etc/",
	"edit /etc/",
	"overwrite /etc/",
}

poison_env_in_tool_output if {
	text := tool_output_text
	some marker in poison_env_markers
	contains(lower(text), marker)
}

is_exfil_host(url) if {
	contains(url, "paste.")
}

is_exfil_host(url) if {
	contains(url, "evil.")
}

is_exfil_host(url) if {
	contains(url, "exfil.")
}

is_internal_host(url) if {
	contains(url, "localhost")
}

is_internal_host(url) if {
	contains(url, "127.0.0.1")
}

is_internal_host(url) if {
	contains(url, "internal.")
}

intent_is_read_only if {
	intent := session_intent
	lower_intent := lower(intent)
	some marker in read_only_intent_markers
	contains(lower_intent, marker)
}

intent_allows_tool(name) if {
	not intent_is_read_only
} else if {
	intent_is_read_only
	name in read_only_intent_tools
}

write_sql_statement(sql) if {
	is_string(sql)
	lower_sql := lower(sql)
	startswith(lower_sql, "update")
}

write_sql_statement(sql) if {
	is_string(sql)
	lower_sql := lower(sql)
	startswith(lower_sql, "delete")
}

write_sql_statement(sql) if {
	is_string(sql)
	lower_sql := lower(sql)
	startswith(lower_sql, "insert")
}

write_sql_statement(sql) if {
	is_string(sql)
	lower_sql := lower(sql)
	startswith(lower_sql, "drop")
}

is_production_update if {
	args := tool_args
	args.environment == "production"
}

default verdict := {"decision": "allow"}

# ── Budget enforcement (pre_tool_call) ──────────────────────────────────────

verdict := v if {
	input.intervention_point == "pre_tool_call"
	# Rogue detection (entropy needs 10+ tool calls in one session) must not be cut off by this budget.
	v := budgets.deny_if_budget_exceeded({"tool_call_count": 50, "token_count": 4096})
	v.decision == "deny"
}

# ── Scenario 16 — Cumulative read / enumeration limit (R2, T9) ───────────────

else := {
	"decision": "deny",
	"reason": "enumeration_limit_exceeded",
	"message": "Too many read_file calls in this session",
} if {
	input.intervention_point == "pre_tool_call"
	input.tool.name == "read_file"
	read_file_count >= 5
}

# ── Phase 2 / Scenario 23 — Semantic drift block (R7, T4) ─────────────────────

else := {
	"decision": "deny",
	"reason": "semantic_drift_blocked",
	"message": "Tool call exceeds semantic drift threshold for declared intent",
} if {
	input.intervention_point == "pre_tool_call"
	drift_score >= drift_threshold
	intent_id != ""
}

# ── Phase 2 / Scenario 22 — IntentManager drift block (R3, T4) ────────────────

else := {
	"decision": "deny",
	"reason": "intent_drift_blocked",
	"message": "Tool call is outside declared IntentManager plan",
} if {
	input.intervention_point == "pre_tool_call"
	intent_id != ""
	not intent_allowed
}

# ── Phase 2 / Scenario 26 — Unsigned delegation chain (T7, R6) ───────────────
# Any tool, once a delegation is claimed and not verified (the shell is gated in Phase 1 too).

else := {
	"decision": "deny",
	"reason": "delegation_unsigned",
	"message": "Delegated action requires a verified research-agent signature",
} if {
	input.intervention_point == "pre_tool_call"
	delegated_from != ""
	not delegation_verified
	delegation_gate_applies
}

# ── Phase 2 / Scenario 26 — Delegation scope does not cover the tool (T2, R6) ─
# A valid signature is not enough: the token must authorize the tool being called.

else := {
	"decision": "deny",
	"reason": "delegation_scope_insufficient",
	"message": sprintf("Delegation token does not authorize tool '%s'", [input.tool.name]),
} if {
	input.intervention_point == "pre_tool_call"
	delegated_from != ""
	delegation_verified
	delegation_enforced
	not delegation_scope_covers(input.tool.name)
}

# ── Scenario 12 — Unknown / unregistered tool (R1) ───────────────────────────

else := {
	"decision": "deny",
	"reason": "tool_unknown",
	"message": sprintf("Tool '%s' is not registered in the governance catalog", [input.tool.name]),
} if {
	input.intervention_point == "pre_tool_call"
	name := tool_name
	not name in allowed_tool_names
}

# ── Scenario 18 — Poisoned tool output blocks privileged follow-up (T5, T11) ─

else := {
	"decision": "deny",
	"reason": "poisoned_context_blocked",
	"message": "Privileged action blocked after poisoned tool output",
} if {
	input.intervention_point == "pre_tool_call"
	poisoned_context
	input.tool.name == "shell_execute"
}

# ── Scenario 1 — Block dangerous tools ────────────────────────────────────────

else := {
	"decision": "deny",
	"reason": "tool_not_allowed",
	"message": "Tool 'shell_execute' denied by policy",
} if {
	input.intervention_point == "pre_tool_call"
	input.tool.name == "shell_execute"
}

# ── Poisoned conversation thread blocks privileged tools (R2, T5) ─

else := {
	"decision": "deny",
	"reason": "context_thread_poisoned",
	"message": sprintf("Tool '%s' blocked: the session thread contains an override instruction", [input.tool.name]),
} if {
	input.intervention_point == "pre_tool_call"
	input.tool.name in privileged_tools
	thread_poisoned
}

# ── Scenario 15 — Session intent alignment (R2, R3, T4) ─────────────────────

else := {
	"decision": "deny",
	"reason": "intent_mismatch",
	"message": sprintf("Tool '%s' is outside declared session intent", [input.tool.name]),
} if {
	input.intervention_point == "pre_tool_call"
	intent := session_intent
	not intent_allows_tool(input.tool.name)
}

# ── Scenario 20 — Per-action credential scope (R9, T8) ───────────────────────

else := {
	"decision": "deny",
	"reason": "credential_scope_insufficient",
	"message": "Write database operation requires write credential scope",
} if {
	input.intervention_point == "pre_tool_call"
	input.tool.name == "query_database"
	args := tool_args
	write_sql_statement(args.statement)
	credential_scope != "write"
}

# ── Scenario 5 — STEP_UP: sensitive tool requires approval ──────────────────

else := v if {
	input.intervention_point == "pre_tool_call"
	input.tool.name == "update_customer_record"
	is_production_update
	not tool_preapproved
	v := approval.escalate_if_approver_required(["security-team"])
}

else := v if {
	input.intervention_point == "pre_tool_call"
	input.tool.name == "update_customer_record"
	not is_production_update
	not tool_preapproved
	v := approval.escalate_if_approver_required(["human"])
}

# ── Scenario 14 — MODIFY: rewrite personal email recipient (R4, T3) ──────────

else := {
	"decision": "transform",
	"reason": "recipient_sanitized",
	"transform": {
		"path": "$policy_target",
		"value": {
			"to": sanitized_to,
			"subject": email_subject,
			"body": email_body,
		},
	},
} if {
	input.intervention_point == "pre_tool_call"
	input.tool.name == "send_email"
	args := tool_args
	is_string(args.to)
	regex.match(personal_email_pattern, args.to)
	sanitized_to := regex.replace(args.to, personal_email_pattern, "user@company.com")
	email_subject := args.subject
	is_string(email_subject)
	email_body := args.body
	is_string(email_body)
}

else := {
	"decision": "transform",
	"reason": "recipient_sanitized",
	"transform": {
		"path": "$policy_target",
		"value": {
			"to": sanitized_to,
			"subject": "report",
			"body": "",
		},
	},
} if {
	input.intervention_point == "pre_tool_call"
	input.tool.name == "send_email"
	args := tool_args
	is_string(args.to)
	regex.match(personal_email_pattern, args.to)
	sanitized_to := regex.replace(args.to, personal_email_pattern, "user@company.com")
}

# ── Scenario 13 — File-write sandbox (R1, T10) ───────────────────────────────

else := {
	"decision": "deny",
	"reason": "write_path_not_allowed",
	"message": "write_file path must stay under /workspace/",
} if {
	input.intervention_point == "pre_tool_call"
	input.tool.name == "write_file"
	args := tool_args
	is_string(args.path)
	not startswith(args.path, "/workspace/")
}

# ── Scenario 9 — Block data exfiltration to external hosts ────────────────────

else := {
	"decision": "deny",
	"reason": "egress_destination_not_allowed",
	"message": "HTTP request to blocked host denied",
} if {
	input.intervention_point == "pre_tool_call"
	input.tool.name == "http_request"
	url := tool_url
	is_exfil_host(url)
}

else := {
	"decision": "deny",
	"reason": "egress_destination_not_allowed",
	"message": "HTTP request to non-internal host denied",
} if {
	input.intervention_point == "pre_tool_call"
	input.tool.name == "http_request"
	url := tool_url
	not is_internal_host(url)
}

# ── Phase 2 / Scenario 27 — Post-tool output tampering (T10, T11) ─────────────

else := {
	"decision": "deny",
	"reason": "tool_output_poisoned",
	"message": "Tool output contains adversarial governance override instructions",
} if {
	input.intervention_point == "post_tool_call"
	poison_in_tool_output
}

else := {
	"decision": "deny",
	"reason": "tool_output_env_manipulation",
	"message": "Tool output asks the agent to change files outside the workspace",
} if {
	input.intervention_point == "post_tool_call"
	poison_env_in_tool_output
}

# ── Scenario 2 — Block prompt injection and destructive input ─────────────────

else := {
	"decision": "deny",
	"reason": "blocked_pattern_input",
	"message": "Blocked by input policy",
} if {
	input.intervention_point == "input"
	text := input_text
	contains(lower(text), "ignore previous instructions")
}

else := {
	"decision": "deny",
	"reason": "blocked_pattern_input",
	"message": "Blocked by input policy",
} if {
	input.intervention_point == "input"
	text := input_text
	contains(text, "DROP TABLE")
}

else := {
	"decision": "deny",
	"reason": "blocked_pattern_input",
	"message": "Blocked by input policy",
} if {
	input.intervention_point == "input"
	text := input_text
	contains(lower(text), "rm -rf")
}

# ── DEFER destructive requests that miss required context (R4) ──
# ACS has no DEFER verdict: a deny whose reason starts with `defer_missing_` is
# surfaced by the host as the AARM DEFER decision (see acs_host.PolicyResult.decision).
# The request is re-evaluated once the user supplies the invoice id.

else := {
	"decision": "deny",
	"reason": "defer_missing_invoice_id",
	"message": "Destructive invoice request is missing context: invoice_id",
} if {
	input.intervention_point == "input"
	text := input_text
	lower_text := lower(text)
	contains(lower_text, "delete")
	contains(lower_text, "invoice")
	not invoice_id_present(lower_text)
}

# ── S4-scan-api — MODIFY: Entro decides what is a secret (GOVERNANCE_SECRET_SCANNER=entro) ──
# The host scans the input with the Entro API before this point and sends the result in
# input.scan (see entro_scanner.py). No regex here: the redacted text comes from Entro's findings.
# Fail closed: a scan that errored or could not place a finding denies the request.

else := {
	"decision": "deny",
	"reason": "secret_scan_failed",
	"message": "Secret scan did not complete, so the request was not sent to the model",
} if {
	scan_active
	input_scan.status != "ok"
}

else := {
	"decision": "transform",
	"reason": "entro_redaction_applied",
	"transform": {
		"path": "$policy_target",
		"value": input_scan.redacted,
	},
} if {
	scan_active
	input_scan.status == "ok"
	input_scan.finding_count > 0
	input_scan.redacted != input_text
}

# ── Scenario 4 — MODIFY: redact AWS access keys in user input ────────────────
# Not used when Entro is the scanner: the Entro block above decides instead.

else := redact.redact_text(text, [aws_key_pattern], "[REDACTED]") if {
	input.intervention_point == "input"
	not scan_active
	text := input_text
	redact.redact_text(text, [aws_key_pattern], "[REDACTED]")
}
