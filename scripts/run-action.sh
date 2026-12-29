#!/usr/bin/env bash
set -euo pipefail

ACTION_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

MODE="${INPUT_MODE:-check}"
XDR_FILE="${INPUT_XDR_FILE:-}"
XDR_BASE64="${INPUT_XDR_BASE64:-}"
POLICY="${INPUT_POLICY:-}"
ALLOW_NON_SOROBAN="${INPUT_ALLOW_NON_SOROBAN:-false}"
FAIL_ON_POLICY_FAIL="${INPUT_FAIL_ON_POLICY_FAIL:-true}"
BINARY_PATH="${INPUT_BINARY_PATH:-}"

fail_input() {
    printf 'soroban-authscope action configuration error: %s\n' "$1" >&2
    exit 1
}

case "$MODE" in
    check | check-tx | inspect | inspect-tx) ;;
    *) fail_input "unsupported mode '$MODE' (expected check, check-tx, inspect, or inspect-tx)" ;;
esac

case "$ALLOW_NON_SOROBAN" in
    true | false) ;;
    *) fail_input "allow-non-soroban must be 'true' or 'false'" ;;
esac

if [[ "$ALLOW_NON_SOROBAN" == "true" && "$MODE" != "check-tx" ]]; then
    fail_input "allow-non-soroban=true is only valid when mode=check-tx"
fi

case "$FAIL_ON_POLICY_FAIL" in
    true | false) ;;
    *) fail_input "fail-on-policy-fail must be 'true' or 'false'" ;;
esac

if [[ -n "$XDR_FILE" && -n "$XDR_BASE64" ]]; then
    fail_input "xdr-file and xdr-base64 are mutually exclusive"
fi
if [[ -z "$XDR_FILE" && -z "$XDR_BASE64" ]]; then
    fail_input "either xdr-file or xdr-base64 must be provided"
fi
if [[ -n "$XDR_FILE" ]]; then
    if [[ "$XDR_FILE" == "-" || "$XDR_FILE" == -* ]]; then
        fail_input "xdr-file must be a readable file path (use xdr-base64 for inline input)"
    fi
    if [[ ! -f "$XDR_FILE" || ! -r "$XDR_FILE" ]]; then
        fail_input "xdr-file '$XDR_FILE' does not exist or is not readable"
    fi
fi

case "$MODE" in
    check | check-tx)
        if [[ -z "$POLICY" || "$POLICY" == "-" || "$POLICY" == -* ]]; then
            fail_input "policy must point to a readable JSON policy file for mode '$MODE'"
        fi
        if [[ ! -f "$POLICY" || ! -r "$POLICY" ]]; then
            fail_input "policy file '$POLICY' does not exist or is not readable"
        fi
        ;;
    inspect | inspect-tx)
        if [[ -n "$POLICY" ]]; then
            fail_input "policy must not be set for inspection mode '$MODE'"
        fi
        ;;
esac

if [[ -n "$BINARY_PATH" ]]; then
    if [[ ! -f "$BINARY_PATH" || ! -x "$BINARY_PATH" ]]; then
        fail_input "binary-path '$BINARY_PATH' does not exist or is not executable"
    fi
    BIN="$BINARY_PATH"
else
    if ! command -v cargo >/dev/null 2>&1; then
        fail_input "cargo is required when binary-path is not provided"
    fi
    TARGET_DIR="${CARGO_TARGET_DIR:-${ACTION_ROOT}/target}"
    cargo build --locked --release --quiet --manifest-path "${ACTION_ROOT}/Cargo.toml"
    BIN="${TARGET_DIR}/release/soroban-authscope"
    if [[ ! -x "$BIN" ]]; then
        fail_input "expected compiled binary at '$BIN'"
    fi
fi

TEMP_BASE="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
mkdir -p "$TEMP_BASE"
REPORT_PATH="$(mktemp "${TEMP_BASE%/}/authscope-report-XXXXXX.json")"

cmd=("$BIN" "$MODE")
if [[ -n "$XDR_FILE" ]]; then
    cmd+=("$XDR_FILE")
else
    cmd+=("-")
fi
if [[ "$MODE" == "check" || "$MODE" == "check-tx" ]]; then
    cmd+=("--policy" "$POLICY")
fi
if [[ "$MODE" == "check-tx" && "$ALLOW_NON_SOROBAN" == "true" ]]; then
    cmd+=("--allow-non-soroban")
fi

exit_code=0
if [[ -n "$XDR_BASE64" ]]; then
    printf '%s' "$XDR_BASE64" | "${cmd[@]}" >"$REPORT_PATH" || exit_code=$?
else
    "${cmd[@]}" >"$REPORT_PATH" || exit_code=$?
fi

cat "$REPORT_PATH"

PARSED="$(
    python3 - "$REPORT_PATH" "$MODE" "$exit_code" <<'PY'
import json
import re
import sys

report_path, mode, raw_code = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(report_path, "r", encoding="utf-8") as handle:
    report = json.load(handle)

if not isinstance(report, dict) or report.get("schema_version") != 1:
    raise SystemExit("invalid report schema_version")
if report.get("credential_verification") != "not_checked" or report.get("runtime_authorization") != "not_checked":
    raise SystemExit("unexpected verification claim in report")

status = report.get("status")
if not isinstance(status, str) or not re.fullmatch(r"[a-z0-9_]+", status):
    raise SystemExit("invalid report status")

digest = ""
findings_count = 0
if mode in ("check", "inspect"):
    raw_digest = report.get("entry_xdr_sha256", "")
    if isinstance(raw_digest, str):
        digest = raw_digest
    findings = report.get("findings")
    if isinstance(findings, list):
        findings_count = len(findings)
else:
    env_obj = report.get("envelope")
    if isinstance(env_obj, dict):
        raw_digest = env_obj.get("envelope_xdr_sha256", "")
        if isinstance(raw_digest, str):
            digest = raw_digest
        entries = env_obj.get("entries")
        if isinstance(entries, list):
            for item in entries:
                if isinstance(item, dict) and isinstance(item.get("findings"), list):
                    findings_count += len(item["findings"])
        if status == "unexpected_non_soroban_operations":
            non_soroban = env_obj.get("non_soroban_operation_indices")
            if isinstance(non_soroban, list):
                findings_count += len(non_soroban)

if digest and not re.fullmatch(r"[0-9a-f]{64}", digest):
    raise SystemExit("invalid sha256 digest in report")

if raw_code == 0:
    expected = "decoded" if mode in ("inspect", "inspect-tx") else "policy_pass"
    if status != expected or len(digest) != 64 or findings_count != 0:
        raise SystemExit(f"inconsistent passing report: status={status} digest={digest} findings={findings_count}")
elif raw_code == 2:
    if status not in ("policy_fail", "unexpected_non_soroban_operations"):
        raise SystemExit(f"unexpected status {status} for exit code 2")

print(f"{status}\t{digest}\t{findings_count}")
PY
)" || fail_input "checker output failed report schema validation"

IFS=$'\t' read -r STATUS XDR_SHA256 FINDINGS_COUNT <<<"$PARSED"

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    if [[ "$REPORT_PATH" == *$'\n'* || "$REPORT_PATH" == *$'\r'* ]]; then
        fail_input "report path contains newline characters"
    fi
    {
        printf 'status=%s\n' "$STATUS"
        printf 'exit-code=%s\n' "$exit_code"
        printf 'xdr-sha256=%s\n' "$XDR_SHA256"
        printf 'findings-count=%s\n' "$FINDINGS_COUNT"
        printf 'report-path=%s\n' "$REPORT_PATH"
    } >>"$GITHUB_OUTPUT"
fi

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
        printf '### Soroban AuthScope (`%s`)\n\n' "$MODE"
        printf '| Field | Value |\n'
        printf '| --- | --- |\n'
        printf '| Status | `%s` |\n' "$STATUS"
        printf '| Exit code | `%s` |\n' "$exit_code"
        printf '| Canonical XDR SHA-256 | `%s` |\n' "${XDR_SHA256:-n/a}"
        printf '| Findings | `%s` |\n' "$FINDINGS_COUNT"
        printf '| Credential / runtime verification | `not_checked` |\n'
    } >>"$GITHUB_STEP_SUMMARY"
fi

if [[ "$exit_code" -eq 0 ]]; then
    exit 0
elif [[ "$exit_code" -eq 2 && "$FAIL_ON_POLICY_FAIL" == "false" ]]; then
    exit 0
else
    exit "$exit_code"
fi
