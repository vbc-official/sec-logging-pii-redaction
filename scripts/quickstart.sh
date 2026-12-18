#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="174"
SKILL_SLUG="sec-logging-pii-redaction"
REPO_URL="https://github.com/vbc-official/sec-logging-pii-redaction.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Logging & APM Stack" "Logger library (Pino, Winston, structlog, slog) and APM/error tracker (Sentry, Datadog, OTel)."
  printf '  - %s: %s\n' "Sensitive Data Classes" "Auth headers, cookies, JWTs, API keys, passwords, payment fields, SSNs, and PII."
  printf '  - %s: %s\n' "Log Sink & Retention" "Where logs are shipped (CloudWatch, Datadog, ELK) and who has read access."
  printf '  - %s: %s\n' "Debugging Needs" "Correlation IDs and safe diagnostic fields required by on-call engineers."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Structured logger config with key-path and regex secret/PII redaction."
  printf '%s\n' "2. [ ] Sanitized error-tracker (`beforeSend`) and HTTP access-log configuration."
  printf '%s\n' "3. [ ] Safe HTTP error serializer stripping Axios/Fetch config secrets."
  printf '%s\n' "4. [ ] Automated test suite asserting `[REDACTED]` output for secrets and PII."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --playbook)
    printf 'Workflow Playbook for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. Configure Logger Field-Path Redaction"
  printf '   - %s\n' "Configure structured logger redaction paths for `password`, `token`, `secret`, `authorization`, `cookie`, `set-cookie`, `apiKey`, and `creditCard`."
  printf '   - %s\n' "Replace raw object dumps (`log.info(err)` or `log.info(req)`) with explicit safe field serializers."
  printf '%s\n' "2. Add Pattern-Based Secret and PII Scrubbing"
  printf '   - %s\n' "Attach a sanitizer matching common secret prefixes (`sk_live_`, `ghp_`, `AKIA`, `Bearer `, `eyJ...` JWTs) and high-risk PII patterns (SSN, PAN)."
  printf '   - %s\n' "Mask emails (`a***@domain.com`) or replace with internal `userId` in routine operational logs."
  printf '%s\n' "3. Scrub Error Trackers and HTTP Access Logs"
  printf '   - %s\n' "Configure Sentry `sendDefaultPii: false` and a `beforeSend` / `beforeBreadcrumb` scrubber stripping request bodies, auth headers, and query tokens."
  printf '   - %s\n' "Strip sensitive query parameters (`?token=`, `?code=`, `?api_key=`) in Nginx/CDN/gateway access logs."
  printf '%s\n' "4. Prevent Log Injection and Stack-Trace Exposure"
  printf '   - %s\n' "Emit JSON-structured logs (escaping newlines and control characters) to prevent CRLF log-forging attacks."
  printf '   - %s\n' "Ensure HTTP error responses return only a correlation `requestId` and generic message, never stack traces or internal SQL."
  printf '%s\n' "5. Verify Redaction with Automated Tests"
  printf '   - %s\n' "Write unit tests passing mock JWTs, `Authorization` headers, passwords, and API keys through the logger and `beforeSend` hook."
  printf '   - %s\n' "Assert the serialized output contains `[REDACTED]` and zero occurrences of the raw secret."
    printf '\nRules & Guardrails:\n'
  printf '  * %s\n' "Mandatory Redacted Keys: `authorization`, `cookie`, `set-cookie`, `x-api-key`, `password`, `passphrase`, `secret`, `token`, `refreshToken`, `privateKey`."
  printf '  * %s\n' "Sentry Safety Rule: `sendDefaultPii: false` + explicit `beforeSend` scrubbing."
  printf '  * %s\n' "Zero-Secret Log Rule: Any occurrence of a bearer token, session cookie, or private key in logs is treated as a Sev-2 credential leak."
    ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
