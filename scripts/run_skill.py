#!/usr/bin/env python3
"""Python runner and input validator for sec-logging-pii-redaction."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "174",
  "slug": "sec-logging-pii-redaction",
  "title": "Automated PII and Secret Redaction in Logs and Error Trackers",
  "description": "Prevents sensitive data leakage by implementing structured logging allowlists, automated secret/PII redaction middleware, and error-tracker scrubbing across application logs, HTTP traces, and Sentry/Datadog.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Logging & APM Stack",
      "detail": "Logger library (Pino, Winston, structlog, slog) and APM/error tracker (Sentry, Datadog, OTel)."
    },
    {
      "field": "Sensitive Data Classes",
      "detail": "Auth headers, cookies, JWTs, API keys, passwords, payment fields, SSNs, and PII."
    },
    {
      "field": "Log Sink & Retention",
      "detail": "Where logs are shipped (CloudWatch, Datadog, ELK) and who has read access."
    },
    {
      "field": "Debugging Needs",
      "detail": "Correlation IDs and safe diagnostic fields required by on-call engineers."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Configure Logger Field-Path Redaction",
      "actions": [
        "Configure structured logger redaction paths for `password`, `token`, `secret`, `authorization`, `cookie`, `set-cookie`, `apiKey`, and `creditCard`.",
        "Replace raw object dumps (`log.info(err)` or `log.info(req)`) with explicit safe field serializers."
      ]
    },
    {
      "stepTitle": "Add Pattern-Based Secret and PII Scrubbing",
      "actions": [
        "Attach a sanitizer matching common secret prefixes (`sk_live_`, `ghp_`, `AKIA`, `Bearer `, `eyJ...` JWTs) and high-risk PII patterns (SSN, PAN).",
        "Mask emails (`a***@domain.com`) or replace with internal `userId` in routine operational logs."
      ]
    },
    {
      "stepTitle": "Scrub Error Trackers and HTTP Access Logs",
      "actions": [
        "Configure Sentry `sendDefaultPii: false` and a `beforeSend` / `beforeBreadcrumb` scrubber stripping request bodies, auth headers, and query tokens.",
        "Strip sensitive query parameters (`?token=`, `?code=`, `?api_key=`) in Nginx/CDN/gateway access logs."
      ]
    },
    {
      "stepTitle": "Prevent Log Injection and Stack-Trace Exposure",
      "actions": [
        "Emit JSON-structured logs (escaping newlines and control characters) to prevent CRLF log-forging attacks.",
        "Ensure HTTP error responses return only a correlation `requestId` and generic message, never stack traces or internal SQL."
      ]
    },
    {
      "stepTitle": "Verify Redaction with Automated Tests",
      "actions": [
        "Write unit tests passing mock JWTs, `Authorization` headers, passwords, and API keys through the logger and `beforeSend` hook.",
        "Assert the serialized output contains `[REDACTED]` and zero occurrences of the raw secret."
      ]
    }
  ],
  "rules": [
    "Mandatory Redacted Keys: `authorization`, `cookie`, `set-cookie`, `x-api-key`, `password`, `passphrase`, `secret`, `token`, `refreshToken`, `privateKey`.",
    "Sentry Safety Rule: `sendDefaultPii: false` + explicit `beforeSend` scrubbing.",
    "Zero-Secret Log Rule: Any occurrence of a bearer token, session cookie, or private key in logs is treated as a Sev-2 credential leak."
  ],
  "pitfalls": [
    "Redacting `req.headers.authorization` in the app logger while Nginx access logs still record `?access_token=...` in the URL.",
    "Logging the full Axios/Fetch error object on failed upstream calls, which often embeds the `Authorization` header inside `err.config.headers`.",
    "Relying only on server-side Datadog regex rules instead of redacting before telemetry leaves the application."
  ],
  "checklist": [
    "Structured logger config with key-path and regex secret/PII redaction.",
    "Sanitized error-tracker (`beforeSend`) and HTTP access-log configuration.",
    "Safe HTTP error serializer stripping Axios/Fetch config secrets.",
    "Automated test suite asserting `[REDACTED]` output for secrets and PII."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
