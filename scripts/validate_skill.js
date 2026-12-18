#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const SKILL_SPEC = {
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
};

function buildTemplate() {
  const tpl = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    tpl[item.field] = "";
  }
  return tpl;
}

function validateInput(payload) {
  const present = [];
  const missing = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const val = payload[item.field];
    if (val === undefined || val === null || String(val).trim() === "") missing.push(item.field);
    else present.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const score = total > 0 ? Math.round((present.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missing.length === 0, readinessPercent: score, presentFields: present, missingFields: missing };
}

function main() {
  const args = process.argv.slice(2);
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const target = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(target, JSON.stringify(buildTemplate(), null, 2) + "\n", "utf8");
    console.log("Created template:", target);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const result = validateInput(JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")));
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  if (args.includes("--checklist")) {
    SKILL_SPEC.checklist.forEach((item, i) => console.log(`${i + 1}. [ ] ${item}`));
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    requiredFields: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (require.main === module) {
  main();
}

module.exports = { SKILL_SPEC, buildTemplate, validateInput };
