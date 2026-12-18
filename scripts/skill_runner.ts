import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
