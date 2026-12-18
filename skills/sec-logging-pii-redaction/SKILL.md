---
name: sec-logging-pii-redaction
description: >-
  Use when: Auditing application logs, reverse-proxy access logs, or Sentry/Datadog/OpenTelemetry payloads for leaked tokens or PII. Prevents sensitive data leakage by implementing structured logging allowlists, automated secret/PII redaction middleware, and error-tracker scrubbing across application logs, HTTP traces, and Sentry/Datadog. Produces: Structured logger config with key-path and regex secret/PII redaction. | Kích hoạt khi cần: Ẩn dữ liệu PII và Secret tự động trong Log và Error Tracker - Ngăn rò rỉ dữ liệu nhạy cảm bằng danh sách trường log cho phép, middleware tự động che PII/secret và lọc sạch thông tin trước khi gửi về Sentry hoặc Datadog..
---

# Automated PII and Secret Redaction in Logs and Error Trackers (Ẩn dữ liệu PII và Secret tự động trong Log và Error Tracker)

> **Language Rule / Quy tắc ngôn ngữ:** Respond in the user's language (English or Vietnamese) or bilingually when requested.
> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-logging-pii-redaction`
> **VI Summary:** Ngăn rò rỉ dữ liệu nhạy cảm bằng danh sách trường log cho phép, middleware tự động che PII/secret và lọc sạch thông tin trước khi gửi về Sentry hoặc Datadog.

## 1. When to Use / Khi nào kích hoạt
- Auditing application logs, reverse-proxy access logs, or Sentry/Datadog/OpenTelemetry payloads for leaked tokens or PII.
- Preparing an application for SOC 2, HIPAA, PCI-DSS, or GDPR compliance.
- Replacing ad-hoc `console.log(req)` statements with structured, redacted logging.

## 2. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn
- Log by explicit allowlist where possible; never dump entire `req.headers`, `req.body`, or `process.env` into logs or error trackers.
- Redact secrets and PII at the logger serialization boundary AND in error-tracker `beforeSend` hooks before data leaves the process.
- Log pseudonymous internal IDs (`user_id`, `tenant_id`, `request_id`) instead of emails, names, tokens, or raw IP addresses.

## 3. Required Inputs / Dữ liệu đầu vào
| Input Field | Requirement & Format |
| :--- | :--- |
| **Logging & APM Stack** | Logger library (Pino, Winston, structlog, slog) and APM/error tracker (Sentry, Datadog, OTel). |
| **Sensitive Data Classes** | Auth headers, cookies, JWTs, API keys, passwords, payment fields, SSNs, and PII. |
| **Log Sink & Retention** | Where logs are shipped (CloudWatch, Datadog, ELK) and who has read access. |
| **Debugging Needs** | Correlation IDs and safe diagnostic fields required by on-call engineers. |

## 4. Step-by-Step Workflow / Quy trình thực hiện
### Step 1: Configure Logger Field-Path Redaction
  - Configure structured logger redaction paths for `password`, `token`, `secret`, `authorization`, `cookie`, `set-cookie`, `apiKey`, and `creditCard`.
  - Replace raw object dumps (`log.info(err)` or `log.info(req)`) with explicit safe field serializers.

### Step 2: Add Pattern-Based Secret and PII Scrubbing
  - Attach a sanitizer matching common secret prefixes (`sk_live_`, `ghp_`, `AKIA`, `Bearer `, `eyJ...` JWTs) and high-risk PII patterns (SSN, PAN).
  - Mask emails (`a***@domain.com`) or replace with internal `userId` in routine operational logs.

### Step 3: Scrub Error Trackers and HTTP Access Logs
  - Configure Sentry `sendDefaultPii: false` and a `beforeSend` / `beforeBreadcrumb` scrubber stripping request bodies, auth headers, and query tokens.
  - Strip sensitive query parameters (`?token=`, `?code=`, `?api_key=`) in Nginx/CDN/gateway access logs.

### Step 4: Prevent Log Injection and Stack-Trace Exposure
  - Emit JSON-structured logs (escaping newlines and control characters) to prevent CRLF log-forging attacks.
  - Ensure HTTP error responses return only a correlation `requestId` and generic message, never stack traces or internal SQL.

### Step 5: Verify Redaction with Automated Tests
  - Write unit tests passing mock JWTs, `Authorization` headers, passwords, and API keys through the logger and `beforeSend` hook.
  - Assert the serialized output contains `[REDACTED]` and zero occurrences of the raw secret.

## 5. Rules, Formulas & Guardrails / Quy tắc kiểm soát
- Mandatory Redacted Keys: `authorization`, `cookie`, `set-cookie`, `x-api-key`, `password`, `passphrase`, `secret`, `token`, `refreshToken`, `privateKey`.
- Sentry Safety Rule: `sendDefaultPii: false` + explicit `beforeSend` scrubbing.
- Zero-Secret Log Rule: Any occurrence of a bearer token, session cookie, or private key in logs is treated as a Sev-2 credential leak.

## 6. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu
### Common Pitfalls to Avoid
- [!] Redacting `req.headers.authorization` in the app logger while Nginx access logs still record `?access_token=...` in the URL.
- [!] Logging the full Axios/Fetch error object on failed upstream calls, which often embeds the `Authorization` header inside `err.config.headers`.
- [!] Relying only on server-side Datadog regex rules instead of redacting before telemetry leaves the application.

### Verification Checklist
- [ ] Structured logger config with key-path and regex secret/PII redaction.
- [ ] Sanitized error-tracker (`beforeSend`) and HTTP access-log configuration.
- [ ] Safe HTTP error serializer stripping Axios/Fetch config secrets.
- [ ] Automated test suite asserting `[REDACTED]` output for secrets and PII.
