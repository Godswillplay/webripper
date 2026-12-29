---
name: transport-and-headers-audit
version: 1.0.0
description: Baseline HTTP transport, security header, cookie attribute, and cache-control configuration audit.
triggers:
  paths:
    - "/"
  content_types:
    - "text/html"
  keywords:
    - "set-cookie"
    - "strict-transport-security"
  scanners:
    - "headers"
    - "cookies"
    - "tls"
enable_scanners:
  - "headers"
  - "cookies"
  - "tls"
---

## Checks
- **ID: hdr-nosniff-and-framing** | severity: low | scanner: headers | title: MIME sniffing and clickjacking protection headers
  Verify responses include X-Content-Type-Options: nosniff and frame-ancestors or X-Frame-Options protection where appropriate.
- **ID: hdr-cookie-attributes** | severity: medium | scanner: cookies | title: Session cookie attribute review
  Confirm session cookies set HttpOnly, SameSite, and (over HTTPS) Secure attributes consistently across routes.
- **ID: hdr-cache-control-auth** | severity: low | scanner: headers | title: Sensitive response caching policy
  Check that authenticated or user-specific responses instruct browsers and proxies not to cache sensitive content.

## Proof Requirements
- Capture verbatim response header names and values (redacting cookie values) from the observed URL.
- Distinguish clearly between HTTPS endpoints and plaintext local/development fixtures.
- Collapse repeated systemic header omissions into a single summary entry with affected route count.
