---
name: api-access-review
version: 1.0.0
description: Defensive review checklist for REST and JSON API endpoints, CORS policy, and authorization boundaries.
triggers:
  paths:
    - "/api/"
    - "/v1/"
    - "/v2/"
  content_types:
    - "application/json"
  keywords:
    - "openapi"
    - "swagger"
  scanners:
    - "endpoints"
    - "cors"
    - "bola"
enable_scanners:
  - "headers"
  - "cors"
  - "endpoints"
---

## Checks
- **ID: api-auth-enforcement** | severity: high | scanner: bola | title: Protected API route authorization check
  Confirm authenticated JSON routes reject missing or invalid credentials and enforce object-level access boundaries.
- **ID: api-cors-origin-policy** | severity: medium | scanner: cors | title: CORS origin and credentials policy review
  Verify API responses do not combine reflected origins with credentialed cross-origin access.
- **ID: api-error-disclosure** | severity: low | scanner: headers | title: Structured error response hygiene
  Ensure API error responses return consistent status codes without verbose internal metadata or stack traces.

## Proof Requirements
- Record HTTP method, normalized route, status code, and relevant response headers for both baseline and test requests.
- Redact session cookies, bearer tokens, and API keys from stored evidence before sharing.
- Include the auth context name used when reproducing each observation.
