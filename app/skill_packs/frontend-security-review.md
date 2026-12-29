---
name: frontend-security-review
version: 1.0.0
description: Client-side HTML, JavaScript, and form hygiene review covering CSP, cookie flags, and asset exposure.
triggers:
  content_types:
    - "text/html"
    - "application/javascript"
  extensions:
    - ".js"
    - ".html"
    - ".map"
  has_forms: true
  keywords:
    - "<script"
    - "<form"
  scanners:
    - "javascript"
    - "forms"
enable_scanners:
  - "javascript"
  - "forms"
  - "headers"
  - "cookies"
---

## Checks
- **ID: fe-csp-coverage** | severity: medium | scanner: headers | title: Content Security Policy presence and strictness
  Check that HTML pages ship a Content-Security-Policy header restricting untrusted script and frame sources.
- **ID: fe-form-method-action** | severity: medium | scanner: forms | title: HTML form transport and CSRF hygiene
  Review state-changing forms for explicit HTTPS actions, anti-CSRF token presence, and safe autocomplete settings on sensitive inputs.
- **ID: fe-js-secret-and-map-hygiene** | severity: low | scanner: javascript | title: Client bundle and source map exposure review
  Inventory bundled JavaScript assets and source maps to confirm no internal configuration or credentials are shipped to browsers.

## Proof Requirements
- Reference the exact page URL, file path, and line number or header name supporting each observation.
- Preserve a minimal, redacted snippet illustrating the configuration or missing defense.
- Note whether the page was retrieved via static HTML crawl or authenticated context.
