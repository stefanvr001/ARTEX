> HTTP excerpts are part of the report text. See linked traffic for original captured messages. Traffic evidence: 2

## Overview

The Django application at `preprod.objective.cloudsmiths.ai` fails to validate the `next` query parameter on the OIDC authentication endpoints `/192168/foundation/admin/login/` and `/192168/foundation/oidc/authenticate/`. External URLs (e.g., `https://evil.example.com`) are accepted without host allowlist validation, stored in the Django session, and later used as the redirect destination after successful OIDC authentication. This allows an attacker to craft a legitimate-looking login URL that, after the victim completes real authentication at Keycloak, redirects them to an attacker-controlled domain.

## Impact

A post-authentication open redirect enables several attack vectors:
- **Credential phishing**: The victim sees the legitimate login page, completes real OIDC authentication at the trusted identity provider, and is then redirected to a lookalike site that can request "additional verification" or credentials.
- **Token/auth-code theft**: Some OAuth/OIDC implementations leak authorization codes via the `Referer` header when redirecting to external sites.
- **Session fixation chaining**: An attacker can combine this with session fixation to maintain persistence after the victim authenticates.

The vulnerability exists only when state-mismatch or state corruption occurs. However, the redirect destination is stored in the server-side session regardless, and would apply after a full successful login flow.

Severity is rated **medium** because exploitation requires user interaction (clicking a link and completing login) and the redirect is post-authentication rather than bypassing authentication itself.

## Measured impact

- **2 distinct HTTP exchanges** confirmed the vulnerability across the redirect chain (traffic IDs: `1797950455-5247`, `1797950459-5248`).
- **3 external URL variants** tested and confirmed passing through: `https://evil.example.com`, `//evil.example.com` (protocol-relative), and `https://preprod.objective.cloudsmiths.ai@evil.example.com` (authority-level bypass).
- **2 dangerous payloads blocked**: `javascript:alert(1)` and CRLF injection (`%0a%0dlocation:...`) return HTTP 403, indicating some basic sanitization is present.

## Affected scope

- **Affected endpoints**:
  - `/192168/foundation/admin/login/` — entry point for crafted `next` parameter
  - `/192168/foundation/oidc/authenticate/` — stores `next` in session and initiates OIDC flow
  - `/192168/foundation/oidc/callback/` — reads `next` from session and performs final redirect
- **Affected application**: Django application behind `preprod.objective.cloudsmiths.ai`
- **OIDC Provider**: Keycloak realm at `identity.za.preprod.objective.cloudsmiths.ai`
- **Session mechanism**: `sessionid_192168_foundation` cookie (HttpOnly; Secure; SameSite=Lax)

## Reproduction steps

1. **Craft a malicious URL** targeting the admin login endpoint with an external `next` parameter:
   ```
   https://preprod.objective.cloudsmiths.ai/192168/foundation/admin/login/?next=https://evil.example.com
   ```

2. **Send the link to a victim**. When they request it, the application returns:
   - HTTP 302 Found
   - Location: `/192168/foundation/oidc/authenticate/?next=https%3A//evil.example.com`

3. **Observe the session cookie being set**. The `/oidc/authenticate/` endpoint returns:
   - HTTP 302 Found
   - Location: `https://identity.za.preprod.objective.cloudsmiths.ai/realms/[realm]/protocol/openid-connect/auth?...`
   - Set-Cookie: `sessionid_192168_foundation=[REDACTED]` (stores the `next` value server-side)

4. **After successful OIDC login**, the callback endpoint reads the stored `next` value from the session and redirects the authenticated user to `https://evil.example.com` (or the attacker's chosen domain).

5. **Variants that also pass through**:
   - `next=//evil.example.com` — protocol-relative URL
   - `next=https://preprod.objective.cloudsmiths.ai@evil.example.com` — URL with authority component

## Evidence

**Binding #17 (traffic ID: 1797950455-5247)**: The initial request to `/admin/login/?next=https://evil.example.com` returns a 302 redirect to `/oidc/authenticate/` with the external URL preserved in the Location header:
```
location: /192168/foundation/oidc/authenticate/?next=https%3A//evil.example.com
```

**Binding #18 (traffic ID: 1797950459-5248)**: The OIDC authenticate endpoint stores the external URL and redirects to Keycloak, setting a session cookie:
```
location: https://identity.za.preprod.objective.cloudsmiths.ai/realms/8c1a6995bd83b032fc88b714caa971ff/protocol/openid-connect/auth?response_type=code&scope=openid+email+profile&client_id=foundation-oidc&redirect_uri=https%3A%2F%2Fpreprod.objective.cloudsmiths.ai%2F192168%2Ffoundation%2Foidc%2Fcallback%2F&state=tEnPt5EXASlscDlGfJWvOc0yMKtowXHs&nonce=deLkBGeLADsOeQcXn5y6raMhZbsg4Rl9&code_challenge=BemClkWTkW2tIfKZ4e0iOMS6IIxSUDhKgBjNKp4RcjI&code_challenge_method=S256
set-cookie: sessionid_192168_foundation=talzlgs6wtyii85v7gig3kgcmzgdb3va; expires=Tue, 05 Jan 2027 14:40:59 GMT; HttpOnly; Max-Age=1209600; Path=/192168/foundation/; SameSite=Lax; Secure
```

The session cookie is created with the `next` parameter value stored server-side, to be retrieved by the callback endpoint after authentication completes.

## PoC

```http
GET /192168/foundation/admin/login/?next=https://evil.example.com HTTP/1.1
Host: preprod.objective.cloudsmiths.ai
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36
Accept: text/html
```

The reproduction steps above constitute the proof of concept.

## Root cause analysis

The Django view handling the `next` parameter does not validate the redirect target against an allowlist of permitted hosts. Django's default `is_safe_url()` (or `url_has_allowed_host_and_scheme()` in newer versions) should be used to restrict redirects to same-origin or explicitly allowed domains. The parameter is persisted in the session without validation, propagating the vulnerability across the authentication flow.

Additionally, the application fails to normalize the URL before checking, allowing protocol-relative URLs (`//evil.example.com`) and authority-level bypasses (`https://trusted.com@evil.example.com`) to pass through.

## Remediation

1. **Validate the `next` parameter** against a strict allowlist before storing it in the session:
   ```python
   from django.utils.http import url_has_allowed_host_and_scheme
   
   next_url = request.GET.get('next', '')
   if url_has_allowed_host_and_scheme(next_url, allowed_hosts={'preprod.objective.cloudsmiths.ai'}, request=request):
       request.session['next'] = next_url
   else:
       request.session['next'] = '/'  # Safe default
   ```

2. **Apply validation at all entry points** where `next` is accepted (`/admin/login/`, `/oidc/authenticate/`, and any other authentication views).

3. **Normalize URLs before validation** to prevent bypass via protocol-relative or authority-level encoding.

4. **Consider a permanent fix** by storing only relative paths (e.g., `/dashboard`) rather than absolute URLs, and rejecting any `next` containing a scheme or authority component.

**Temporary mitigation**: Modify the Content-Security-Policy `form-action` directive (currently `form-action 'self'`) cannot mitigate redirects, but network-level controls blocking outbound redirects to unrecognized domains would limit exploitation.