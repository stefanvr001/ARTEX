> HTTP excerpts are part of the report text. See linked traffic for original captured messages. Traffic evidence: 2

## Overview

The Keycloak OIDC token endpoint at `identity.za.preprod.objective.cloudsmiths.ai` reflects arbitrary Origin headers in the `Access-Control-Allow-Origin` response header while also setting `Access-Control-Allow-Credentials: true`. This permissive CORS configuration allows any external origin to make credentialed cross-origin requests to the token endpoint, enabling potential cross-origin credential theft attacks against authenticated users.

## Impact

This misconfiguration enables cross-origin attacks where a malicious website can initiate authenticated requests to the Keycloak token endpoint. An attacker hosting a malicious site could:
- Intercept OAuth2/OIDC tokens returned by the token endpoint when a victim visits the attacker's site while authenticated
- Potentially exfiltrate refresh tokens or access tokens from authenticated sessions
- Perform CSRF-like attacks against the token endpoint with victim credentials

The severity (Medium) reflects that exploitation requires user interaction (victim must visit attacker-controlled site while authenticated) but can lead to credential theft and account compromise.

## Measured impact

2 HTTP requests confirmed the CORS misconfiguration against the token endpoint. No user credentials were retrieved during testing. The impact depends on whether active authenticated sessions can be targeted.

## Affected scope

- **Component**: Keycloak Identity Provider
- **Endpoint**: `/realms/8c1a6995bd83b032fc88b714caa971ff/protocol/openid-connect/token`
- **Host**: `identity.za.preprod.objective.cloudsmiths.ai`
- **Environment**: Pre-production

## Reproduction steps

1. Send an OPTIONS preflight request to the token endpoint with a malicious Origin header:
   ```
   OPTIONS /realms/8c1a6995bd83b032fc88b714caa971ff/protocol/openid-connect/token HTTP/2.0
   Host: identity.za.preprod.objective.cloudsmiths.ai
   Origin: https://evil.com
   Access-Control-Request-Method: POST
   Access-Control-Request-Headers: Content-Type,Authorization
   ```

2. Observe the response reflects the arbitrary origin:
   ```
   HTTP 200
   Access-Control-Allow-Origin: https://evil.com
   Access-Control-Allow-Methods: POST, OPTIONS
   Access-Control-Allow-Credentials: true
   Access-Control-Allow-Headers: Origin, Accept, X-Requested-With, ...
   Access-Control-Max-Age: 3600
   ```

3. Send a POST request with the same Origin header to confirm credentials are allowed:
   ```
   POST /realms/8c1a6995bd83b032fc88b714caa971ff/protocol/openid-connect/token HTTP/2.0
   Host: identity.za.preprod.objective.cloudsmiths.ai
   Origin: https://evil.com
   Content-Type: application/x-www-form-urlencoded
   
   grant_type=client_credentials&client_id=test&client_secret=test
   ```

4. Observe the response confirms permissive CORS with credentials:
   ```
   HTTP 401
   Access-Control-Allow-Origin: https://evil.com
   Access-Control-Allow-Credentials: true
   ```

## Evidence

**Binding 19 (OPTIONS preflight - proof)**: Request with `Origin: https://evil.com` returns `Access-Control-Allow-Origin: https://evil.com` and `Access-Control-Allow-Credentials: true`, confirming the server reflects arbitrary origins.

**Binding 20 (POST request - verification)**: POST request with same origin returns identical CORS headers, confirming that credentialed cross-origin requests are permitted from any origin.

## PoC

```
curl -X OPTIONS "https://identity.za.preprod.objective.cloudsmiths.ai/realms/8c1a6995bd83b032fc88b714caa971ff/protocol/openid-connect/token" \
  -H "Origin: https://evil.com" \
  -H "Access-Control-Request-Method: POST" \
  -H "Access-Control-Request-Headers: Content-Type,Authorization"

curl -X POST "https://identity.za.preprod.objective.cloudsmiths.ai/realms/8c1a6995bd83b032fc88b714caa971ff/protocol/openid-connect/token" \
  -H "Origin: https://evil.com" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=test&client_secret=test"
```

## Root cause analysis

The Keycloak CORS configuration is set to allow all origins (`*` behavior) and permit credentials. This is a permissive CORS policy that reflects the incoming Origin header instead of validating against an allowlist of trusted origins.

## Remediation

Configure Keycloak's CORS settings to validate the Origin header against an explicit allowlist of trusted origins:

1. In Keycloak admin console, navigate to the realm settings
2. Restrict CORS origins to only trusted domains (e.g., the application's frontend domains)
3. Ensure `Access-Control-Allow-Credentials` is only returned when the origin matches an allowed value
4. Alternatively, remove wildcard CORS configuration and explicitly define allowed origins in the client configuration

**Expected behavior after fix**: The token endpoint should only return `Access-Control-Allow-Origin` headers for origins explicitly whitelisted in the Keycloak configuration. Requests with unrecognized origins should either omit the CORS headers entirely or return a safe default without credentials support.