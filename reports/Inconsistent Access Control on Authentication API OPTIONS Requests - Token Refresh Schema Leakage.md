> HTTP excerpts are part of the report text. See linked traffic for original captured messages. Traffic evidence: 3

## Overview

The `/api/token/refresh/` endpoint at `https://preprod.objective.cloudsmiths.ai/192168/foundation/` exposes its full API schema via unauthenticated OPTIONS requests, while the related `/api/token/` endpoint correctly requires authentication for the same HTTP method. This inconsistent access control reveals sensitive token refresh mechanism details to unauthenticated attackers, including field names, types, and required parameters.

## Impact

The exposed schema reveals implementation details that assist attackers in understanding the token refresh mechanism. An unauthenticated attacker can discover:
- The endpoint accepts POST requests with a `refresh` parameter (type: string, required)
- The endpoint returns an `access` parameter (type: string, read-only)
- The endpoint description: "Takes a refresh type JSON web token and returns an access type JSON web token if the refresh token is valid"

This information reduces the reconnaissance effort required to target the authentication system and could facilitate more focused attacks against the token refresh mechanism. The severity is medium because the leaked information aids attack planning but does not directly grant access to protected resources.

## Measured impact

- 1 endpoint (`/api/token/refresh/`) exposes schema details without authentication
- 1 endpoint (`/api/token/`) properly enforces authentication for OPTIONS and POST methods
- 460 bytes of schema data exposed to unauthenticated requests

Source: Traffic bindings 10, 11, 12 captured on 2026-12-22.

## Affected scope

- **Affected URL**: `https://preprod.objective.cloudsmiths.ai/192168/foundation/api/token/refresh/`
- **Contrast URL** (properly secured): `https://preprod.objective.cloudsmiths.ai/192168/foundation/api/token/`
- **Server**: nginx/1.31.7
- **Authentication type**: Signature-based (`Www-Authenticate: Signature realm="api"`)

## Reproduction steps

1. Send an unauthenticated OPTIONS request to the token refresh endpoint:
   ```
   OPTIONS /192168/foundation/api/token/refresh/ HTTP/1.1
   Host: preprod.objective.cloudsmiths.ai
   ```
2. Observe the 200 response containing the full API schema with field definitions.
3. For comparison, send an unauthenticated OPTIONS request to the base token endpoint:
   ```
   OPTIONS /192168/foundation/api/token/ HTTP/1.1
   Host: preprod.objective.cloudsmiths.ai
   ```
4. Observe the 401 Unauthorized response with message: `{"detail":"Authentication credentials were not provided."}`

## Evidence

**Binding 10 (proof)**: OPTIONS request to `/api/token/refresh/` returned 200 with full schema:
```json
{"name":"Token Refresh","description":"Takes a refresh type JSON web token and returns an access type JSON web token if the refresh token is valid.","renders":["application/json","text/html"],"parses":["application/x-www-form-urlencoded","multipart/form-data","application/json"],"actions":{"POST":{"refresh":{"type":"string","required":true,"read_only":false,"label":"Refresh"},"access":{"type":"string","required":false,"read_only":true,"label":"Access"}}}}
```

**Binding 11 (baseline)**: OPTIONS request to `/api/token/` returned 401 Unauthorized:
```json
{"detail":"Authentication credentials were not provided."}
```
Response included `Www-Authenticate: Signature realm="api"` header indicating proper authentication enforcement.

**Binding 12 (verification)**: POST request to `/api/token/` (without credentials) correctly returned 401 Unauthorized, confirming authentication is enforced for actual operations.

## PoC

```http
OPTIONS /192168/foundation/api/token/refresh/ HTTP/1.1
Host: preprod.objective.cloudsmiths.ai
```

Response: HTTP 200 with 460-byte JSON schema.

Contrast with properly secured endpoint:
```http
OPTIONS /192168/foundation/api/token/ HTTP/1.1
Host: preprod.objective.cloudsmiths.ai
```

Response: HTTP 401 Unauthorized.

## Root cause analysis

The token refresh endpoint likely has a missing or misconfigured permission class on the OPTIONS method handler. Django REST Framework (indicated by the schema format) by default generates OPTIONS responses from view metadata, and the permissions are either not applied to OPTIONS method or explicitly bypassed. The base `/api/token/` endpoint has proper authentication enforcement, suggesting inconsistent view configuration rather than a framework-level issue.

## Remediation

Apply the same authentication requirement to OPTIONS requests on `/api/token/refresh/` as exists on `/api/token/`. In Django REST Framework, ensure the `permission_classes` attribute applies to all HTTP methods including OPTIONS, or explicitly override `options()` method to check authentication:

```python
# Option 1: Ensure permissions apply to OPTIONS
class TokenRefreshView(APIView):
    permission_classes = [IsAuthenticated]

# Option 2: Explicitly protect OPTIONS
def options(self, request, *args, **kwargs):
    self.check_permissions(request)
    return super().options(request, *args, **kwargs)
```

Alternatively, disable schema exposure for unauthenticated requests by overriding `metadata()` method:

```python
def metadata(self, request):
    if not request.user.is_authenticated:
        return Response(status=403)
    return super().metadata(request)
```

Expected behavior after fix: OPTIONS request to `/api/token/refresh/` returns 401 Unauthorized when no valid credentials are provided, consistent with `/api/token/`.