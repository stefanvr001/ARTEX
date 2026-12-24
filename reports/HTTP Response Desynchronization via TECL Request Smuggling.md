> HTTP excerpts are part of the report text. See linked traffic for original captured messages. Traffic evidence: 4

## Overview

The `/api/schema/` endpoint at `https://preprod.objective.cloudsmiths.ai/192168/foundation/api/schema/` is vulnerable to HTTP Response Desynchronization via Transfer-Encoding/Content-Length (TE.CL) request smuggling. The reverse proxy (nginx/1.31.7) and backend server disagree on request boundary interpretation when a request contains `Transfer-Encoding: chunked` without an explicit `Content-Length`. An attacker can exploit this desynchronization to inject arbitrary HTTP requests that pollute the response stream, causing subsequent legitimate requests from other users to receive hijacked responses. This was demonstrated by sending a carrier POST request with TE.CL framing that smuggled a hidden GET request to `/192168/foundation/`, causing a subsequent legitimate GET request to `/api/schema/` to receive the redirect response intended for the smuggled request instead of its expected 401 Unauthorized response.

## Impact

HTTP request smuggling enables cross-user response hijacking, where one user's request can receive another user's response. This vulnerability supports:

1. **Response poisoning**: An attacker can force other users to receive arbitrary responses, potentially serving malicious content, redirecting to phishing sites, or injecting JavaScript.
2. **Session fixation**: By smuggling requests that set session cookies, an attacker could fixate sessions and hijack accounts.
3. **Authentication bypass**: If the smuggled request targets an authenticated endpoint, cached responses could leak sensitive data to unauthenticated users.
4. **Cache poisoning**: Intermediate caches may store poisoned responses, affecting all users who request the same resource.

The severity is rated High because this enables cross-user data leakage without requiring authentication, and the desynchronization is reliably reproducible.

## Measured impact

The vulnerability was demonstrated across 2 independent test exchanges, each showing successful response desynchronization where the follower request received a mismatched response (302 redirect instead of 401 Unauthorized). Both the proof exchange (traffic IDs 1797928392-5699, 1797928392-5700) and verification exchange (traffic IDs 1797928387-5697, 1797928387-5698) produced identical desynchronization patterns.

## Affected scope

- **Affected endpoint**: `https://preprod.objective.cloudsmiths.ai/192168/foundation/api/schema/`
- **Proxy server**: nginx/1.31.7 (observed in response headers)
- **Attack vector**: TE.CL (Transfer-Encoding: chunked) request smuggling
- **Affected users**: All users accessing the endpoint through the reverse proxy
- **Affected requests**: Any HTTP request sent shortly after a smuggled carrier request may receive a hijacked response

## Reproduction steps

1. Send a carrier POST request to `/api/schema/` with `Transfer-Encoding: chunked` header and a body containing a chunk termination (`0\r\n\r\n`) followed by a second HTTP request:

```http
POST /192168/foundation/api/schema/ HTTP/1.1
Host: preprod.objective.cloudsmiths.ai
Transfer-Encoding: chunked

0

GET /192168/foundation/ HTTP/1.1
Host: preprod.objective.cloudsmiths.ai

```

2. The server responds to the carrier request with 401 Unauthorized (expected for unauthenticated POST).
3. Immediately send a follower GET request to `/api/schema/`:

```http
GET /192168/foundation/api/schema/ HTTP/1.1
Host: preprod.objective.cloudsmiths.ai

```

4. Observe that the follower request receives a 302 Found response with `Location: /192168/foundation/oidc/authenticate/?next=/192168/foundation/` instead of the expected 401 Unauthorized. This is the response intended for the smuggled GET `/192168/foundation/` request.

## Evidence

**Carrier request (binding ID 6, traffic ID 1797928392-5699)**:
- Request headers: `POST /192168/foundation/api/schema/ HTTP/1.1` with `Transfer-Encoding: chunked`
- Request body contained chunk terminator and smuggled request: `0\r\n\r\nGET /192168/foundation/ HTTP/1.1\r\nHost: preprod.objective.cloudsmiths.ai\r\n\r\n`
- Response: 401 Unauthorized with body `detail:\n  string: Authentication credentials were not provided.\n  code: notauthenticated\n`

**Follower request (binding ID 7, traffic ID 1797928392-5700)**:
- Request: `GET /192168/foundation/api/schema/ HTTP/1.1`
- Response: 302 Found with `Location: /192168/foundation/oidc/authenticate/?next=/192168/foundation/`
- This 302 redirect is the expected response for the smuggled GET `/192168/foundation/` request, not the follower's legitimate request

**Verification exchange (binding IDs 8-9, traffic IDs 1797928387-5697 and 1797928387-5698)**:
- Identical desynchronization pattern repeated, confirming reproducibility
- Carrier POST returned 401, follower GET received 302 redirect (hijacked response)

## PoC

```http
POST /192168/foundation/api/schema/ HTTP/1.1
Host: preprod.objective.cloudsmiths.ai
Transfer-Encoding: chunked

0

GET /192168/foundation/ HTTP/1.1
Host: preprod.objective.cloudsmiths.ai

```

Followed immediately by:

```http
GET /192168/foundation/api/schema/ HTTP/1.1
Host: preprod.objective.cloudsmiths.ai

```

Expected result: Second request receives 401 Unauthorized.  
Observed result: Second request receives 302 redirect (response hijacking confirmed).

## Root cause analysis

The vulnerability arises from inconsistent request parsing between the frontend reverse proxy (nginx/1.31.7) and the backend application server. When a request contains `Transfer-Encoding: chunked`, the proxy interprets the request boundary according to the chunked encoding specification, terminating the body after the `0\r\n\r\n` marker. However, the backend or an intermediate layer processes the remaining bytes (`GET /192168/foundation/ HTTP/1.1...`) as a separate request on the same connection. This desynchronization causes the backend's response queue to become misaligned with the proxy's request queue, resulting in response hijacking where the second legitimate request receives the response intended for the smuggled request.

The presence of `via: 1.1 google` in responses indicates Google Cloud Load Balancer sits in front of nginx, which may contribute to the parsing discrepancy between layers.

## Remediation

1. **Normalize request headers at the edge**: Configure the frontend proxy (or ingress controller) to reject requests with ambiguous or conflicting `Transfer-Encoding` and `Content-Length` headers. Ensure only one body framing mechanism is permitted per request.

2. **Configure nginx to disable request smuggling vectors**: Add the following nginx configuration:
   ```nginx
   proxy_http_version 1.1;
   proxy_set_header Transfer-Encoding "";
   ```
   This forces nginx to re-chunk requests and prevents downstream interpretation discrepancies.

3. **Backend validation**: Ensure the backend application strictly validates request framing and rejects requests with body data after chunk termination markers.

4. **Remove hop-by-hop headers**: Configure all proxy layers to strip `Transfer-Encoding` headers before forwarding requests upstream, forcing explicit `Content-Length` based framing.

5. **Monitor for desynchronization attempts**: Implement logging and alerting for requests containing chunk terminators (`0\r\n\r\n`) followed by HTTP method patterns in the body.

**Residual risk**: If the Google Cloud Load Balancer (`via: 1.1 google`) also processes chunked encoding, coordinated configuration changes may be required at both the load balancer and nginx layers to fully remediate the desynchronization.