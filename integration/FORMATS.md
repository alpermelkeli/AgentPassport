# AgentPassport: formats to agree on

The verifiers (Spring Boot and Go), demo services and console work, but so far only with stand-ins. For M2 they have to understand the real passport authority and signing proxy. **Please check your part with the tool below, then answer the "open" rows: fine, or what you use instead.**

"Design" means design document v0.3 fixes it. "Open" means the document says nothing, so this is a proposal and can change.

## Check it yourself

You need Go 1.25 or newer. Nothing is sent anywhere, and the output contains no tokens, keys or names. Share the lines marked `FIX`, not your code.

    go build -o kya-check .

Passport authority, optionally with a passport saved to a file:

    ./kya-check authority -url http://127.0.0.1:9100 -issuer https://pa.kya.dev -passport passport.txt

Signing proxy. The tool plays the demo shop, so make the proxy forward `shop.example.com` to it, then send a few requests:

    ./kya-check proxy -url http://127.0.0.1:9100 -issuer https://pa.kya.dev -listen 127.0.0.1:8099

`-url` is where the authority runs now, `-issuer` is the `iss` in its tokens. If the proxy only speaks HTTPS to services, add `-tls-cert` and `-tls-key`.

## Needed for M2 (end of January)

### Alper: passport authority

| What | Expected | Status |
|---|---|---|
| Keys | `GET /.well-known/jwks.json`, public, Ed25519 keys, each with a `kid` | Design |
| Passport | JWS with `alg: EdDSA` and the claims of the design document. Times are whole seconds, amounts are numbers (`300`, not `"300"`), hosts have no `https://` | Design |
| `iss` | Exactly the address where services reach the authority, without a final `/`. The verifiers fetch the keys and the list from there | **Open:** which address do we use on the cluster? |
| Revocation list | `GET /v1/revocations`, public. The answer is one signed JWS, not JSON: `typ: kya-revocations+jwt`, claims `iss`, `iat`, `revoked` (list of `jti`, `[]` if empty) | **Open:** `typ` and claim names |
| Its age | Sign a new list at least every 30 s, even without changes. When it is older than 60 s, services refuse every agent | Limit: design. Re-signing: **open** |

### Burak: signing proxy

| What | Expected | Status |
|---|---|---|
| Signature | RFC 9421 over `@method`, `@authority`, `@path`, `signature-agent`, `kya-passport`, and `content-digest` if there is a body; with `created`, `expires`, `keyid`, `nonce`, `tag="web-bot-auth"` | Design |
| `keyid` | RFC 7638 thumbprint of the key in the passport's `cnf.jwk` | Design |
| `Signature-Agent` | `"https://pa.kya.dev"`: the same text as `iss`, with the quotes | Quotes and exact match: **open** |
| `Host` | The host the agent called, unchanged | Design (`@authority`) |
| Query string | Also sign `@query` if the URL has one. Without it, someone can change `?q=...` unnoticed | **Open:** a change to the design |

## Needed for approvals (W20–W26)

| What | Expected | Who | Status |
|---|---|---|---|
| Request digest | See below | Burak, Alper | **Open** |
| Grant | JWS, `typ: kya-approval+jwt`, claims `iss`, `aud`, `jti`, `passport` (its `jti`), `request_digest`, `iat`, `exp` (5 minutes); works once | Alper | Lifetime and binding: design. Names: **open** |
| Issue a grant | `POST /v1/approvals` with `approval_id`, `passport`, `request_digest`; answer `{"grant": "..."}` | Alper | Address: design. Fields: **open** |
| Open an approval | `POST /internal/v1/approvals` at the console with `passport`, `method`, `host`, `target` (path and query), `body` (base64), `reason`, `request_digest`, `justification`; answer `approval_id`, `expires_at` | Burak | **Open** |
| Follow it | `GET /internal/v1/approvals/{id}?passport=...`; answer `status` (`pending`, `approved`, `rejected`, `expired`) and maybe `note` | Burak | Values: design. Address: **open** |
| Fetch the grant | `GET /internal/v1/grants?passport=...&request_digest=...`; answer `{"grant": "..."}` or 404. Send it as `KYA-Approval` with the same request | Burak | Header: design. Address: **open** |
| Agent's reason | Request header `KYA-Justification`. The proxy removes it before signing and sends it to the console | Burak | **Open** |

The console calls and `POST /v1/approvals` use `Authorization: Bearer <shared token>` until we have mutual TLS.

**Request digest.** Join these five lines with `\n`, without one at the end, take the SHA-256, and write it as `sha-256=:<base64>:`.

    kya-request-v1
    POST
    shop.example.com
    /api/orders
    xwsB0QPHEIRQ/tCxT4vNtgxY0k1tnVlw/B5oxMBXRig=

The last line is the base64 SHA-256 of the body, here `{"item":"usb-c-hub-7","qty":1,"amount":450}`. The result must be:

    sha-256=:vYPCf8XUbytn/L483v70yMCMfJhtnEVIlXMrabWpeDM=:

`./kya-check digest POST shop.example.com /api/orders body.json` prints both for any request.

## Later

| What | Expected | Who | When |
|---|---|---|---|
| Low trust score | `step_up` in the revocation list: `jti` values whose changes all need approval (score below 0.6) | Alper, Fikret | S5, W22 |
| Decision events | The verifiers send JSON by POST with a bearer token: `type` (`request.allowed` or `request.denied`), `code`, `passport`, `agent`, `method`, `host`, `path`, `action`, `amount` (text), `currency`, `status`, `settled`. Missing values are left out or `null` | Fikret | S5, W22 |
| Sub-tasks | `KYA-Parent-Passports`: the parent passports, nearest first, separated by commas, at most 5. A passport only names its parent, so services cannot check the chain otherwise | Burak, Alper | S6, W25 |
| Ledger entry | `seq`, `time`, `type`, `subject`, `details`, hashed as in the design over RFC 8785 JSON, without fractions as numbers | Alper | S6, W25 |
| Checkpoint | JWS, `typ: kya-checkpoint+jwt`, claims `iss`, `seq`, `hash`, `iat` | Alper | S6, W25 |
| What the console reads | Lists of passports, ledger entries, policies and gateways. We agree on the addresses before S7 | Alper, Fikret | S7, W27 |

## What a clean check does not prove

The tool compares your output with what the verifiers expect. It does not check the admission proxy, the AX Gateway, how keys are stored, or whether `kya-check` and the verifiers share a misunderstanding of the design. M2 still needs one real task going all the way to the shop.
