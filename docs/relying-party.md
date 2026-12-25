# AgentPassport: verifier SDK, demo services and console

The relying-party side (S4), the console (S7) and this layer's part of the evaluation (S8), built from design document v0.3. The folders follow the layout in the design document. Paths and commands start at the root of the repository.

| Folder | What it is |
|---|---|
| `sdk/java/kya-verifier` | The checks in plain Java |
| `sdk/java/kya-spring-boot-starter` | Connects them to Spring MVC |
| `sdk/go/kyaverify` | The same checks as Go middleware, standard library only |
| `demo/shop`, `demo/payments` | Protected demo services, in Spring Boot and Go |
| `demo/agents` | A scripted shopping agent that only knows `http_proxy` |
| `console/server`, `console/web` | The console: Spring Boot backend, React and TypeScript web app |
| `attacks` | Attack suite and its [results](../attacks/results.md) |
| `integration` | [Formats to agree on](../integration/FORMATS.md) with the other members, and a checker they run on their own services |
| `testvectors` | Signed requests that both verifiers must judge alike, and a sample ledger |
| `tools/kya-devkit` | **Development only.** Small stand-ins for the parts other members build |

The stand-ins play the university login, passport authority, ledger, trust score, signing proxy and the runner's status address. They keep everything in memory, speak plain HTTP on this machine only, and the login has no passwords. Replace them with the real components; do not deploy them.

## Run

Needs Java 21, Maven, Go 1.25 and Node 22 or newer.

    ./build.sh        # tests and builds these parts
    ./demo/run.sh     # starts everything; prints the agent command

Open http://127.0.0.1:8090, sign in as `alper@cs.example.edu`, and start the agent with the printed command. It buys a cable, then waits for you to approve a hub. With `--misbehave` it acts on injected instructions until it is suspended.

    ./attacks/run.sh  # stop the demo first; overwrites attacks/results.md

## Protect a service

Spring Boot, with the starter as a dependency:

    kya:
      issuer: https://pa.kya.dev
      audience: shop.example.com

    @PostMapping("/api/orders")
    @KyaAction(value = "order.create", amount = "#body.amount", currency = "TRY")
    ResponseEntity<Order> create(@RequestBody OrderRequest body, KyaContext kya) { ... }

Go: see `newHandler` in `demo/payments/main.go`.

- Requests without a passport pass through unless `kya.mode=required`, so the service's own login still has to protect them.
- Agents cannot reach endpoints without `@KyaAction`.
- The service must check that the amount in the request is the real price; the verifier cannot know that.
- `kya.enabled=false` turns the verifier off. It exists for the control service of the attack suite.

## Formats to agree on with the other members

The design document leaves these open. This is what the code expects:

| Item | Choice |
|---|---|
| Request digest | `sha-256=:base64(SHA-256(text)):`, where text is these lines joined with `\n`: `kya-request-v1`, method, authority, path with query, base64 SHA-256 of the body |
| Approval grant (`KYA-Approval`) | JWS, `typ: kya-approval+jwt`, claims `iss`, `aud`, `jti`, `passport` (the passport's `jti`), `request_digest`, `iat`, `exp`; single use |
| Revocation list (`/v1/revocations`) | JWS, `typ: kya-revocations+jwt`, claims `iss`, `iat`, `revoked` and `step_up` (arrays of `jti`; the second holds passports with a low trust score) |
| `Signature-Agent` | A quoted string equal to the issuer's origin |
| `KYA-Parent-Passports` | For sub-tasks: the parent passports, nearest first, separated by commas, at most 5 |
| Decision events | JSON POST with a bearer token to `kya.events-url`: `type` (`request.allowed` or `request.denied`), `code`, `passport`, `agent`, `method`, `host`, `path`, `action`, `amount`, `currency`, `status`, `settled` |
| Checkpoint | JWS, `typ: kya-checkpoint+jwt`, claims `iss`, `seq`, `hash`, `iat` |
| Ledger entry | `seq`, `time`, `type`, `subject`, `details`; canonical form is RFC 8785, without floating point numbers |

The signing proxy and the runner use these console addresses, with the shared `KYA_SERVICE_TOKEN`:

- `POST /internal/v1/approvals` opens an approval from the refused request. The console calculates the digest itself and refuses a request that does not match.
- `GET /internal/v1/approvals/{id}?passport=…` is what the runner's `status_url` returns to the agent.
- `GET /internal/v1/grants?passport=…&request_digest=…` returns the grant for the retry.

What the console needs from the platform is in one class, `Platform.java`. The passport list, policies, gateways and ledger addresses there are assumptions.

## Gaps found in the specification

- The signature covers `@path` but not `@query`, so a changed query string goes unnoticed. Adding `@query` to the profile fixes it; then set `kya.require-signed-query=true`, as the demo does.
- Spending is counted per service and per passport. An agent can spend its `total` once at each service, and a task that gets a new passport starts from zero.
- The approval threshold looks at one request, so two orders of 260 TRY avoid an approval above 300.
- A child passport carries only its parent's `jti`, so a verifier cannot obtain the parent. `KYA-Parent-Passports` solves this here.

## Limits

- Nonces, spending, used approvals and open approvals are in memory: they are lost on restart and not shared between instances.
- Notifications appear only while the console is open in a tab. Web push and e-mail are not built.
- Revocations are polled (30 s by default); there are no server-sent events.
- Signed form posts are not supported; use JSON.
- The trust score in the stand-in uses only the fixed penalties, not the anomaly model.
- The console reads the newest 1,000 ledger entries for the audit page.
- Everything was tested on one machine against the stand-ins, not against the team's real components, AX or Kubernetes.
