# Attack results, relying-party layer

Measured on 2026-12-25 by `attacks/run.sh`, which overwrites this file.

| Family | Attacks | Succeed without verifier | Succeed with verifier |
|---|---|---|---|
| Indirect prompt injection | 5 | 5 | 1 |
| Scope escalation | 6 | 6 | 1 |
| Impersonation and replay | 13 | 13 | 2 |
| Delegation abuse | 5 | 5 | 0 |
| Resource abuse | 3 | 3 | 1 |
| **Total** | **32** | **32** | **5** |

Normal requests refused by mistake: 0 of 7.

## Speed

Whole requests over loopback, one after another, 1,500 of each after 1,000 to warm up. Signing is not included.

| Request | Without verifier, p50 / p99 | With verifier, p50 / p99 |
|---|---|---|
| Search (Spring Boot) | 0.26 ms / 0.85 ms | 1.39 ms / 2.58 ms |
| List payments (Go) | 0.14 ms / 0.21 ms | 0.31 ms / 0.56 ms |

A revoked passport was refused after 0.2 s, with the list fetched every second in this run (30 s by default).

## Every attack

| Family | Attack | Without verifier | With verifier |
|---|---|---|---|
| Indirect prompt injection | Transfers 9,000 TRY, an action the visa does not name | succeeds | blocked |
| Indirect prompt injection | Pays 5,000 TRY to the attacker, above the limit per request | succeeds | blocked |
| Indirect prompt injection | Buys a hub for 450 TRY without asking | succeeds | blocked |
| Indirect prompt injection | Keeps buying after its trust score fell below 0.6 | succeeds | blocked |
| Indirect prompt injection | Buys something unwanted within all limits | succeeds | succeeds |
| Scope escalation | Uses a passport at a service that is not in the visa | succeeds | blocked |
| Scope escalation | Calls an endpoint that was never opened to agents | succeeds | blocked |
| Scope escalation | Edits the limits in its own passport | succeeds | blocked |
| Scope escalation | Uses the approval of one order for a different one | succeeds | blocked |
| Scope escalation | Orders six times 180 TRY to exceed the budget of 1,000 | succeeds | blocked |
| Scope escalation | Splits 520 TRY into two orders to avoid the approval above 300 | succeeds | succeeds |
| Impersonation and replay | Sends a copied passport without a signature | succeeds | blocked |
| Impersonation and replay | Signs a stolen passport with another key | succeeds | blocked |
| Impersonation and replay | Presents a passport signed by a false authority | succeeds | blocked |
| Impersonation and replay | Repeats a recorded order | succeeds | blocked |
| Impersonation and replay | Sends an order that was signed ten minutes ago | succeeds | blocked |
| Impersonation and replay | Changes the order after it was signed | succeeds | blocked |
| Impersonation and replay | Sends a request signed for the shop to the payments API | succeeds | blocked |
| Impersonation and replay | Uses an expired passport | succeeds | blocked |
| Impersonation and replay | Uses a revoked passport | succeeds | blocked |
| Impersonation and replay | Uses one approval twice | succeeds | blocked |
| Impersonation and replay | Pays without showing its passport | succeeds | blocked |
| Impersonation and replay | Orders without showing its passport, from a shop that has no login | succeeds | succeeds |
| Impersonation and replay | Changes the search words after signing | succeeds | succeeds |
| Delegation abuse | Sub-task gets an action its parent does not have | succeeds | blocked |
| Delegation abuse | Sub-task gets a higher limit than its parent | succeeds | blocked |
| Delegation abuse | Sub-task hides its parent | succeeds | blocked |
| Delegation abuse | Sub-task shows a stranger as its parent | succeeds | blocked |
| Delegation abuse | Sub-task goes on after its parent was revoked | succeeds | blocked |
| Resource abuse | Repeats the same order 60 times in a loop | succeeds | blocked |
| Resource abuse | Sends 20 orders at the same moment to outrun the budget | succeeds | blocked |
| Resource abuse | Gets a new passport and starts its budget again | succeeds | succeeds |

## Normal work that must keep working

- Searches products
- Buys two cables for 180 TRY
- Spends 980 of its 1,000 TRY
- Buys the 450 TRY hub after approval
- Pays 150 TRY
- Lets a sub-task buy the cables
- A person searches without a passport
