# PrivateProof

Deterministic invoice verification on the Terminal 3 testnet. Upload an invoice PDF,
confirm the extracted fields, and an agent receives **exactly three answers** from a TEE
vault contract — `is_overdue`, `days_late_bucket`, `late_fee_clause_applies`.

> The model never sees your amounts or your dates. It only receives yes/no answers from
> the enclave.

## Run

```bat
cd my-t3n-app
npm install
npm run dev          REM server on http://localhost:4173 (PORT overrides)
```

Open http://localhost:4173, create an account (Account button, top right), enter the
emailed code, switch to **Live vault** mode, and verify an invoice.

Other scripts:

```bat
npm run stats        REM distinct member DIDs + total metered calls (grant score)
npm run prove-users  REM two-signup isolation proof (server must be running;
                     REM relay OTP codes into data/otp-c.txt and data/otp-d.txt)
```

Contract work lives in `../agent-vault-starter` (Rust → wasm32-wasip2, windows-gnu
toolchain). Current contract: **v0.3.0, CONTRACT_ID=1376**, tail `vault`.

## Architecture

- `src/server.ts` — Node HTTP server. The T3 SDK is **server-side only**; the browser
  receives static HTML plus JSON answers. No SDK in any browser bundle.
- Endpoints: `POST /api/extract`, `POST /api/signup`, `POST /api/signup/otp`, `POST /api/signin`,
  `GET /api/me`, `POST /api/logout`, `POST /api/verify`,
  `POST /api/grants/revoke`, `POST /api/grants/grant`.
- **Per-user identity:** signup generates a keypair; the DID is **platform-assigned** at
  `authenticate()` — never derived locally.
- **store** runs on the **user's own session** (caller-paid; the contract rejects
  delegated store). **invoke** uses the org agent with `pii_did` = the session user's DID.
- `/api/verify` uses the **session DID only**. No session → **401**. There is **no tenant
  fallback**.
- `/api/extract` accepts one invoice PDF as multipart field `invoice`, extracts clearly
  labeled reference, issue date, due date, total, payment status and client name with
  pure-Python `pypdf`, then deletes the temporary upload. The PDF and extracted text are
  never sent to an AI model; unfound fields return `{ value: null, found: false }`.
- Delegation per user: member edge `updateMemberDelegation` + `fanOutGrant`
  (**check only**, `allowed_hosts: []`), org edge `OrgDataClient.setDelegation`
  (read-first merge). The contract makes no outbound calls.
- Credits: users self-admit via in-app email OTP (`otpRequest → otpVerify →
  submitUserInput becomeDevTenant`), granting welcome credits that cover the 10,000-credit
  store hold.
- Sessions: httpOnly cookie (`pp_sid`, SameSite=Lax) → server-side JSON store in `data/`
  (`users.json`, `sessions.json`). No Supabase.
- `events.jsonl` records the **member DID on every call**; `npm run stats` prints the
  distinct-DID count and metered-call total.

## Custodial limitation (read this)

**Your key is held by this server, encrypted at rest (AES-256-GCM). The server operator
can decrypt it. This is a custodial demo — not self-custody.** Keys are never logged,
never returned in any response, and never included in a browser bundle. The encryption
key (`DATA_ENC_KEY`) is auto-generated once into `.env` and never printed.

## Residual limitations (all of them)

1. **Custodial keys** — the operator can decrypt user keys (above). Not self-custody.
2. **Single-server JSON store** — `data/*.json`, synchronous writes, one process. No
   concurrent-server support, no replication. Losing `data/` + `.env` loses accounts.
3. **Pending OTP is in-memory** — a server restart mid-signup loses the pending code
   session; the user must start signup again. (Do not restart while an OTP is pending.)
4. **Enclave time, not your date** — the contract evaluates against cluster time. In Live
   mode the UI locks "Check as of date" to today; the selector applies to demo mode only.
5. **Payment status is invisible to the enclave** — the contract is date-based. In Live
   mode a paid invoice is **not** sent to the vault; the UI answers locally and labels the
   result `local-paid` ("Marked paid by you — no vault call made"). A local answer is
   never presented as a vault answer.
6. **`unsure` clause → `null`** — an unconfirmed clause is returned as `null`, never
   coerced to `false`.
7. **Credits are metered** — each verify costs the user a store (~30–60 credits) and the
   agent an invoke (~15–18). The agent balance is the bottleneck; there is **no
   agent-balance read API** (self-only `getBalance`), so agent balance is an estimate.
8. **Signup needs an unbound email** — an email already linked to another T3N DID is
   refused (no auto-merge). OTP codes expire (~10 min) and are rate-limited.
9. **Cookie security** — `Secure` is omitted because the demo runs on localhost HTTP.
   Serve behind TLS before any real deployment.
10. **Demo results are not a production verification or legal determination.** Clause
    enforceability depends on the contract and applicable law.

## Configuration (`.env`, git-ignored)

`T3N_API_KEY`, `AGENT_API_KEY`, `ORG_DID`, `AGENT_DID`, `CONTRACT_ID`, `CONTRACT_VERSION`,
`DATA_ENC_KEY` (auto-generated), optional `PORT`. Reuse the existing org/agent/contract —
nothing is created twice.

## Proof

`npm run prove-users` performs two real signups (real emailed OTP codes), each stores and
verifies on its own session, then proves: requesting the other member's reference still
returns only your own pattern; agent `invoke(pii_did=…)` returns each member's own
pattern; revoking one member's grant yields 403 for that member while the other is
unaffected; re-granting restores. Both DIDs and the verdict are printed and appended to
`events.jsonl`.
