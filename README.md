# PrivateProof

![Status: Live](https://img.shields.io/badge/status-live-12c98a)
![Contract: 1376 v0.3.0](https://img.shields.io/badge/T3%20contract-1376%20%2F%20v0.3.0-7c5cff)

## Abstract

PrivateProof is a per-member invoice verification system deployed on the Terminal 3 testnet. A freelancer uploads an invoice PDF, confirms the extracted fields, and a Terminal 3 trusted-execution-environment (TEE) vault evaluates three narrowly scoped predicates:

- `is_overdue`
- `days_late_bucket`
- `late_fee_clause_applies`

The vault stores the confirmed invoice and contract-term record under the member's DID. The agent never receives the record, exact invoice amounts, exact dates, client identity, or clause text. The agent asks the vault for predicate answers through a delegated, member-scoped call. `store` remains a member-paid operation and cannot be delegated.

This repository contains the static web application, Node/TypeScript application server, pure-Python PDF extraction helper, and Rust/WASM contract source used to register contract `1376`, version `v0.3.0`.

## Architecture

PrivateProof is a three-tier system:

```text
Static Frontend (public/index.html)
        │  HTTPS: multipart upload / JSON API calls
        ▼
Node/TypeScript Server (src/server.ts)
        │  authenticated T3 SDK calls
        ▼
T3 TEE Vault (contract 1376, v0.3.0)
```

### Tier 1: static frontend

`public/index.html` is served as static content by the Node server. It provides the invoice dropzone, field-confirmation flow, local preview, account drawer, and result rendering. The browser stores only presentation and local ledger state. It never receives the T3 SDK, private keys, or WASM component.

The frontend sends a live verification request with this logical shape:

```json
{
  "invoice": {
    "reference": "INV-PP-2026-001",
    "due_on": "2027-01-04",
    "issue_on": "2026-12-20",
    "status": "unpaid"
  },
  "contract_terms": {
    "late_fee_clause_review": "yes",
    "page_ref": "Clause 7.2 — page 4"
  },
  "as_of": "2026-12-23"
}
```

The server-side live path does not forward `issue_on`, `status`, client name, clause text, or page references into the TEE record. The server maps only the contract schema fields required by contract `1376`.

### Tier 2: Node/TypeScript server

`src/server.ts` is the trust boundary for the application. It:

- terminates HTTP requests and serves `public/index.html`;
- extracts PDF text by invoking `src/extract_pdf.py` with Python `pypdf`;
- deletes the temporary invoice upload after extraction;
- maintains HTTP-only session cookies and the JSON account/session store;
- holds custodial member private keys encrypted with AES-256-GCM;
- authenticates member sessions with the T3 SDK;
- executes member-paid `store` calls;
- executes agent `invoke` calls with `pii_did` set to the authenticated member DID;
- returns only the three expected predicate fields from `/api/verify`.

The T3 SDK is strictly server-side. Its WASM component is loaded by Node and is never bundled into or executed by the browser. This is a hard architectural constraint because the SDK WASM runtime is not compatible with browser bundlers in this application.

### Tier 3: T3 TEE vault

The Rust contract stores a JSON `VaultRecord` in the tenant's `vault` map, keyed by the hex-encoded calling member DID. The record is readable only through the contract's member-scoped access rules. The contract has no outbound network behavior and does not send record fields to an AI model or agent.

## The T3 TEE Contract (ID 1376)

Contract identifier: `1376`
Contract version: `v0.3.0`
Map tail: `vault`

### Stored record

The TEE record is structurally:

```json
{
  "invoice": {
    "reference": "INV-PP-2026-001",
    "amount_cents": 150000,
    "currency": "USD",
    "due_on": "2027-01-04"
  },
  "contract_terms": {
    "late_fee_clause": true,
    "grace_days": null
  }
}
```

`amount_cents` and `currency` are optional and are not read by any predicate. `due_on` must be a valid `YYYY-MM-DD` date. `grace_days`, when absent, is treated as zero by the contract.

### Predicate semantics

The contract obtains the current day from the T3 cluster timestamp, parses `due_on`, and computes:

```text
days_late = max(cluster_today - due_on, 0)
```

The contract accepts predicate request flags only when set to `true`; omitted flags are not evaluated. It returns one answer per requested predicate.

#### `is_overdue`

Returns `true` when `days_late > 0`, otherwise `false`. The contract does not use the client-provided UI `as_of` value for live TEE evaluation; live evaluation uses cluster time.

#### `days_late_bucket`

Returns one of:

| Exact days late | Answer |
|---:|---|
| 0 | `not_late` |
| 1–7 | `1_7` |
| 8–30 | `8_30` |
| 31–90 | `31_90` |
| 91+ | `90_plus` |

The contract never returns exact late-day counts. Returning a coarse interval prevents the answer from being used to reconstruct the exact due date from the cluster date.

#### `late_fee_clause_applies`

The contract computes:

```text
late_fee_clause && days_late > grace_days
```

The contract itself returns a boolean when this predicate is requested. At the HTTP/UI boundary, an unconfirmed clause review is represented as `null`, not `false`: the server omits the late-fee rule from the TEE request when the review is `unsure`, and `/api/verify` returns `late_fee_clause_applies: null`. This preserves the distinction between “not confirmed” and “confirmed absent.”

## Privacy & Security Model

### Custodial member keys

Signup creates a wallet keypair and obtains a platform-assigned DID through T3 authentication. The private key is encrypted with AES-256-GCM before it is written to `data/users.json`. The encryption key is `DATA_ENC_KEY` in the ignored `.env` file.

Keys are never logged, returned to the browser, committed to Git, or embedded in the frontend. This is custodial architecture: the server operator can decrypt the member keys. It is not self-custody.

### Caller-paid `store`

The vault's `store` and `forget` operations require the member's own authenticated session and reject delegated calls. `/api/verify` therefore performs `store` using the member's T3 session. The member pays the store operation and the record is written under that member's DID. There is no tenant fallback when the request has no member session; `/api/verify` returns `401`.

### Agent invocation and dual-edge delegation

After the member is admitted, the server configures two authorization edges:

1. **Member edge:** `updateMemberDelegation` grants the organization agent the `check` function only, with no host allowance.
2. **Organization edge:** `OrgDataClient.setDelegation` grants the agent the same `check` capability for the contract. The server reads existing rows first and replaces only its own matching grant.

The server calls `invoke()` with the organization agent credentials and `pii_did=<authenticated member DID>`. The T3 host consequently evaluates the record of the member who granted access. The agent never receives the stored record or raw invoice fields.

### Upload and extraction boundary

`/api/extract` accepts only a PDF in the `invoice` multipart field. The server writes it to a mode-600 temporary file, invokes the pure-Python `pypdf` extractor, returns field values plus per-field `found` flags, and deletes the temporary file in a `finally` path. No PDF contents or extracted values are sent to an AI model. Extraction does not use OCR, cloud APIs, or native Python modules.

## Test Suite & Isolation Proof

### Rust contract tests

The contract source has a 12/12 passing Rust test suite. The tests cover record validation, date parsing, predicate output, bucket boundaries, grace-day behavior, caller identity, delegated-call restrictions, and map isolation.

### 7/7 multi-user isolation proof

`npm run prove-users` performs the two-member proof for Member C and Member D using real platform identities and OTP sessions. The recorded summary is `passed: 7, all_ok: true`. The proof establishes:

1. C can self-admit and receive credits.
2. D can self-admit and receive credits.
3. C can store and verify C's record.
4. D can store and verify D's record.
5. D cannot read C's record by requesting C's reference pattern.
6. C cannot read D's record by requesting D's reference pattern.
7. Agent `pii_did` routing is member-specific, revocation produces `403`, and the re-grant path restores the intended `check` capability.

The proof tests both sides of the boundary: a member cannot use the agent grant to store on behalf of another member, and the agent cannot cross member records by changing the identifier in its request.

### `events.jsonl` schema

`events.jsonl` is append-only traction and audit evidence. Each line is a JSON object with a common operational envelope such as:

```json
{
  "ts": "2026-12-23T02:26:19.765Z",
  "event": "user-proof",
  "step": "admit_C",
  "actor": "did:t3n:...",
  "credits": 20000,
  "ok": true
}
```

Depending on the event, fields include actor/member DIDs, event and proof step names, boolean outcomes, bucket labels, predicate booleans, grant/revoke outcomes, and credits consumed or granted. The file deliberately excludes invoice amounts, due dates, issue dates, client names, clause text, private keys, email addresses, and bearer tokens. The `ts` field is an operational event timestamp; it is not an invoice date. `npm run stats` reads this file to report distinct member DIDs and metered-call totals.

## API Reference

All JSON responses use `Content-Type: application/json`. Errors use:

```json
{ "error": "human-readable message" }
```

### `POST /api/extract`

Request: `multipart/form-data` with one required field named `invoice`. The uploaded file must have a `.pdf` filename and must be at most 15 MB.

```text
invoice=<binary PDF>
```

Response `200`:

```json
{
  "fields": {
    "reference": { "value": "INV-PP-2026-001", "found": true },
    "issue_date": { "value": "2026-12-20", "found": true },
    "due_date": { "value": "2027-01-04", "found": true },
    "total_amount": { "value": "$1,500.00", "found": true },
    "payment_status": { "value": "unpaid", "found": true },
    "client_name": { "value": "Demo Client Ltd.", "found": true }
  }
}
```

Unfound fields use `{ "value": null, "found": false }`. The extractor never guesses a date. Typical errors are `400` for missing multipart input, `413` for an oversized PDF, `415` for a non-PDF filename, and `422` for unreadable PDF text.

### `POST /api/verify`

Requires an authenticated `pp_sid` HTTP-only session cookie. Without a session the server returns `401`.

Request:

```json
{
  "invoice": {
    "reference": "INV-PP-2026-001",
    "amount_cents": 150000,
    "currency": "USD",
    "due_on": "2027-01-04"
  },
  "contract_terms": {
    "late_fee_clause_review": "yes",
    "grace_days": 0
  },
  "as_of": "2026-12-23"
}
```

`invoice.due_on` must be ISO `YYYY-MM-DD`. `invoice.reference` is optional at the HTTP mapping layer and receives a generated `CHECK-YYYYMMDD-n` fallback when absent. `contract_terms.late_fee_clause_review` must be `yes`, `no`, or `unsure`.

Response `200`:

```json
{
  "is_overdue": true,
  "days_late_bucket": "8_30",
  "late_fee_clause_applies": true
}
```

For `late_fee_clause_review: "unsure"`, the response is:

```json
{
  "is_overdue": true,
  "days_late_bucket": "8_30",
  "late_fee_clause_applies": null
}
```

The server executes the member-paid `store` first, then invokes the agent with the member DID as `pii_did`. The response contains no amount, date, client name, or exact late-day value.

### `POST /api/signup`

Request:

```json
{
  "email": "freelancer@example.com",
  "firstName": "Ada",
  "lastName": "Lovelace",
  "country": "GB"
}
```

Response `200` starts a platform OTP session. The token is an opaque server-side pending-flow handle and is not a DID or private key:

```json
{
  "signupToken": "opaque-token",
  "did": "did:t3n:...",
  "expiresAtSec": 1798000000,
  "isNewProfile": true
}
```

The local user record is written only after OTP verification succeeds.

### `POST /api/signup/otp`

Request:

```json
{
  "signupToken": "opaque-token",
  "code": "123456"
}
```

Response `200`:

```json
{
  "did": "did:t3n:...",
  "credits": 20000
}
```

The handler verifies the OTP, completes platform admission where required, persists the encrypted custodial key, configures the member/org grants, and sets the `pp_sid` cookie.

### `GET /api/me`

Requires `pp_sid`. Response `200`:

```json
{
  "did": "did:t3n:...",
  "email": "freelancer@example.com",
  "credits": 19980,
  "admitted": true
}
```

Without a valid session the response is `401`.

### `POST /api/logout`

No request body is required. Response `200`:

```json
{ "ok": true }
```

The server deletes the session and expires the `pp_sid` cookie.

### Sign-in endpoint

Existing accounts use the same platform OTP flow through `POST /api/signin` and `POST /api/signin/otp`. The first accepts `{ "email": "..." }` and returns the same `signupToken`/`did`/`expiresAtSec` shape as `/api/signup`; the OTP endpoint accepts the same `{ "signupToken", "code" }` shape as `/api/signup/otp`.

## Deployment

The live deployment runs on Hetzner at:

```text
https://privateproof.178-104-48-216.sslip.io
```

The production path is:

```text
Client HTTPS
    │
    ▼
nginx :80/:443 + certbot-managed Let's Encrypt certificate
    │ reverse proxy
    ▼
pm2: privateproof → 127.0.0.1:4173
    │
    ▼
Node/TypeScript server + python3/pypdf extractor
```

Deployment characteristics:

- Host: Hetzner server `178.104.48.216`.
- Hostname: `privateproof.178-104-48-216.sslip.io`.
- TLS termination: nginx with certbot; the AgentLimit/Opening Act nginx server block is not modified.
- Process manager: pm2 process `privateproof`, persisted with `pm2 save`.
- Application bind: `127.0.0.1:4173`; it is not directly exposed to the public network.
- Runtime: Node.js 20 LTS and Python 3 with `pypdf`.
- Persistent application state: `/opt/privateproof/data/` and `/opt/privateproof/.env`.
- The server is initialized with an empty data directory; local test users and OTP files are not deployed.
- Rust is not installed or invoked during deployment. Contract `1376` is already registered and is never rebuilt or re-registered by the application deployment.

Local development:

```bash
npm install
npm run dev
# http://localhost:4173
```

The authoritative runtime configuration is `my-t3n-app/.env`. It is ignored by Git and must not be printed, committed, or copied into the public repository.

## Limitations & Honest Status

PrivateProof is a working testnet submission and a narrowly scoped privacy prototype. It is not a general invoice-processing or legal-advice system.

- **No OCR for scans.** `/api/extract` uses `pypdf` text extraction. Image-only or scanned PDFs with no text layer are not OCR'd and may return unfound fields.
- **No automated legal interpretation.** The late-fee clause is a user-confirmed input. The system does not decide whether a clause is valid, enforceable, or applicable under a jurisdiction's law.
- **No TEE attestation is generated by the UI.** The UI displays the answers returned by the server's T3 invocation. It does not itself create, verify, or expose an attestation artifact.
- **Custodial keys.** The server operator can decrypt member keys. This is not self-custody.
- **Single-server JSON persistence.** `data/users.json` and `data/sessions.json` are synchronous local JSON stores. There is no replication, multi-process coordination, database failover, or horizontal scaling design.
- **In-memory pending OTP state.** Restarting the server during an OTP flow invalidates the pending flow; the user must request a new code.
- **Cluster time governs live results.** The contract uses the T3 cluster timestamp. The UI's `as_of` date is relevant to local/demo presentation and is not a live TEE override.
- **Paid invoices are handled locally.** In live mode a member-marked paid invoice does not generate a vault call; the UI labels that result as local rather than presenting it as a TEE answer.
- **Operational metering.** Each verification has a member-paid store and an agent invocation. Credits and agent balance are testnet resources, not production billing.
