// PrivateProof server — per-user identity, custodial keys, enclave verification.
// The T3 SDK stays server-side only. The browser receives exactly
// { is_overdue, days_late_bucket, late_fee_clause_applies } from /api/verify.
//
// Custodial limitation (stated in UI + README): user private keys are held by
// this server, AES-256-GCM encrypted at rest. The operator can decrypt them.
// Keys are never logged, never returned, never in a browser bundle.
//
// Run: npm run dev  (tsx --env-file=.env src/server.ts)
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { appendFileSync, readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { randomBytes, createCipheriv, createDecipheriv } from "node:crypto";
import { extname, join, normalize, resolve, sep } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { Wallet } from "ethers";
import {
  T3nClient,
  getNodeUrl,
  invoke,
  setEnvironment,
  loadWasmComponent,
  resolveTrustAnchor,
  eth_get_address,
  metamask_sign,
  createEthAuthInput,
  fanOutGrant,
  readOnlyScopes,
  createOrgDataClientFromSession,
  SessionExpiredError,
  OtpRateLimitedError,
  type BoundGrant,
} from "@terminal3/t3n-sdk";

setEnvironment("testnet"); // explicit target cluster; getNodeUrl() follows this

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const PUBLIC_DIR = join(ROOT, "public");
const EVENTS_FILE = join(ROOT, "events.jsonl");
const ENV_PATH = join(ROOT, ".env");
const DATA_DIR = join(ROOT, "data");
const USERS_F = join(DATA_DIR, "users.json");
const SESS_F = join(DATA_DIR, "sessions.json");
const PORT = Number(process.env.PORT) || 4173;
const SESSION_TTL_MS = 7 * 86_400_000;
const COOKIE = "pp_sid";
const execFileAsync = promisify(execFile);

for (const name of ["T3N_API_KEY", "AGENT_API_KEY", "ORG_DID", "AGENT_DID", "CONTRACT_ID", "CONTRACT_VERSION"]) {
  if (!process.env[name]) {
    console.error(`Missing ${name} in .env — refusing to start.`);
    process.exit(1);
  }
}
const AGENT_DID = process.env.AGENT_DID!;
const ORG_DID = process.env.ORG_DID!;
const CONTRACT_ID = Number(process.env.CONTRACT_ID);
const CONTRACT_VERSION = process.env.CONTRACT_VERSION!;

// --- encryption at rest -----------------------------------------------------
function persistEnv(vals: Record<string, string>) {
  let txt = existsSync(ENV_PATH) ? readFileSync(ENV_PATH, "utf8") : "";
  for (const [k, v] of Object.entries(vals)) {
    const re = new RegExp(`^${k}=.*$`, "m");
    if (re.test(txt)) txt = txt.replace(re, `${k}=${v}`);
    else txt += (txt === "" || txt.endsWith("\n") ? "" : "\n") + `${k}=${v}\n`;
  }
  writeFileSync(ENV_PATH, txt);
}
if (!process.env.DATA_ENC_KEY) {
  const k = randomBytes(32).toString("hex");
  persistEnv({ DATA_ENC_KEY: k });
  process.env.DATA_ENC_KEY = k;
  console.log("DATA_ENC_KEY generated once and stored in .env (value never printed).");
}
const ENC_KEY = Buffer.from(process.env.DATA_ENC_KEY!, "hex");
if (ENC_KEY.length !== 32) {
  console.error("DATA_ENC_KEY must be 32 bytes (64 hex chars) — refusing to start.");
  process.exit(1);
}
type EncBlob = { iv: string; tag: string; ct: string };
function encryptKey(plain: string): EncBlob {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", ENC_KEY, iv);
  const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return { iv: iv.toString("base64"), tag: c.getAuthTag().toString("base64"), ct: ct.toString("base64") };
}
function decryptKey(enc: EncBlob): string {
  const d = createDecipheriv("aes-256-gcm", ENC_KEY, Buffer.from(enc.iv, "base64"));
  d.setAuthTag(Buffer.from(enc.tag, "base64"));
  return Buffer.concat([d.update(Buffer.from(enc.ct, "base64")), d.final()]).toString("utf8");
}

// --- JSON store (data/, git-ignored) ----------------------------------------
mkdirSync(DATA_DIR, { recursive: true });
type UserRec = {
  did: string;
  email: string;
  encKey: EncBlob;
  grants: { member: boolean; org: boolean };
  admitted: boolean;
  createdAt: string;
};
let users: Record<string, UserRec> = existsSync(USERS_F) ? JSON.parse(readFileSync(USERS_F, "utf8")) : {};
let sessions: Record<string, { did: string; expiresAt: number }> = existsSync(SESS_F) ? JSON.parse(readFileSync(SESS_F, "utf8")) : {};
function saveUsers() { writeFileSync(USERS_F, JSON.stringify(users, null, 2)); }
function saveSessions() { writeFileSync(SESS_F, JSON.stringify(sessions, null, 2)); }
function findByEmail(email: string): UserRec | undefined {
  const e = email.toLowerCase();
  return Object.values(users).find((u) => u.email.toLowerCase() === e);
}

class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

// --- SDK bootstrap ----------------------------------------------------------
let wasmComponent: Awaited<ReturnType<typeof loadWasmComponent>>;
let trustAnchor: Awaited<ReturnType<typeof resolveTrustAnchor>>;
let admin: { client: T3nClient; did: string }; // tenant session: org-edge setup ONLY, never verify
let orgData: ReturnType<typeof createOrgDataClientFromSession>;
let contractName: string;

function makeClient(privateKey: string): T3nClient {
  const address = eth_get_address(privateKey);
  return new T3nClient({
    trustAnchor,
    wasmComponent,
    handlers: { EthSign: metamask_sign(address, undefined, privateKey) },
  });
}
async function authenticateClient(client: T3nClient, privateKey: string): Promise<string> {
  await client.handshake();
  // The DID is platform-assigned by authenticate() — never derived locally.
  return (await client.authenticate(createEthAuthInput(eth_get_address(privateKey)))).value;
}
async function initSdk() {
  wasmComponent = await loadWasmComponent();
  trustAnchor = await resolveTrustAnchor("testnet");
  const client = makeClient(process.env.T3N_API_KEY!);
  const did = await authenticateClient(client, process.env.T3N_API_KEY!);
  admin = { client, did };
  orgData = createOrgDataClientFromSession(client, getNodeUrl());
  contractName = `z:${did.split(":")[2]}:vault`;
}

// Per-user clients, cached in memory; re-authenticated from the encrypted key
// on session expiry. Plaintext keys exist only here, never on disk or the wire.
const userClients = new Map<string, T3nClient>();
async function getUserClient(did: string): Promise<T3nClient> {
  const cached = userClients.get(did);
  if (cached) return cached;
  const u = users[did];
  if (!u) throw new HttpError(401, "Unknown account — sign in again.");
  const key = decryptKey(u.encKey);
  const client = makeClient(key);
  await authenticateClient(client, key);
  userClients.set(did, client);
  return client;
}
async function withUserClient<T>(did: string, fn: (c: T3nClient) => Promise<T>): Promise<T> {
  const client = await getUserClient(did);
  try {
    return await fn(client);
  } catch (e) {
    if (e instanceof SessionExpiredError) {
      userClients.delete(did);
      const fresh = await getUserClient(did);
      return await fn(fresh);
    }
    throw e;
  }
}

// --- pending signups (OTP state is session-scoped: keep the client alive) ----
type Pending = {
  client: T3nClient;
  did: string;
  privateKey: string;
  email: string;
  profile: { first_name: string; last_name: string; email_address: string; country_of_residence: string };
  flow: "signup" | "signin";
  isNewProfile?: boolean;
  expiresAt: number;
};
const pending = new Map<string, Pending>();
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of pending) if (v.expiresAt < now) pending.delete(k);
}, 60_000).unref();

// --- sessions / cookies ------------------------------------------------------
function parseCookies(req: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (req.headers.cookie ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
function sessionDid(req: IncomingMessage): string | null {
  const sid = parseCookies(req)[COOKIE];
  if (!sid) return null;
  const s = sessions[sid];
  if (!s || s.expiresAt < Date.now()) {
    if (s) { delete sessions[sid]; saveSessions(); }
    return null;
  }
  return s.did;
}
function createSession(res: ServerResponse, did: string) {
  const sid = randomBytes(32).toString("hex");
  sessions[sid] = { did, expiresAt: Date.now() + SESSION_TTL_MS };
  saveSessions();
  // Secure omitted: localhost HTTP demo. SameSite=Lax + HttpOnly.
  res.setHeader("Set-Cookie", `${COOKIE}=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_MS / 1000}`);
}

// --- delegation (check only; idempotent) -------------------------------------
async function ensureMemberGrant(userClient: T3nClient) {
  const grantBase = { grantee: AGENT_DID, contract_id: contractName, scopes: [], allowed_hosts: [] };
  await userClient.updateMemberDelegation(fanOutGrant<BoundGrant>(grantBase, ["check"]));
}
async function ensureOrgGrant() {
  // setDelegation is a FULL per-contract replacement — read first, keep other rows.
  let rows: BoundGrant[] = [];
  try { rows = (await orgData.getDelegation({ orgDid: ORG_DID, contractId: contractName })).grants; } catch { /* no entry yet */ }
  const kept = rows.filter((g) => !(g.grantee === AGENT_DID && g.function === "check"));
  await orgData.setDelegation({
    orgDid: ORG_DID,
    contractId: contractName,
    grants: [...kept, { grantee: AGENT_DID, function: "check", scopes: readOnlyScopes(["vault"]) }],
  });
}

// --- events ------------------------------------------------------------------
function logEvent(event: Record<string, unknown>) {
  // Member DID on every call; no amounts, dates, references, emails or keys.
  appendFileSync(EVENTS_FILE, JSON.stringify({ ts: new Date().toISOString(), ...event }) + "\n");
}

function sendJson(res: ServerResponse, status: number, body: unknown) {
  const data = JSON.stringify(body);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Content-Length": Buffer.byteLength(data) });
  res.end(data);
}

function readRawBody(req: IncomingMessage, maxBytes = 15_000_000): Promise<Buffer> {
  return new Promise((resolvePromise, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > maxBytes) { reject(new HttpError(413, "invoice PDF is too large")); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => resolvePromise(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function invoiceFileFromMultipart(contentType: string, body: Buffer): { filename: string; bytes: Buffer } {
  const match = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(contentType);
  if (!match) throw new HttpError(400, "multipart form data is required");
  const boundary = Buffer.from(`--${match[1] || match[2]}`);
  for (let offset = 0; offset < body.length;) {
    const start = body.indexOf(boundary, offset);
    if (start < 0) break;
    const partStart = start + boundary.length;
    if (body.subarray(partStart, partStart + 2).toString() === "--") break;
    const headerStart = partStart + 2;
    const headerEnd = body.indexOf(Buffer.from("\r\n\r\n"), headerStart);
    if (headerEnd < 0) break;
    const headers = body.subarray(headerStart, headerEnd).toString("utf8");
    const dataStart = headerEnd + 4;
    const next = body.indexOf(boundary, dataStart);
    if (next < 0) break;
    const dataEnd = Math.max(dataStart, next - 2);
    const name = /name="([^"]+)"/i.exec(headers)?.[1];
    const filename = /filename="([^"]*)"/i.exec(headers)?.[1] || "invoice.pdf";
    if (name === "invoice") return { filename, bytes: body.subarray(dataStart, dataEnd) };
    offset = next;
  }
  throw new HttpError(400, "invoice PDF field is required");
}

async function handleExtract(req: IncomingMessage, res: ServerResponse) {
  const contentType = String(req.headers["content-type"] || "");
  if (!/multipart\/form-data/i.test(contentType)) throw new HttpError(400, "Send the invoice as multipart form data.");
  const upload = invoiceFileFromMultipart(contentType, await readRawBody(req));
  if (!/\.pdf$/i.test(upload.filename)) throw new HttpError(415, "Only invoice PDF files are supported.");
  const tempPath = join(tmpdir(), `privateproof-invoice-${randomBytes(12).toString("hex")}.pdf`);
  try {
    writeFileSync(tempPath, upload.bytes, { mode: 0o600 });
    const script = join(ROOT, "src", "extract_pdf.py");
    const { stdout } = await execFileAsync(process.env.PYTHON || "python3", [script, tempPath], { maxBuffer: 1_000_000 });
    let result: unknown;
    try { result = JSON.parse(stdout); } catch { throw new HttpError(422, "Could not extract readable PDF text."); }
    sendJson(res, 200, result);
  } finally {
    try { await import("node:fs/promises").then(({ unlink }) => unlink(tempPath)); } catch { /* already absent */ }
  }
}
function sdkError(e: any): { status: number; body: Record<string, unknown> } {
  const message = e?.detail || e?.message || String(e);
  const status = e instanceof HttpError ? e.status : e instanceof OtpRateLimitedError ? 429 : 502;
  return { status, body: { error: message, ...(e?.reason ? { reason: e.reason } : {}), ...(e?.requestId ? { requestId: e.requestId } : {}) } };
}

// --- payload mapping (unchanged contract semantics) --------------------------
function isValidDate(s: unknown): s is string {
  if (typeof s !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const [y, m, d] = s.split("-").map(Number);
  if (m < 1 || m > 12 || d < 1) return false;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  return d <= [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];
}
let fallbackReference = 0;
function checkReference() {
  const d = new Date();
  const ymd = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, "0")}${String(d.getDate()).padStart(2, "0")}`;
  fallbackReference += 1;
  return `CHECK-${ymd}-${fallbackReference}`;
}
function mapPayload(body: any) {
  const inv = body?.invoice;
  const terms = body?.contract_terms;
  if (!inv || typeof inv !== "object") throw new HttpError(400, "invoice is required");
  if (!isValidDate(inv.due_on)) throw new HttpError(400, "invoice.due_on must be a valid YYYY-MM-DD date");
  const review = terms?.late_fee_clause_review;
  if (review !== "unsure" && review !== "yes" && review !== "no") {
    throw new HttpError(400, 'contract_terms.late_fee_clause_review must be "unsure", "yes" or "no"');
  }
  if (inv.amount_cents != null && (!Number.isInteger(inv.amount_cents) || inv.amount_cents < 0)) throw new HttpError(400, "invoice.amount_cents must be a non-negative integer");
  if (inv.currency != null && (typeof inv.currency !== "string" || !/^[A-Z]{3}$/.test(inv.currency))) throw new HttpError(400, "invoice.currency must be a three-letter uppercase code");
  if (terms?.grace_days != null && (!Number.isInteger(terms.grace_days) || terms.grace_days < 0)) throw new HttpError(400, "contract_terms.grace_days must be a non-negative integer");
  const record = {
    invoice: { reference: typeof inv.reference === "string" && inv.reference.trim() ? inv.reference.trim() : checkReference(), amount_cents: inv.amount_cents ?? null, currency: inv.currency ?? null, due_on: inv.due_on },
    contract_terms: { late_fee_clause: review === "yes", grace_days: terms?.grace_days ?? null },
  };
  const rules = { is_overdue: true, days_late_bucket: true, ...(review !== "unsure" ? { late_fee_clause_applies: true } : {}) };
  return { record, rules, review };
}

// --- handlers ----------------------------------------------------------------
async function beginOtp(body: any, res: ServerResponse, flow: "signup" | "signin") {
  const email = String(body?.email ?? "").trim();
  const firstName = String(body?.firstName ?? "PrivateProof").trim();
  const lastName = String(body?.lastName ?? "User").trim();
  const country = String(body?.country ?? "GB").trim().toUpperCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new HttpError(400, "A valid email is required.");
  if (flow === "signup" && (!firstName || !lastName)) throw new HttpError(400, "First and last name are required for the testnet profile.");
  if (flow === "signup" && !/^[A-Z]{2}$/.test(country)) throw new HttpError(400, "Country must be a 2-letter code, e.g. GB.");

  const existing = findByEmail(email);
  const privateKey = existing ? decryptKey(existing.encKey) : Wallet.createRandom().privateKey; // encrypted after OTP
  const client = makeClient(privateKey);
  const did = await authenticateClient(client, privateKey);
  let req;
  try {
    req = await client.otpRequest({ emailChannel: { emailAddress: email } });
  } catch (e) {
    logEvent({ event: flow, actor: did, outcome: "error", reason: (e as any)?.message });
    throw e;
  }
  const token = randomBytes(24).toString("hex");
  pending.set(token, {
    client, did, privateKey, email,
    profile: { first_name: firstName, last_name: lastName, email_address: email, country_of_residence: country },
    flow, isNewProfile: req.isNewProfile,
    expiresAt: (req.expiresAtSec ?? Math.floor(Date.now() / 1000) + 300) * 1000,
  });
  logEvent({ event: flow, actor: did, outcome: "otp-sent", isNewProfile: req.isNewProfile });
  sendJson(res, 200, { signupToken: token, did, expiresAtSec: req.expiresAtSec, isNewProfile: req.isNewProfile });
}

async function handleSignup(body: any, res: ServerResponse) { return beginOtp(body, res, "signup"); }

async function handleSignupOtp(body: any, res: ServerResponse) {
  const token = String(body?.signupToken ?? "");
  const code = String(body?.code ?? "").trim();
  const p = pending.get(token);
  if (!p || p.expiresAt < Date.now()) throw new HttpError(400, "Signup session expired — start again.");
  if (!/^\d{4,8}$/.test(code)) throw new HttpError(400, "Enter the numeric code from the email.");

  const ver = await p.client.otpVerify({ otpCode: code, request: { emailChannel: { emailAddress: p.email } } });
  if (ver.status) throw new HttpError(400, `Code not accepted (${ver.status}). Request a new code.`);

  let did = p.did;
  if (ver.mergeSuggestion) {
    await p.client.mergeProfiles(ver.mergeSuggestion.existingDid);
    did = ver.mergeSuggestion.existingDid;
  }
  const up = await p.client.submitUserInput({ profile: p.profile, becomeDevTenant: true });
  const admit = up.tenantAdmit;
  if (p.isNewProfile && (!admit || admit.status === "refused")) {
    logEvent({ event: "self-admit", actor: did, outcome: "refused", tenantAdmit: admit });
    throw new HttpError(502, `Testnet admission refused: ${JSON.stringify(admit ?? null)}`);
  }
  const granted = Number(admit?.grantedCredits ?? 0);
  if (p.isNewProfile && !(granted > 0)) {
    logEvent({ event: "self-admit", actor: did, outcome: "zero-credits", tenantAdmit: admit });
    throw new HttpError(502, "Admission granted no credits — stopping.");
  }

  users[did] = {
    did, email: p.email, encKey: encryptKey(p.privateKey),
    grants: { member: false, org: false }, admitted: true, createdAt: new Date().toISOString(),
  };
  saveUsers();
  await ensureMemberGrant(p.client);
  await ensureOrgGrant();
  users[did].grants = { member: true, org: true };
  saveUsers();
  pending.delete(token);
  userClients.set(did, p.client);
  createSession(res, did);
  logEvent({ event: p.flow, actor: did, grantedCredits: granted, outcome: "success" });
  logEvent({ event: "grant", actor: did, grantee: AGENT_DID, contract: contractName, function: "check", outcome: "success" });
  sendJson(res, 200, { did, credits: granted / 1_000_000 });
}

async function handleSignin(body: any, res: ServerResponse) {
  return beginOtp(body, res, "signin");
}

async function handleSigninOtp(body: any, res: ServerResponse) {
  return handleSignupOtp(body, res);
}

async function handleMe(req: IncomingMessage, res: ServerResponse) {
  const did = sessionDid(req);
  if (!did) throw new HttpError(401, "Sign in required — no session.");
  const u = users[did];
  const bal = await withUserClient(did, (c) => c.getBalance());
  sendJson(res, 200, { did, email: u?.email, credits: bal.available / 1_000_000, admitted: u?.admitted ?? false });
}

async function handleVerify(req: IncomingMessage, body: any, res: ServerResponse) {
  const did = sessionDid(req);
  // Session DID ONLY. No session → 401. Never a tenant fallback.
  if (!did) throw new HttpError(401, "Sign in required — no session.");
  const { record, rules, review } = mapPayload(body);
  // store is self-only and caller-paid: it runs on the USER's session.
  await withUserClient(did, (c) =>
    c.executeAndDecode({ contract_id: contractName, contract_version: CONTRACT_VERSION, function_name: "store", input: record }),
  );
  logEvent({ event: "store", actor: did, contract: contractName, function: "store", outcome: "success" });
  const result = await invoke<{ answers: Record<string, boolean | string> }>({
    baseUrl: getNodeUrl(),
    apiKey: process.env.AGENT_API_KEY!,
    request: { contract_id: contractName, contract_version: CONTRACT_VERSION, function_name: "check", pii_did: did, input: { rules } },
  });
  const a = result?.answers;
  if (
    typeof a?.is_overdue !== "boolean" ||
    typeof a?.days_late_bucket !== "string" ||
    (review !== "unsure" && typeof a?.late_fee_clause_applies !== "boolean")
  ) {
    throw new HttpError(502, "vault response missing expected predicate answers");
  }
  const out = {
    is_overdue: a.is_overdue,
    days_late_bucket: a.days_late_bucket,
    late_fee_clause_applies: review === "unsure" ? null : (a.late_fee_clause_applies as boolean),
  };
  logEvent({ event: "api-verify", agent: AGENT_DID, org: ORG_DID, pii_did: did, contract: contractName, ...out, outcome: "success" });
  sendJson(res, 200, out);
}

async function handleGrantToggle(req: IncomingMessage, res: ServerResponse, grant: boolean) {
  const did = sessionDid(req);
  if (!did) throw new HttpError(401, "Sign in required — no session.");
  if (grant) {
    await withUserClient(did, (c) => ensureMemberGrant(c));
  } else {
    await withUserClient(did, (c) => c.removeMemberDelegationGrants([{ grantee: AGENT_DID, contract_id: contractName }]));
  }
  if (users[did]) { users[did].grants.member = grant; saveUsers(); }
  logEvent({ event: grant ? "grant" : "revoke", actor: did, grantee: AGENT_DID, contract: contractName, function: "check", outcome: "success" });
  sendJson(res, 200, { did, memberGrant: grant });
}

function readJsonBody(req: IncomingMessage): Promise<any> {
  return new Promise((resolvePromise, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > 1_000_000) {
        reject(new HttpError(413, "request body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      try { resolvePromise(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}")); }
      catch { reject(new HttpError(400, "request body must be valid JSON")); }
    });
    req.on("error", reject);
  });
}

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml",
  ".png": "image/png", ".jpg": "image/jpeg", ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8", ".wasm": "application/wasm",
};
async function serveStatic(pathname: string, res: ServerResponse, headOnly: boolean) {
  let rel: string;
  try { rel = decodeURIComponent(pathname); } catch { throw new HttpError(400, "bad path encoding"); }
  rel = rel === "/" ? "index.html" : rel.replace(/^\/+/, "");
  const file = normalize(join(PUBLIC_DIR, rel));
  if (file !== PUBLIC_DIR && !file.startsWith(PUBLIC_DIR + sep)) throw new HttpError(403, "forbidden");
  try {
    const s = await stat(file);
    if (!s.isFile()) throw new Error("not a file");
    const data = await readFile(file);
    res.writeHead(200, { "Content-Type": TYPES[extname(file).toLowerCase()] ?? "application/octet-stream", "Content-Length": data.length });
    res.end(headOnly ? undefined : data);
  } catch {
    sendJson(res, 404, { error: "not found" });
  }
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://localhost:${PORT}`);
  const p = url.pathname;
  try {
    if (req.method === "POST" && p === "/api/extract") {
      try { await handleExtract(req, res); }
      catch (e: any) { const { status, body } = sdkError(e); sendJson(res, status, body); }
      return;
    }
    if (req.method === "POST" && p.startsWith("/api/")) {
      const body = await readJsonBody(req);
      try {
        if (p === "/api/signup") await handleSignup(body, res);
        else if (p === "/api/signup/otp") await handleSignupOtp(body, res);
        else if (p === "/api/signin") await handleSignin(body, res);
        else if (p === "/api/signin/otp") await handleSigninOtp(body, res);
        else if (p === "/api/verify") await handleVerify(req, body, res);
        else if (p === "/api/grants/revoke") await handleGrantToggle(req, res, false);
        else if (p === "/api/grants/grant") await handleGrantToggle(req, res, true);
        else if (p === "/api/logout") {
          const sid = parseCookies(req)[COOKIE];
          if (sid && sessions[sid]) { delete sessions[sid]; saveSessions(); }
          res.setHeader("Set-Cookie", `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`);
          sendJson(res, 200, { ok: true });
        } else sendJson(res, 404, { error: "unknown endpoint" });
      } catch (e: any) {
        const { status, body: errBody } = sdkError(e);
        const did = sessionDid(req);
        if (p === "/api/verify" || p === "/api/signup" || p === "/api/signup/otp") {
          logEvent({ event: p.slice(5).replace(/\//g, "-"), actor: did ?? undefined, outcome: "error", reason: errBody.error });
        }
        sendJson(res, status, errBody);
      }
      return;
    }
    if (req.method === "GET" && p === "/api/me") {
      try { await handleMe(req, res); }
      catch (e: any) { const { status, body } = sdkError(e); sendJson(res, status, body); }
      return;
    }
    if (req.method === "GET" || req.method === "HEAD") {
      await serveStatic(p, res, req.method === "HEAD");
      return;
    }
    sendJson(res, 405, { error: "method not allowed" });
  } catch (e: any) {
    const status = e instanceof HttpError ? e.status : 500;
    sendJson(res, status, { error: e?.message || "internal error" });
  }
});

await initSdk();
server.listen(PORT, "127.0.0.1", () => {
  console.log(`PrivateProof server on http://localhost:${PORT} (contract id ${CONTRACT_ID}, v${CONTRACT_VERSION}; per-user identity enabled)`);
});
