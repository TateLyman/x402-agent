# X402 Payment Agent

A TypeScript client for the **x402 payment protocol** (v2) that handles HTTP-based micropayments using Fireblocks for signing. Available as a CLI and as an MCP server for Claude Desktop and other MCP clients.

Fireblocks gives you four layers of control over what the agent can spend — see [Secure deployment](#secure-deployment) for the recommended setup.

## Features

- Handles HTTP 402 Payment Required responses automatically
- Supports multiple transfer mechanisms:
  - **EIP-3009** — `TransferWithAuthorization` (USDC native)
  - **Permit2** — `PermitWitnessTransferFrom` (universal ERC-20, `exact` and `upto` schemes)
- **Payment Instruction Integrity** — verifies the 402 response body against the facilitator's `did:web` signing key before paying
- Gasless signing via Fireblocks (EIP-712 typed data, no on-chain tx from the client)
- Parses `PAYMENT-RESPONSE` settlement receipts
- Available as CLI and MCP server

## Requirements

- Node.js 18+
- Fireblocks API account with a vault configured
- Sufficient token balance on the target network (e.g., USDC on Base)

## Setup

```bash
npm install
cp .env.example .env
# Edit .env with your Fireblocks credentials
```

Place your Fireblocks private key at the path referenced by `FIREBLOCKS_PRIVATE_KEY_PATH`.

### Environment variables

```env
FIREBLOCKS_API_KEY=your-api-key
FIREBLOCKS_VAULT_ACCOUNT_ID=32
FIREBLOCKS_PRIVATE_KEY_PATH=./.secrets/your-key.key

# Optional — payment mechanism preference (default: eip3009, falls back to permit2)
MECHANISM=eip3009            # or: permit2

# Optional — Payment Instruction Integrity (off by default)
VERIFY_INTEGRITY=true        # verify envelope if present; warn if missing/invalid
REQUIRE_INTEGRITY=true       # envelope MUST be present and valid, else abort

# Optional — merchant allowlist (off by default — agent will pay any URL it's given)
# Comma-separated list of allowed hosts. If set, the agent refuses to fetch or
# pay any URL whose host isn't in this list.
ALLOWED_MERCHANT_HOSTS=api.merchant.example.com,localhost:3010

# Optional — MCP human-in-the-loop confirmation (off by default)
# When true, the MCP pay-tools (x402_get_and_pay, x402_pay) refuse to pay
# unless called with confirmed=true. Use this when an untrusted LLM can
# invoke MCP tools.
REQUIRE_CONFIRM=true

# Optional — relax the built-in SSRF guard for local development.
# When true, the agent will permit URLs whose host resolves to private /
# loopback / link-local IPs (e.g. http://localhost:3010 in dev). Leave
# UNSET in production.
ALLOW_LOCAL_TARGETS=true
```

## Secure deployment

The agent never custodies keys — it asks Fireblocks to sign. Combine four controls so the agent can only spend what you've explicitly allowed, even if the host running it is compromised or an LLM driving it goes off-rails.

### 1. Provision a scoped Fireblocks API user (principle of least privilege)

Grant only the minimum permissions the agent actually needs. Create a dedicated API user in the Fireblocks Console — don't reuse a workspace-admin key. See the official Fireblocks guides on [creating a new API user](https://support.fireblocks.io/hc/en-us/articles/4407823826194-Adding-new-API-Users) and [best practices for choosing user roles](https://support.fireblocks.io/hc/en-us/articles/5254222799900-Best-practices-for-choosing-user-roles).

- **Role:** *Signer* (or any role limited to `Create Transaction` / signing operations). No policy edit, no user management, no workspace admin.
- **Vault scope:** restrict to a single dedicated vault used **only** for x402 spend. Keep its balance small — top it up as needed rather than parking your treasury there.
- **IP allowlist:** add the machine(s) that will run the agent.
- **CSR / API key fingerprint:** record both so you can rotate confidently.

### 2. Store the API credentials securely

The Fireblocks API key and its private signing key file are highly sensitive credentials.

- **API credentials must never be shared publicly** — not in commits, not in chat transcripts, not in screenshots.
- **Store the private key file with restricted access** (`chmod 600`), preferably outside the repo, and never bake it into a container image.

The agent reads two things: `FIREBLOCKS_API_KEY` (the API user ID, a UUID) and the path to the API user's private signing key (`FIREBLOCKS_PRIVATE_KEY_PATH`). Treat both like production secrets.

Recommended storage by environment:

| Environment | Storage |
|---|---|
| Local dev | `.env` (gitignored) + key file in `.secrets/` (gitignored). Restrict file mode: `chmod 600 .secrets/*.key .env`. |
| CI | Secrets injected as masked variables by the CI provider (GitHub Actions encrypted secrets, GitLab masked variables, etc.). Never echo them. |
| Server / container | Secrets manager (AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, HashiCorp Vault) mounted at runtime — not baked into the image. |
| Kubernetes | `Secret` resource mounted as a file, ideally backed by External Secrets Operator pulling from a secrets manager. |

Never commit `.env`, `.secrets/`, the API user PEM, or the rendered `.mcp.json` (the project's `.gitignore` already excludes these — keep it that way).

### 3. Enforce human-in-the-loop signing via the Fireblocks Policy Engine

This is the strongest control and the one most worth setting up. The [Fireblocks Policy Engine (TAP)](https://developers.fireblocks.com/docs/transaction-authorization-policy-tap) gates every signing request at the Fireblocks side — not in agent code — so it survives a compromise of the agent host or its API key. See the [Fireblocks rule parameters guide](https://support.fireblocks.io/hc/en-us/articles/7365877039004-Rule-parameters) for the full schema.

Recommended rules for an x402 agent vault:

- **Whitelist destinations.** Allow only the asset types and recipient addresses you expect (e.g. USDC on Base to specific facilitator settlement contracts). Deny everything else.
- **Per-tx amount cap** matched to a single x402 micropayment (e.g. ≤ 1 USDC).
- **Per-period velocity cap** (hourly / daily) matched to the agent's autonomous budget.
- **Designate a manual signer / approver above a threshold.** Configure the policy to require a designated approver for any transaction above your auto-sign threshold; approvals are pushed to the Fireblocks mobile app and enforced cryptographically by the policy, not by trust in the agent code. This is the canonical Fireblocks "human in the loop" pattern (same approach recommended by the [`fireblocks-mcp`](https://github.com/fireblocks/fireblocks-mcp) server).
- **2-eyes for any change to the policy itself** so a compromised admin can't widen the rules silently.

### 4. (Optional) Constrain the agent at the application layer

These are defense-in-depth — Policy Engine is still the source of truth. Useful for autonomous-agent flows where the URL or LLM context can't be trusted:

- **Fireblocks base-URL allowlist (on by default).** `FIREBLOCKS_BASE_URL` must be HTTPS under `*.fireblocks.io`. The Fireblocks SDK does not validate this URL itself, and its signed JWT only binds the request *path* — not the host — so an attacker who tampers with `FIREBLOCKS_BASE_URL` (via a poisoned `.env`, shell compromise, or CI env injection) could MITM the API channel and replay signed requests against the real Fireblocks within the 55s JWT validity window. For private / alternative endpoints, set `FIREBLOCKS_BASE_URL_ALLOWED_HOSTS=host1,host2` with the exact additional hostnames you trust.
- **SSRF guard (on by default).** Every outbound URL is validated before any request is made: non-`http`/`https` schemes are rejected, and IP literals or DNS results in private / loopback / link-local / metadata-range space (incl. `169.254.169.254`, GCP `metadata.google.internal`, Alibaba `100.100.100.200`, IPv6 `fc00::/7` / `fe80::/10` / `::1`) are blocked. HTTP redirects (`maxRedirects: 0`) are disabled so a 3xx can't bypass the upfront check. Set `ALLOW_LOCAL_TARGETS=true` only for local development.
- `ALLOWED_MERCHANT_HOSTS=host1,host2` — agent refuses any request whose host isn't in the comma-separated list. Recommended whenever the URL can come from an LLM or external feed. Complements the SSRF guard with a positive allowlist.
- `REQUIRE_CONFIRM=true` (MCP only) — the `x402_get_and_pay` tool returns a payment preview and refuses to sign until called again with `confirmed=true`. Use when an untrusted model can invoke MCP tools.
- `REQUIRE_INTEGRITY=true` — when the facilitator emits Payment Instruction Integrity envelopes, refuse to sign 402 responses that fail verification.
- Prefer Permit2 `exact` scheme over `upto` (see below).

## Permit2 `upto` vs `exact`

The agent supports two Permit2 schemes:

- **`exact`** — authorizes the merchant to pull **exactly** the amount in the 402 body. Recommended default.
- **`upto`** — authorizes the merchant to pull **up to** the amount in the 402 body (the actual debit is decided by the facilitator at settlement time).

`upto` is convenient for variable-cost endpoints (metered APIs, streaming) but means the merchant has discretion within the cap. Use `exact` unless you specifically need `upto` semantics, and pair `upto` with a tighter Policy Engine destination + amount rule.

The scheme is chosen by the server in the 402 `accepts[].scheme` field; integrators who want to refuse `upto` should add a check in their wrapper code or restrict via the Policy Engine.

## CLI Usage

Run the CLI directly with `npx` (no global install needed):

```bash
npx tsx src/index.ts
```

Or use the npm script:

```bash
npm run dev:cli
```

For a production build:

```bash
npm run build
node dist/index.js
```

## MCP Server

The MCP server exposes x402 functionality as tools for Claude Desktop and other MCP clients.

### 1. Build

```bash
npm install
npm run build
```

### 2. Configure Claude Desktop

Edit `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) — use **absolute paths**:

```json
{
  "mcpServers": {
    "x402-payment": {
      "command": "node",
      "args": [
        "/ABSOLUTE/PATH/TO/x402-agent/dist/mcp-server.js"
      ],
      "env": {
        "FIREBLOCKS_API_KEY": "your-api-key",
        "FIREBLOCKS_VAULT_ACCOUNT_ID": "32",
        "FIREBLOCKS_PRIVATE_KEY_PATH": "/ABSOLUTE/PATH/TO/x402-agent/.secrets/your-key.key",
        "VERIFY_INTEGRITY": "true"
      }
    }
  }
}
```

Windows config lives at `%APPDATA%\Claude\claude_desktop_config.json`, Linux at `~/.config/Claude/claude_desktop_config.json`.

Restart Claude Desktop to pick up the server.

### 3. Test with MCP Inspector (optional)

```bash
npx @modelcontextprotocol/inspector node dist/mcp-server.js
```

### Available MCP tools

| Tool | Purpose |
|---|---|
| `x402_get_and_pay` | GET a URL and automatically pay if it returns 402. Signs via Fireblocks and returns the protected resource. |
| `x402_get_payment_info` | Inspect payment requirements (amount, network, asset, payTo, scheme, transfer method) without paying or querying Fireblocks balances. |
| `http_get` | Plain GET for any URL (including localhost / internal endpoints). Suggests the x402 tools when it sees a 402. |
| `http_post` | Plain POST for any URL. Same 402 awareness as `http_get`. |

### Example prompts

```
Use x402_get_and_pay to fetch http://localhost:3010/get-gold
```

```
Use x402_get_payment_info to check what payment is required for http://localhost:3010/get-gold
```

## Payment Instruction Integrity

The agent can verify that the `PaymentRequired` body wasn't tampered with between the facilitator and the client.

- The facilitator emits a base64url-encoded envelope on `PaymentRequired.integrity` (also mirrored on the `X-402-Integrity` response header).
- The envelope is signed ES256 (P-256) and the key is resolved via `did:web`.
- Canonical bytes: `SHA-256( JCS({x402Version, accepts}) || "\n" || iat || "\n" || exp )`.
- `resource.url`, `error`, and `extensions` are intentionally excluded from the signed slice.

Enable with `VERIFY_INTEGRITY=true` (best-effort — warns if missing/invalid) or `REQUIRE_INTEGRITY=true` (strict — aborts if missing/invalid).

## Protocol Flow

1. **Initial Request** — Agent sends GET to the resource server.
2. **402 Payment Required** — Resource server returns a `PaymentRequired` JSON body with `accepts[]` payment options.
3. *(Optional)* **Integrity check** — Agent verifies the envelope against the facilitator's `did:web` key.
4. **Select mechanism** — Agent picks the first supported `accepts[]` entry (preference: `eip3009` → `permit2`; overridable via `MECHANISM`).
5. **Build & sign EIP-712** — Agent constructs typed data locally (EIP-3009 `TransferWithAuthorization` or Permit2 `PermitWitnessTransferFrom`) and signs via Fireblocks.
6. **Retry with signature** — Agent resends the GET with a `PAYMENT-SIGNATURE` header (base64-encoded payload). Resource server settles the payment and returns the resource with a `PAYMENT-RESPONSE` receipt header.

**Total round-trips: 2** (initial 402, retry with signature).

## Project Structure

```
x402-agent/
├── src/
│   ├── index.ts              # CLI entry point
│   ├── mcp-server.ts         # MCP server (x402 + plain http tools)
│   ├── HttpX402Service.ts    # Core HTTP + payment logic (EIP-3009, Permit2)
│   ├── FireblocksService.ts  # Fireblocks Web3 provider wrapper
│   └── IntegrityVerifier.ts  # Payment Instruction Integrity (did:web, ES256)
├── .secrets/                 # Fireblocks private keys (gitignored)
└── .env                      # Environment configuration
```

## Troubleshooting

| Issue | Cause | Solution |
|---|---|---|
| `no supported payment mechanism in accepts[]` | Server only offered ERC-7710 or another unsupported mechanism | Ensure the server offers `eip3009` or `permit2` |
| `integrity check failed` | Envelope expired, `did:web` unresolvable, or signature invalid | Check facilitator clock skew and DID doc availability; relax to `VERIFY_INTEGRITY` if not enforcing |
| `ERROR_TYPED_MESSAGE_TO_PROTECTED_7702_CONTRACT` | Fireblocks policy blocked the signature | Add a Typed Message Policy in Fireblocks that allows this typed data |
| Payment expired | Too slow between 402 and retry | Re-request to get a fresh 402; reduce Fireblocks signing latency |
| Invalid signature | Wrong domain/types/message | Verify `eip712_name` / `version` from `accepts[].extra`, and that chainId matches |

## References

- [EIP-3009: Transfer With Authorization](https://eips.ethereum.org/EIPS/eip-3009)
- [EIP-712: Typed structured data hashing and signing](https://eips.ethereum.org/EIPS/eip-712)
- [Permit2](https://github.com/Uniswap/permit2)
- [Fireblocks Web3 Provider](https://github.com/fireblocks/fireblocks-web3-provider)
