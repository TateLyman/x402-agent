import * as fs from "fs";
import { ethers } from "ethers";
import {
	FireblocksSDK,
	PeerType,
	TransactionOperation,
	TransactionResponse,
	TransactionStatus,
} from "fireblocks-sdk";

/**
 * EIP-712 Domain structure
 */
export interface EIP712Domain {
	name: string;
	version?: string;
	chainId: number;
	verifyingContract: string;
	salt?: string;
}

/**
 * EIP-712 Type definition (e.g., { name: "owner", type: "address" })
 */
export interface EIP712TypeProperty {
	name: string;
	type: string;
}

/**
 * Complete EIP-712 Typed Data structure
 */
export interface EIP712TypedData {
	domain: EIP712Domain;
	types: Record<string, EIP712TypeProperty[]>;
	message: Record<string, any>;
	primaryType?: string;
}

/**
 * EVM chain ID → Fireblocks native-asset identifier. EVM vaults share
 * a single secp256k1 key across chains, so any EVM asset works for
 * TYPED_MESSAGE signing — we just need an asset the vault has activated.
 * Override via FIREBLOCKS_ASSET_ID if your workspace uses custom ids.
 */
const CHAIN_TO_FIREBLOCKS_ASSET: Record<number, string> = {
	1: "ETH",
	8453: "BASECHAIN_ETH",
	84532: "BASECHAIN_ETH_TEST5",
	11155111: "ETH_TEST5",
	42161: "ETH-AETH",
	10: "ETH-OPT",
	137: "MATIC_POLYGON",
};

const POLL_INTERVAL_MS = 2_000;
const DEFAULT_SIGN_TIMEOUT_MS = 180_000;

/**
 * Allowlist for the Fireblocks REST API base URL.
 *
 * The Fireblocks SDK does NOT validate the base URL it's given (verified
 * against fireblocks-sdk@5.39.0). The signed JWT it produces binds only
 * the request path + body hash + a 55s-valid nonce — NOT the host. So an
 * attacker who can set FIREBLOCKS_BASE_URL (via .env tampering, shell
 * compromise, or CI env injection) can:
 *
 *   1. Receive every signed JWT the agent emits.
 *   2. Replay it against the real api.fireblocks.io within the 55s window
 *      (same path, same body, same signature — still valid).
 *   3. Tamper with responses before relaying them back to the agent —
 *      swap deposit addresses, change balances, silently approve
 *      TYPED_MESSAGE signing requests, etc.
 *
 * To prevent that, require the host to live under a Fireblocks-owned
 * domain over HTTPS. Regional endpoints (eu-api, eu2-api, sandbox-api,
 * us-east-1-api, etc.) all follow the `*.fireblocks.io` pattern, so a
 * suffix check is sufficient and forward-compatible with new regions.
 *
 * Non-default endpoints (private test infra, alternative regions, local
 * mock servers) can be allowed at runtime via the
 * FIREBLOCKS_BASE_URL_ALLOWED_HOSTS env var (comma-separated exact
 * hostnames). Operators set this in their own environment — keeping
 * non-public infrastructure naming out of the source tree.
 */
function validateFireblocksBaseUrl(raw: string): string {
	let u: URL;
	try {
		u = new URL(raw);
	} catch {
		throw new Error(
			`FIREBLOCKS_BASE_URL is not a valid URL: '${raw}'. Use https://api.fireblocks.io or a regional variant under *.fireblocks.io.`,
		);
	}
	if (u.protocol !== "https:") {
		throw new Error(
			`FIREBLOCKS_BASE_URL must use https (got '${u.protocol}'). Plaintext or non-HTTPS schemes would expose API credentials.`,
		);
	}
	const host = u.hostname.toLowerCase();
	if (host === "fireblocks.io" || host.endsWith(".fireblocks.io")) {
		return raw;
	}
	const extraRaw = process.env.FIREBLOCKS_BASE_URL_ALLOWED_HOSTS;
	if (extraRaw) {
		const extras = new Set(
			extraRaw.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean),
		);
		if (extras.has(host)) return raw;
	}
	throw new Error(
		`FIREBLOCKS_BASE_URL host '${host}' is not allowed. Default allowlist is *.fireblocks.io. ` +
			`To use a private / alternative endpoint, set FIREBLOCKS_BASE_URL_ALLOWED_HOSTS to a ` +
			`comma-separated list of permitted hostnames. This guards against base-URL poisoning ` +
			`attacks that could MITM the Fireblocks API channel.`,
	);
}

const TERMINAL_BAD: readonly string[] = [
	TransactionStatus.FAILED,
	TransactionStatus.REJECTED,
	TransactionStatus.CANCELLED,
	TransactionStatus.BLOCKED,
	TransactionStatus.TIMEOUT,
];

/**
 * Talks to Fireblocks directly via the REST SDK — no RPC, no web3
 * provider. Only does what the x402 agent needs:
 *
 *   1. Resolve the vault's deposit address for the target chain.
 *   2. Sign EIP-712 typed data via a TYPED_MESSAGE transaction.
 *
 * The web3-provider wrapper isn't used because it spins up a
 * JsonRpcProvider on init — and when the RPC is unreachable, ethers
 * retries `detectNetwork` in a tight loop forever. Pure signing
 * doesn't need chain reads.
 */
export class FireblocksService {
	private sdk?: FireblocksSDK;
	private vaultAccountId?: string;
	private assetId?: string;
	private walletAddress?: string;
	private supportedAssetsCache?: any[];

	async initialize(chainId: number): Promise<void> {
		const apiKey = process.env.FIREBLOCKS_API_KEY;
		const vaultAccountId = process.env.FIREBLOCKS_VAULT_ACCOUNT_ID || "0";
		const privateKeyPath = process.env.FIREBLOCKS_PRIVATE_KEY_PATH || "";
		const baseUrl = validateFireblocksBaseUrl(
			process.env.FIREBLOCKS_BASE_URL || "https://api.fireblocks.io",
		);

		if (!apiKey) throw new Error("FIREBLOCKS_API_KEY not set in .env");
		if (!fs.existsSync(privateKeyPath)) {
			throw new Error(`Fireblocks private key not found at: ${privateKeyPath}`);
		}

		const assetId = process.env.FIREBLOCKS_ASSET_ID || CHAIN_TO_FIREBLOCKS_ASSET[chainId];
		if (!assetId) {
			throw new Error(
				`no Fireblocks asset mapping for chain ${chainId}. ` +
					`Set FIREBLOCKS_ASSET_ID explicitly.`,
			);
		}

		const pem = fs.readFileSync(privateKeyPath, "utf-8");
		this.sdk = new FireblocksSDK(pem, apiKey, baseUrl);
		this.vaultAccountId = vaultAccountId;
		this.assetId = assetId;

		console.error(`   Using Vault Account ID: ${vaultAccountId}`);
		console.error(`   Chain ${chainId} → Fireblocks asset ${assetId}`);

		const addrs = await this.sdk.getDepositAddresses(vaultAccountId, assetId);
		const addr = addrs?.[0]?.address;
		if (!addr) {
			throw new Error(
				`no deposit address for vault ${vaultAccountId} asset ${assetId}. ` +
					`Activate the wallet first (see scripts/activate-vault.ts in the facilitator repo).`,
			);
		}
		this.walletAddress = addr;
	}

	async getWalletAddress(): Promise<string> {
		if (!this.walletAddress) throw new Error("FireblocksService not initialized");
		return this.walletAddress;
	}

	/**
	 * Return the vault's balance for an ERC-20 token on a given chain, in
	 * smallest units. Resolves the Fireblocks asset id by matching the
	 * token's contract address against getSupportedAssets. Returns a
	 * `reason` string instead of throwing when the lookup can't be
	 * completed, so callers can fail-open.
	 */
	async getTokenBalance(
		chainId: number,
		tokenAddress: string,
	): Promise<{ balance?: bigint; reason?: string }> {
		if (!this.sdk || !this.vaultAccountId) {
			return { reason: "FireblocksService not initialized" };
		}
		const nativeAsset = CHAIN_TO_FIREBLOCKS_ASSET[chainId];
		if (!nativeAsset) {
			return { reason: `no Fireblocks nativeAsset mapping for chain ${chainId}` };
		}
		try {
			if (!this.supportedAssetsCache) {
				this.supportedAssetsCache = (await this.sdk.getSupportedAssets()) as any[];
			}
			const normalized = tokenAddress.toLowerCase();
			const match = this.supportedAssetsCache.find(
				(a) =>
					a?.nativeAsset === nativeAsset &&
					typeof a?.contractAddress === "string" &&
					a.contractAddress.toLowerCase() === normalized,
			);
			if (!match) {
				return { reason: `no Fireblocks asset for ${nativeAsset}/${tokenAddress}` };
			}
			// Force an on-chain refresh so we don't pick based on a stale
			// cached balance. Ignore refresh errors — getVaultAccountAsset
			// will surface the actual state.
			try {
				await this.sdk.refreshVaultAssetBalance(this.vaultAccountId, match.id);
			} catch {}
			let va: any;
			try {
				va = await this.sdk.getVaultAccountAsset(this.vaultAccountId, match.id);
			} catch (e: any) {
				// 404 = asset isn't activated in this vault → balance is 0.
				// Not a fail-open case: the caller should treat this as
				// unfunded so auto-pick doesn't choose an unsignable chain.
				if (e?.response?.status === 404) {
					return { balance: 0n, reason: `${match.id} not activated in vault` };
				}
				throw e;
			}
			const totalStr: string = va?.total ?? "0";
			const decimals: number = typeof match.decimals === "number" ? match.decimals : 18;
			return { balance: ethers.parseUnits(totalStr, decimals) };
		} catch (e: any) {
			return { reason: `fireblocks error: ${e?.message ?? e}` };
		}
	}

	/**
	 * Sign EIP-712 typed data. Submits a TYPED_MESSAGE transaction to
	 * Fireblocks, polls until it completes (TAP-auto-approved), and
	 * returns a 65-byte Ethereum signature hex (r||s||v).
	 */
	async signTypedData(data: EIP712TypedData): Promise<string> {
		if (!this.sdk || !this.vaultAccountId || !this.assetId) {
			throw new Error("FireblocksService not initialized");
		}

		// Use ethers' canonical eth_signTypedData_v4 payload — includes
		// EIP712Domain in types with fields in the exact order Fireblocks'
		// EIP-712 signer expects (matches MetaMask + ethers verifiers).
		const typesNoDomain = { ...data.types };
		delete typesNoDomain.EIP712Domain;
		const payload = ethers.TypedDataEncoder.getPayload(
			data.domain,
			typesNoDomain,
			data.message,
		);
		const content = payload;
		const primaryType = payload.primaryType;

		console.error(`   Signing ${primaryType} via Fireblocks TYPED_MESSAGE…`);

		const tx = await this.sdk.createTransaction({
			operation: TransactionOperation.TYPED_MESSAGE,
			assetId: this.assetId,
			source: { type: PeerType.VAULT_ACCOUNT, id: this.vaultAccountId },
			note: "x402 agent — EIP-712 payment authorization",
			extraParameters: {
				rawMessageData: {
					messages: [{ content, type: "EIP712", index: 0 }],
				},
			},
		});
		if (!tx.id) throw new Error("Fireblocks createTransaction returned no id");

		console.error(`   tx id: ${tx.id}`);
		const signed = await this.pollUntilTerminal(tx.id);
		const sig = signed.signedMessages?.[0]?.signature;
		if (!sig?.fullSig) {
			throw new Error(`Fireblocks tx ${tx.id} completed without a signature`);
		}

		// Fireblocks returns r||s in fullSig (64 bytes) and v separately.
		// Normalize v to 27/28 for EIP-712 (non-EIP-155 v).
		const rawV = sig.v ?? 0;
		const v = rawV < 27 ? rawV + 27 : rawV;
		const vHex = v.toString(16).padStart(2, "0");
		return `0x${sig.fullSig}${vHex}`;
	}

	private async pollUntilTerminal(txId: string): Promise<TransactionResponse> {
		const deadline = Date.now() + DEFAULT_SIGN_TIMEOUT_MS;
		let lastStatus = "";
		while (Date.now() < deadline) {
			const tx = await this.sdk!.getTransactionById(txId);
			if (tx.status !== lastStatus) {
				console.error(`   tx ${txId} → ${tx.status}`);
				lastStatus = tx.status;
			}
			if (tx.status === TransactionStatus.COMPLETED) return tx;
			if (TERMINAL_BAD.includes(tx.status)) {
				throw new Error(
					`Fireblocks tx ${txId} ${tx.status}${tx.subStatus ? ` (${tx.subStatus})` : ""}` +
						`${tx.errorDescription ? `: ${tx.errorDescription}` : ""}`,
				);
			}
			await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
		}
		throw new Error(
			`Fireblocks tx ${txId} timed out after ${DEFAULT_SIGN_TIMEOUT_MS / 1000}s`,
		);
	}
}
