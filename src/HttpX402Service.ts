import axios from "axios";
import { randomBytes } from "crypto";
import { ethers } from "ethers";
import { FireblocksService, EIP712TypedData } from "./FireblocksService.js";
import { verifyIntegrity } from "./IntegrityVerifier.js";
import { validateUrlSafety } from "./UrlSafety.js";

/**
 * Default axios options for every outbound request. `maxRedirects: 0`
 * is part of the SSRF guard — a 3xx to a private IP would otherwise
 * bypass the upfront URL validation. x402 merchants don't redirect in
 * normal operation; if one does, the agent fails closed rather than
 * silently chasing the new target.
 */
const HTTP_DEFAULTS = { maxRedirects: 0 } as const;

/**
 * x402 v2 PaymentRequired format (from 402 response body)
 */
export interface PaymentRequired {
	x402Version: number;
	error?: string;
	/**
	 * Base64url-encoded Payment Instruction Integrity envelope. When
	 * present, the agent can verify the 402 body wasn't tampered with
	 * between the facilitator and this client. See IntegrityVerifier.ts.
	 */
	integrity?: string;
	resource: { url: string; description?: string; mimeType?: string };
	accepts: PaymentRequirements[];
	extensions?: Record<string, unknown>;
}

/** Transfer mechanisms this agent can sign. ERC-7710 is intentionally
 *  excluded — Fireblocks can't sign Delegation payloads. */
const SUPPORTED_MECHANISMS = ["eip3009", "permit2"] as const;

function mechanismOf(a: PaymentRequirements): string {
	return (a.extra?.assetTransferMethod ?? "eip3009").toString().toLowerCase();
}

/**
 * Optional merchant allowlist gate. When `ALLOWED_MERCHANT_HOSTS` is set,
 * the agent refuses any URL whose host isn't in the comma-separated list.
 * Unset = no restriction (sample-code default).
 *
 * Matching is exact on `host` (incl. port if non-default). Returns null on
 * pass, or an error string on reject.
 */
function checkMerchantAllowlist(url: string): string | null {
	const raw = process.env.ALLOWED_MERCHANT_HOSTS;
	if (!raw) return null;
	const allowed = new Set(
		raw.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean),
	);
	if (allowed.size === 0) return null;
	let host: string;
	try {
		host = new URL(url).host.toLowerCase();
	} catch {
		return `invalid URL: ${url}`;
	}
	if (!allowed.has(host)) {
		return `merchant host '${host}' is not in ALLOWED_MERCHANT_HOSTS (${[...allowed].join(", ")})`;
	}
	return null;
}

function chainIdOf(network: string): number {
	const parts = network.split(":");
	if (parts.length === 2 && parts[0] === "eip155") return parseInt(parts[1], 10);
	return NaN;
}

/**
 * Check if the vault holds at least `a.amount` of `a.asset` on `a.network`,
 * via the Fireblocks REST API (getSupportedAssets + getVaultAccountAsset).
 * Fails open (ok=true) when the lookup can't be completed — the goal is to
 * skip obviously-empty options, not to block payment on infra hiccups.
 */
async function hasSufficientBalance(
	a: PaymentRequirements,
	fireblocks: FireblocksService,
): Promise<{ ok: boolean; balance?: bigint; reason?: string }> {
	const chainId = chainIdOf(a.network);
	if (Number.isNaN(chainId)) return { ok: true, reason: "non-eip155 network" };
	const res = await fireblocks.getTokenBalance(chainId, a.asset);
	// Known balance (incl. 404→0): definitive, compare against amount.
	// Missing balance with a reason: genuine infra error, fail-open.
	if (res.balance === undefined) {
		return { ok: true, reason: res.reason ?? "no balance returned" };
	}
	return { ok: res.balance >= BigInt(a.amount), balance: res.balance, reason: res.reason };
}

/**
 * A candidate payment option surfaced to the caller. `index` is its
 * position in the supported-list (stable within one 402 response) — the
 * caller passes this back via optionIndex to select the option.
 */
export interface PaymentOption {
	index: number;
	mechanism: string;
	scheme: string;
	network: string;
	chainId: number;
	asset: string;
	amount: string;
	payTo: string;
	tokenName: string;
	balance?: string;
	balanceNote?: string;
	sufficient: boolean;
}

interface CandidateWithBalance {
	accepted: PaymentRequirements;
	option: PaymentOption;
}

/**
 * Filter accepts[] to mechanisms this agent can sign, and attach balance info.
 * If `fireblocks` is undefined, balance checks are skipped (optimistic mode) —
 * every candidate is marked sufficient=true with balanceNote="skipped".
 */
async function enumerateCandidates(
	accepts: PaymentRequirements[],
	fireblocks: FireblocksService | undefined,
): Promise<CandidateWithBalance[]> {
	const supported = accepts.filter((a) =>
		(SUPPORTED_MECHANISMS as readonly string[]).includes(mechanismOf(a)),
	);

	let checked: { a: PaymentRequirements; bal: { ok: boolean; balance?: bigint; reason?: string } }[];
	if (fireblocks) {
		console.error("   Checking vault balance (Fireblocks) on each candidate…");
		checked = await Promise.all(
			supported.map(async (a) => ({ a, bal: await hasSufficientBalance(a, fireblocks) })),
		);
	} else {
		console.error("   Skipping balance check (optimistic mode)");
		checked = supported.map((a) => ({ a, bal: { ok: true, reason: "skipped (optimistic mode)" } }));
	}

	return checked.map(({ a, bal }, i) => {
		const chainId = chainIdOf(a.network);
		const tag = `${mechanismOf(a)} @ ${a.network} (${a.extra.name})`;
		if (bal.reason) console.error(`     ? ${tag}: ${bal.reason} — assuming funded`);
		else console.error(`     ${bal.ok ? "✓" : "✗"} ${tag}: balance=${bal.balance} need=${a.amount}`);
		return {
			accepted: a,
			option: {
				index: i,
				mechanism: mechanismOf(a),
				scheme: a.scheme,
				network: a.network,
				chainId,
				asset: a.asset,
				amount: a.amount,
				payTo: a.payTo,
				tokenName: a.extra.name,
				balance: bal.balance !== undefined ? bal.balance.toString() : undefined,
				balanceNote: bal.reason,
				sufficient: bal.ok,
			},
		};
	});
}

/**
 * Auto-pick from funded candidates: MECHANISM env override if set, else
 * eip3009 → permit2 preference order.
 */
function autoPick(candidates: CandidateWithBalance[]): CandidateWithBalance | null {
	const funded = candidates.filter((c) => c.option.sufficient);
	if (funded.length === 0) return null;

	const override = process.env.MECHANISM?.toLowerCase();
	if (override) {
		const match = funded.find((c) => c.option.mechanism === override);
		if (match) return match;
	}
	for (const pref of SUPPORTED_MECHANISMS) {
		const match = funded.find((c) => c.option.mechanism === pref);
		if (match) return match;
	}
	return funded[0];
}

export interface PaymentRequirements {
	scheme: string;
	network: string;
	amount: string;
	asset: string;
	payTo: string;
	maxTimeoutSeconds: number;
	extra: { assetTransferMethod?: string; name: string; version: string; [key: string]: unknown };
}

export interface SettlementResponse {
	success: boolean;
	transaction: string;
	network: string;
	payer?: string;
	errorReason?: string;
	amount?: string;
	extensions?: Record<string, unknown>;
}

/**
 * Response structure for the get() and getWithPayment() methods
 */
export interface X402Response {
	status: "ok" | "paymentRequired" | "manualSelectionRequired" | "error";
	data?: any;
	x402Payment?: {
		url: string;
		amount: string;
		network: string;
		asset: string;
		payTo: string;
		accepted: PaymentRequirements;
		paymentRequired: PaymentRequired;
		/** Balance snapshot for the selected option (set when known). */
		option?: PaymentOption;
	};
	/** Present when status === "manualSelectionRequired". All supported
	 *  options for the caller to choose from. */
	options?: PaymentOption[];
	receipt?: { success: boolean; transaction?: string; network?: string; payer?: string };
	error?: string;
}

export type SelectionMode = "auto" | "manual";

export interface GetOptions {
	/** "auto" (default): agent picks the best funded option. "manual":
	 *  agent returns the list unless only one is funded or optionIndex
	 *  is provided. */
	selection?: SelectionMode;
	/** Index into the supported-list (returned as PaymentOption.index).
	 *  Overrides selection — if set, that option is used. */
	optionIndex?: number;
	/** Whether to query the vault's balance on each candidate chain via
	 *  the Fireblocks API before picking. Default true. Set false for
	 *  "optimistic" mode — skips the Fireblocks round-trip and trusts
	 *  the server's accepts[] order. */
	checkBalance?: boolean;
	/** Per-call enforcement of Payment Instruction Integrity. When true,
	 *  the 402 body MUST carry a valid envelope or the call aborts.
	 *  Can only strengthen the env defaults (VERIFY_INTEGRITY /
	 *  REQUIRE_INTEGRITY); a false value is ignored when the env
	 *  already requires integrity. */
	requireIntegrity?: boolean;
}

/**
 * Service for making HTTP requests to x402-protected resources.
 * Uses the x402 payment protocol with EIP-3009 TransferWithAuthorization.
 */
export class HttpX402Service {
	private fireblocksService?: FireblocksService;

	/**
	 * Parse chainId from CAIP-2 network identifier (e.g. "eip155:8453" -> 8453)
	 */
	private parseChainId(network: string): number {
		const parts = network.split(":");
		if (parts.length === 2 && parts[0] === "eip155") {
			return parseInt(parts[1], 10);
		}
		throw new Error(`Unsupported network format: ${network}`);
	}

	/**
	 * Make a GET request to an x402-protected resource.
	 * Returns payment info if 402 is received.
	 */
	async get(url: string, opts: GetOptions = {}): Promise<X402Response> {
		try {
			const safety = await validateUrlSafety(url);
			if (!safety.ok) {
				console.error(`SSRF guard rejected: ${safety.reason}`);
				return { status: "error", error: `SSRF guard: ${safety.reason}` };
			}
			const allowlistError = checkMerchantAllowlist(url);
			if (allowlistError) {
				console.error(`Merchant allowlist rejected: ${allowlistError}`);
				return { status: "error", error: allowlistError };
			}
			console.error("Making initial request to:", url);
			const result = await this.makeRequest(url);

			if (result.type === "success") {
				return { status: "ok", data: result.data };
			}

			// Payment required — parse x402 PaymentRequired from body
			const paymentRequired = result.paymentRequired;

			if (!paymentRequired.accepts || paymentRequired.accepts.length === 0) {
				return { status: "error", error: "402 response has no accepts[] entries" };
			}

			// Payment Instruction Integrity — verify the 402 body against
			// the facilitator's did:web key before revealing payment
			// details to the caller. Sources (per-call can only strengthen):
			//   VERIFY_INTEGRITY=true   — verify if envelope is present
			//   REQUIRE_INTEGRITY=true  — envelope MUST be present + valid
			//   opts.requireIntegrity   — per-call require (cannot disable env)
			const envVerify = process.env.VERIFY_INTEGRITY === "true";
			const envRequire = process.env.REQUIRE_INTEGRITY === "true";
			const callRequire = opts.requireIntegrity === true;
			const requireIntegrity = envRequire || callRequire;
			const verifyIntegrityFlag = envVerify || requireIntegrity;
			if (verifyIntegrityFlag) {
				const src = envRequire ? "env" : callRequire ? "per-call" : "verify-only";
				console.error(`Payment Instruction Integrity check… (require=${requireIntegrity}, src=${src})`);
				const integrityResult = await verifyIntegrity(paymentRequired);
				if (integrityResult.ok) {
					const ttl = integrityResult.envelope
						? integrityResult.envelope.exp - Math.floor(Date.now() / 1000)
						: 0;
					console.error(`   ✓ ${integrityResult.reason}  (ttl=${ttl}s)`);
				} else {
					const shouldAbort =
						requireIntegrity || (verifyIntegrityFlag && paymentRequired.integrity !== undefined);
					if (shouldAbort) {
						console.error(`   ✗ ${integrityResult.reason}`);
						return { status: "error", error: `integrity check failed: ${integrityResult.reason}` };
					}
					console.error(`   ⚠ ${integrityResult.reason} — proceeding (set requireIntegrity to enforce)`);
				}
			}

			// Pick an accepts[] entry this agent can sign AND has funds for.
			// We need the wallet address first for the balance check. Use
			// WALLET_ADDRESS env if set, otherwise initialize Fireblocks
			// (using the first supported candidate's chain — the vault's
			// EVM address is identical across all secp256k1 chains).
			const preSupported = paymentRequired.accepts.filter((a) =>
				(SUPPORTED_MECHANISMS as readonly string[]).includes(mechanismOf(a)),
			);
			if (preSupported.length === 0) {
				const offered = paymentRequired.accepts.map((a) => mechanismOf(a)).join(", ");
				return {
					status: "error",
					error: `no supported payment mechanism in accepts[] — server offered: ${offered}. Agent supports: ${SUPPORTED_MECHANISMS.join(", ")}.`,
				};
			}

			const checkBalance = opts.checkBalance ?? true;
			if (checkBalance) {
				const initChainId = this.parseChainId(preSupported[0].network);
				console.error("\nInitializing Fireblocks (for balance check)…");
				console.error(`   Chain ID: ${initChainId}`);
				this.fireblocksService = new FireblocksService();
				await this.fireblocksService.initialize(initChainId);
				console.error(`   Wallet Address: ${await this.fireblocksService.getWalletAddress()}`);
			} else {
				console.error("\nOptimistic mode — skipping Fireblocks init + balance check");
			}

			const candidates = await enumerateCandidates(
				paymentRequired.accepts,
				checkBalance ? this.fireblocksService : undefined,
			);

			// Selection: explicit optionIndex wins, else selection branches.
			const selection: SelectionMode = opts.selection ?? "auto";
			let chosen: CandidateWithBalance | null = null;

			if (opts.optionIndex !== undefined) {
				const picked = candidates.find((c) => c.option.index === opts.optionIndex);
				if (!picked) {
					return {
						status: "error",
						error: `optionIndex=${opts.optionIndex} not found among ${candidates.length} supported options`,
					};
				}
				if (!picked.option.sufficient) {
					console.error(
						`   ⚠ optionIndex=${opts.optionIndex} has insufficient balance — proceeding anyway (caller's explicit choice)`,
					);
				}
				chosen = picked;
			} else if (selection === "manual") {
				const funded = candidates.filter((c) => c.option.sufficient);
				if (funded.length === 1) {
					console.error("   Only one funded option — auto-selecting it under manual mode");
					chosen = funded[0];
				} else if (funded.length === 0) {
					// Nothing funded — still let the caller see the list and decide
					return {
						status: "manualSelectionRequired",
						options: candidates.map((c) => c.option),
						error: "no option has sufficient balance; caller must pick explicitly via optionIndex",
					};
				} else {
					return {
						status: "manualSelectionRequired",
						options: candidates.map((c) => c.option),
					};
				}
			} else {
				chosen = autoPick(candidates);
				if (!chosen) {
					return {
						status: "error",
						error: `no funded payment option among: ${preSupported.map((a) => `${mechanismOf(a)}@${a.network}`).join(", ")}`,
					};
				}
			}

			const accepted = chosen.accepted;

			console.error("\nPayment Required (x402 v2):");
			console.error(`   Scheme: ${accepted.scheme}`);
			console.error(`   Mechanism: ${mechanismOf(accepted)}`);
			console.error(`   Amount: ${accepted.amount}`);
			console.error(`   Network: ${accepted.network}`);
			console.error(`   Asset: ${accepted.asset}`);
			console.error(`   Pay To: ${accepted.payTo}`);
			console.error(`   EIP-712: ${accepted.extra.name} v${accepted.extra.version}`);
			if (paymentRequired.error) {
				console.error(`   Error: ${paymentRequired.error}`);
			}
			console.error("");

			return {
				status: "paymentRequired",
				x402Payment: {
					url,
					amount: accepted.amount,
					network: accepted.network,
					asset: accepted.asset,
					payTo: accepted.payTo,
					accepted,
					paymentRequired,
					option: chosen.option,
				},
			};
		} catch (error) {
			const errorMessage = error instanceof Error ? error.message : String(error);
			console.error("Error:", errorMessage);
			return { status: "error", error: errorMessage };
		}
	}

	/**
	 * Complete a payment and retrieve the protected resource.
	 * Constructs EIP-712 typed data locally from accepts[] fields,
	 * signs via Fireblocks, and retries with payment-signature header.
	 *
	 * Supports:
	 *   - eip3009: TransferWithAuthorization (USDC native)
	 *   - permit2: Permit2 PermitWitnessTransferFrom (universal ERC-20, exact or upto)
	 *
	 * ERC-7710 Delegation is not supported — Fireblocks can't sign it.
	 */
	async getWithPayment(x402Payment: any): Promise<X402Response> {
		try {
			const { url, accepted, paymentRequired, option } = x402Payment;

			if (!url || !accepted) {
				return { status: "error", error: "Invalid x402Payment object" };
			}

			const safety = await validateUrlSafety(url);
			if (!safety.ok) {
				console.error(`SSRF guard rejected: ${safety.reason}`);
				return { status: "error", error: `SSRF guard: ${safety.reason}` };
			}
			const allowlistError = checkMerchantAllowlist(url);
			if (allowlistError) {
				console.error(`Merchant allowlist rejected: ${allowlistError}`);
				return { status: "error", error: allowlistError };
			}

			const chainId = this.parseChainId(accepted.network);

			// Initialize Fireblocks
			console.error("\nInitializing Fireblocks provider...");
			console.error(`   Chain ID: ${chainId}`);
			this.fireblocksService = new FireblocksService();
			await this.fireblocksService.initialize(chainId);
			const walletAddress = await this.fireblocksService.getWalletAddress();
			console.error(`   Wallet Address: ${walletAddress}`);
			console.error("   Provider initialized\n");

			const mechanism = mechanismOf(accepted);
			const scheme = accepted.scheme || "exact";

			// Use server's maxTimeoutSeconds but enforce a 300s floor — Fireblocks MPC
			// signing on both agent and facilitator side needs headroom
			const timeoutSeconds = Math.max(accepted.maxTimeoutSeconds || 300, 300);
			const deadline = Math.floor(Date.now() / 1000) + timeoutSeconds;

			let paymentPayload: any;

			if (mechanism === "permit2") {
				paymentPayload = await this.buildPermit2Payload(
					walletAddress, accepted, paymentRequired, chainId, deadline, scheme,
				);
			} else if (mechanism === "eip3009") {
				paymentPayload = await this.buildEip3009Payload(
					walletAddress, accepted, paymentRequired, chainId, deadline,
				);
			} else {
				return {
					status: "error",
					error: `unsupported mechanism '${mechanism}' — agent supports: ${SUPPORTED_MECHANISMS.join(", ")}`,
				};
			}

			// Encode as base64 for payment-signature header
			const paymentSigHeader = Buffer.from(JSON.stringify(paymentPayload)).toString("base64");

			// Retry request with payment-signature header
			console.error("Retrying request with PAYMENT-SIGNATURE header...");
			const response = await axios.get(url, {
				...HTTP_DEFAULTS,
				headers: {
					"PAYMENT-SIGNATURE": paymentSigHeader,
				},
			});

			console.error("\nPayment successful! Resource retrieved.");

			// Parse v2 PAYMENT-RESPONSE header if present
			let receipt: { success: boolean; transaction?: string; network?: string; payer?: string } | undefined;
			const paymentResponseHeader = response.headers["payment-response"];
			if (paymentResponseHeader) {
				try {
					const parsed = JSON.parse(Buffer.from(paymentResponseHeader, "base64").toString("utf-8")) as SettlementResponse;
					receipt = {
						success: parsed.success,
						transaction: parsed.transaction,
						network: parsed.network,
						payer: parsed.payer,
					};
					console.error(`   Receipt: tx=${receipt.transaction}`);
				} catch {
					console.error("   Failed to parse PAYMENT-RESPONSE header");
				}
			}

			return {
				status: "ok",
				data: response.data,
				receipt,
				x402Payment: {
					url,
					amount: accepted.amount,
					network: accepted.network,
					asset: accepted.asset,
					payTo: accepted.payTo,
					accepted,
					paymentRequired,
					option,
				},
			};
		} catch (error: any) {
			if (axios.isAxiosError(error) && error.response?.status === 402) {
				const body = error.response.data;
				console.error("Payment failed:", body?.error || "Unknown error");
				return { status: "error", error: body?.error || "Payment failed" };
			}

			const errorMessage = error instanceof Error ? error.message : String(error);
			console.error("Error:", errorMessage);
			return { status: "error", error: errorMessage };
		}
	}

	/**
	 * Build EIP-3009 TransferWithAuthorization payload (original mechanism).
	 */
	private async buildEip3009Payload(
		walletAddress: string,
		accepted: PaymentRequirements,
		paymentRequired: PaymentRequired,
		chainId: number,
		deadline: number,
	): Promise<any> {
		const authorizationNonce = "0x" + randomBytes(32).toString("hex");

		const authorization = {
			from: walletAddress,
			to: accepted.payTo,
			value: accepted.amount,
			validAfter: 0,
			validBefore: deadline,
			nonce: authorizationNonce,
		};

		const typedData: EIP712TypedData = {
			domain: {
				name: accepted.extra.name,
				version: accepted.extra.version,
				chainId,
				verifyingContract: accepted.asset,
			},
			types: {
				TransferWithAuthorization: [
					{ name: "from", type: "address" },
					{ name: "to", type: "address" },
					{ name: "value", type: "uint256" },
					{ name: "validAfter", type: "uint256" },
					{ name: "validBefore", type: "uint256" },
					{ name: "nonce", type: "bytes32" },
				],
			},
			message: authorization,
			primaryType: "TransferWithAuthorization",
		};

		console.error("Signing EIP-3009 payment authorization...");
		const signatureHex = await this.fireblocksService!.signTypedData(typedData);
		const signature = ethers.Signature.from(signatureHex).serialized;
		console.error("Signature created\n");

		return {
			x402Version: 2,
			resource: paymentRequired.resource,
			accepted,
			payload: {
				signature,
				authorization: {
					from: authorization.from,
					to: authorization.to,
					value: authorization.value.toString(),
					validAfter: authorization.validAfter.toString(),
					validBefore: authorization.validBefore.toString(),
					nonce: authorization.nonce,
				},
			},
		};
	}

	/**
	 * Build Permit2 PermitWitnessTransferFrom payload.
	 * For exact scheme: witness = { to, validAfter }
	 * For upto scheme: witness = { to, facilitator, validAfter }
	 */
	private async buildPermit2Payload(
		walletAddress: string,
		accepted: PaymentRequirements,
		paymentRequired: PaymentRequired,
		chainId: number,
		deadline: number,
		scheme: string,
	): Promise<any> {
		const PERMIT2_ADDRESS = "0x000000000022D473030F116dDEE9F6B43aC78BA3";
		const isUpto = scheme === "upto";

		// Use the proxy address from extra, or default canonical addresses
		const spender = accepted.extra?.permit2ProxyAddress as string
			|| (isUpto
				? "0x4020A4f3b7b90ccA423B9fabCc0CE57C6C240002"
				: "0x402085c248EeA27D92E8b30b2C58ed07f9E20001");

		// Permit2 uses numeric nonces (not random bytes32)
		const nonce = Date.now().toString();

		// Build witness based on scheme
		let witness: any;
		let witnessTypes: any;
		if (isUpto) {
			const facilitatorAddress = accepted.extra?.facilitatorAddress as string || accepted.payTo;
			witness = {
				to: accepted.payTo,
				facilitator: facilitatorAddress,
				validAfter: "0",
			};
			witnessTypes = {
				PermitWitnessTransferFrom: [
					{ name: "permitted", type: "TokenPermissions" },
					{ name: "spender", type: "address" },
					{ name: "nonce", type: "uint256" },
					{ name: "deadline", type: "uint256" },
					{ name: "witness", type: "Witness" },
				],
				TokenPermissions: [
					{ name: "token", type: "address" },
					{ name: "amount", type: "uint256" },
				],
				Witness: [
					{ name: "to", type: "address" },
					{ name: "facilitator", type: "address" },
					{ name: "validAfter", type: "uint256" },
				],
			};
		} else {
			witness = {
				to: accepted.payTo,
				validAfter: "0",
			};
			witnessTypes = {
				PermitWitnessTransferFrom: [
					{ name: "permitted", type: "TokenPermissions" },
					{ name: "spender", type: "address" },
					{ name: "nonce", type: "uint256" },
					{ name: "deadline", type: "uint256" },
					{ name: "witness", type: "Witness" },
				],
				TokenPermissions: [
					{ name: "token", type: "address" },
					{ name: "amount", type: "uint256" },
				],
				Witness: [
					{ name: "to", type: "address" },
					{ name: "validAfter", type: "uint256" },
				],
			};
		}

		const eip712Message = {
			permitted: {
				token: accepted.asset,
				amount: accepted.amount,
			},
			spender,
			nonce,
			deadline: deadline.toString(),
			witness,
		};

		const typedData: EIP712TypedData = {
			domain: {
				name: "Permit2",
				chainId,
				verifyingContract: PERMIT2_ADDRESS,
			},
			types: witnessTypes,
			message: eip712Message,
			primaryType: "PermitWitnessTransferFrom",
		};

		console.error(`Signing Permit2 ${scheme} payment authorization...`);
		const signatureHex = await this.fireblocksService!.signTypedData(typedData);
		const signature = ethers.Signature.from(signatureHex).serialized;
		console.error("Signature created\n");

		return {
			x402Version: 2,
			resource: paymentRequired.resource,
			accepted,
			payload: {
				signature,
				permit2Authorization: {
					permitted: { token: accepted.asset, amount: accepted.amount },
					from: walletAddress,
					spender,
					nonce,
					deadline: deadline.toString(),
					witness,
				},
			},
		};
	}

	/**
	 * Make an initial request. If 402, parse PaymentRequired from JSON body.
	 */
	async makeRequest(
		endpoint: string,
	): Promise<
		| { type: "success"; data: any }
		| { type: "paymentRequired"; paymentRequired: PaymentRequired }
	> {
		try {
			const response = await axios.get(endpoint, HTTP_DEFAULTS);
			return { type: "success", data: response.data };
		} catch (error: any) {
			if (axios.isAxiosError(error) && error.response?.status === 402) {
				console.error("   402 Payment Required detected (x402)");

				// Parse PaymentRequired from JSON body
				const body = error.response.data as PaymentRequired;
				if (!body || !body.accepts) {
					// Try decoding from PAYMENT-REQUIRED header
					const headerValue = error.response.headers["payment-required"];
					if (headerValue) {
						const decoded = JSON.parse(Buffer.from(headerValue, "base64").toString("utf-8"));
						return { type: "paymentRequired", paymentRequired: decoded };
					}
					throw new Error("402 response missing PaymentRequired body and PAYMENT-REQUIRED header");
				}

				return { type: "paymentRequired", paymentRequired: body };
			}

			throw error;
		}
	}
}
