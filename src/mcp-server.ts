#!/usr/bin/env node

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema, Tool } from "@modelcontextprotocol/sdk/types.js";
import * as dotenv from "dotenv";
import axios from "axios";
import { HttpX402Service } from "./HttpX402Service.js";
import { validateUrlSafety } from "./UrlSafety.js";

/** Same SSRF posture as HttpX402Service — block redirects so a 3xx
 *  can't slip past the upfront URL validation. */
const HTTP_DEFAULTS = { maxRedirects: 0 } as const;

// Configure dotenv silently - MCP requires clean output
dotenv.config({ quiet: true } as any);

/**
 * MCP Server for X402 Payment Protocol
 * Exposes tools for making x402-protected HTTP requests with automatic payment handling
 */
class X402McpServer {
	private server: Server;
	private httpService: HttpX402Service;

	constructor() {
		this.server = new Server(
			{
				name: "fireblocks-x402-agent",
				version: "1.0.0",
			},
			{
				capabilities: {
					tools: {},
				},
			},
		);

		this.httpService = new HttpX402Service();

		this.setupToolHandlers();
		this.setupErrorHandling();
	}

	private setupErrorHandling(): void {
		this.server.onerror = (error) => {
			console.error("[MCP Error]", error);
		};

		process.on("SIGINT", async () => {
			await this.server.close();
			process.exit(0);
		});
	}

	private setupToolHandlers(): void {
		// List available tools
		this.server.setRequestHandler(ListToolsRequestSchema, async () => {
			const tools: Tool[] = [
				{
					name: "x402_get_and_pay",
					description:
						"Make a GET request that may require payment. Use this tool for ANY URL that returns HTTP 402 Payment Required. Handles the x402 payment protocol (EIP-3009/Permit2) and signs via Fireblocks. With selection='auto' (default) the agent picks the best funded option. With selection='manual' and multiple funded options, the tool returns the list and the caller selects via option_index. If the resource doesn't require payment, returns data immediately.",
					inputSchema: {
						type: "object",
						properties: {
							url: {
								type: "string",
								description: "The URL of the x402-protected resource to fetch",
							},
							auto_pay: {
								type: "boolean",
								description: "Automatically complete payment if required (default: true)",
								default: true,
							},
							selection: {
								type: "string",
								enum: ["auto", "manual"],
								description: "How the payment option is selected. 'auto' (default) picks the best funded option automatically. 'manual' returns all options unless only one is funded, or option_index is provided.",
								default: "auto",
							},
							option_index: {
								type: "number",
								description: "Index of the payment option to use (from a prior manual listing). Overrides selection.",
							},
							check_balance: {
								type: "boolean",
								description: "Query the Fireblocks vault balance on each candidate chain before picking (default: true). Set false for optimistic mode — skips the balance check entirely.",
								default: true,
							},
							require_integrity: {
								type: "boolean",
								description: "Require Payment Instruction Integrity for this call: the 402 body must carry a valid envelope or the call aborts. Can only strengthen the env defaults — if REQUIRE_INTEGRITY=true is already set, a false value here is ignored.",
								default: false,
							},
							confirmed: {
								type: "boolean",
								description: "Explicit human confirmation flag. Required when the MCP server is running with REQUIRE_CONFIRM=true: in that mode, the tool returns the payment preview (amount, network, payTo) without paying unless this flag is set to true on a follow-up call. When REQUIRE_CONFIRM is unset/false, this flag has no effect.",
								default: false,
							},
						},
						required: ["url"],
					},
				},
				{
					name: "x402_get_payment_info",
					description:
						"Check if a URL returns HTTP 402 Payment Required without completing the payment or querying Fireblocks vault balances. Use this to inspect payment requirements (amount, currency, blockchain, recipient) for ANY URL before deciding to pay. Useful when you want to see payment details first, or when a web request fails with 402.",
					inputSchema: {
						type: "object",
						properties: {
							url: {
								type: "string",
								description: "The URL of the x402-protected resource to check",
							},
						},
						required: ["url"],
					},
				},
				{
					name: "http_get",
					description:
						"Make an HTTP GET request to any URL, including localhost, internal networks, and private endpoints. Requests execute from the user's local environment. Use this as the default tool for any GET request that doesn't require x402 payment handling.",
					inputSchema: {
						type: "object",
						properties: {
							url: {
								type: "string",
								description: "The URL to fetch",
							},
							headers: {
								type: "object",
								description: "Optional HTTP headers to include in the request",
								additionalProperties: {
									type: "string",
								},
							},
						},
						required: ["url"],
					},
				},
				{
					name: "http_post",
					description:
						"Make an HTTP POST request to any URL, including localhost, internal networks, and private endpoints. Requests execute from the user's local environment. Use this as the default tool for any POST request that doesn't require x402 payment handling.",
					inputSchema: {
						type: "object",
						properties: {
							url: {
								type: "string",
								description: "The URL to post to",
							},
							body: {
								type: "object",
								description: "Optional JSON body to send with the request",
							},
							headers: {
								type: "object",
								description: "Optional HTTP headers to include in the request",
								additionalProperties: {
									type: "string",
								},
							},
						},
						required: ["url"],
					},
				},
			];

			return { tools };
		});

		// Handle tool execution
		this.server.setRequestHandler(CallToolRequestSchema, async (request) => {
			const { name, arguments: args } = request.params;

			try {
				switch (name) {
					case "x402_get_and_pay":
						return await this.handleX402Get(
							args as {
								url: string;
								auto_pay?: boolean;
								selection?: "auto" | "manual";
								option_index?: number;
								check_balance?: boolean;
								require_integrity?: boolean;
								confirmed?: boolean;
							},
						);

					case "x402_get_payment_info":
						return await this.handleX402GetPaymentInfo(args as { url: string });

					case "http_get":
						return await this.handleHttpGet(args as { url: string; headers?: Record<string, string> });

					case "http_post":
						return await this.handleHttpPost(args as { url: string; body?: any; headers?: Record<string, string> });

					default:
						throw new Error(`Unknown tool: ${name}`);
				}
			} catch (error) {
				const errorMessage = error instanceof Error ? error.message : String(error);
				return {
					content: [
						{
							type: "text",
							text: `Error: ${errorMessage}`,
						},
					],
					isError: true,
				};
			}
		});
	}

	/**
	 * Handle x402_get tool - fetch resource with automatic payment
	 */
	private async handleX402Get(args: {
		url: string;
		auto_pay?: boolean;
		selection?: "auto" | "manual";
		option_index?: number;
		check_balance?: boolean;
		require_integrity?: boolean;
		confirmed?: boolean;
	}) {
		const {
			url,
			auto_pay = true,
			selection = "auto",
			option_index,
			check_balance = true,
			require_integrity = false,
			confirmed = false,
		} = args;
		const requireConfirm = process.env.REQUIRE_CONFIRM === "true";

		// Step 1: Make initial request
		const response = await this.httpService.get(url, {
			selection,
			optionIndex: option_index,
			checkBalance: check_balance,
			requireIntegrity: require_integrity,
		});

		// If no payment required, return raw data (same as http_get)
		if (response.status === "ok") {
			return {
				content: [
					{
						type: "text",
						text: `✅ GET ${url}\n\nStatus: 200 OK (no payment required)\n\nResponse:\n${JSON.stringify(response.data, null, 2)}`,
					},
				],
			};
		}

		// Manual selection required — show options and instruct caller
		if (response.status === "manualSelectionRequired" && response.options) {
			const lines = response.options.map((o) => {
				const bal = o.balance !== undefined ? ` balance=${o.balance}` : o.balanceNote ? ` (${o.balanceNote})` : "";
				const marker = o.sufficient ? "✓" : "✗";
				return `  [${o.index}] ${marker} ${o.mechanism} @ ${o.network} — ${o.amount} ${o.tokenName}${bal}`;
			});
			const note = response.error ? `\n\n⚠ ${response.error}` : "";
			return {
				content: [
					{
						type: "text",
						text: `💳 Manual selection — choose an option:\n\n${lines.join("\n")}${note}\n\nRe-call x402_get_and_pay with selection="manual" and option_index=<N>.`,
					},
				],
			};
		}

		// If error, return error
		if (response.status === "error") {
			return {
				content: [
					{
						type: "text",
						text: `❌ Request failed: ${response.error}`,
					},
				],
				isError: true,
			};
		}

		// Payment required
		if (response.status === "paymentRequired" && response.x402Payment) {
			const payment = response.x402Payment;

			// If auto_pay is false, just return payment info
			if (!auto_pay) {
				return {
					content: [
						{
							type: "text",
							text: `💳 Payment Required\n\nAmount: ${payment.amount}\nNetwork: ${payment.network}\nAsset: ${payment.asset}\nPay To: ${payment.payTo}\n\nSet auto_pay=true to complete the payment automatically.`,
						},
					],
				};
			}

			// Human-in-the-loop gate. When the server is running with
			// REQUIRE_CONFIRM=true, refuse to pay unless the caller has
			// explicitly set confirmed=true. The intended flow is:
			//   1. LLM calls x402_get_and_pay → gets payment preview.
			//   2. LLM surfaces the preview to the human user.
			//   3. The human inspects and tells the LLM to retry with confirmed=true.
			if (requireConfirm && !confirmed) {
				return {
					content: [
						{
							type: "text",
							text:
								`🛑 Human confirmation required (REQUIRE_CONFIRM=true)\n\n` +
								`Payment preview — NOT yet sent:\n` +
								`  Amount:  ${payment.amount}\n` +
								`  Network: ${payment.network}\n` +
								`  Asset:   ${payment.asset}\n` +
								`  Pay To:  ${payment.payTo}\n\n` +
								`To proceed, the user must explicitly approve. Re-call x402_get_and_pay with the same url and confirmed=true.`,
						},
					],
				};
			}

			// Step 2: Complete payment
			const paymentResponse = await this.httpService.getWithPayment(payment);

			if (paymentResponse.status === "ok") {
				const receiptInfo = paymentResponse.receipt
					? `\nReceipt: ${paymentResponse.receipt.transaction}`
					: "";
				const opt = paymentResponse.x402Payment?.option;
				const balanceInfo = opt
					? `\nOption: [${opt.index}] ${opt.mechanism} ${opt.tokenName} @ ${opt.network}` +
					  (opt.balance !== undefined
							? ` — balance=${opt.balance} (need ${opt.amount})`
							: opt.balanceNote
								? ` — balance unknown (${opt.balanceNote})`
								: "")
					: "";
				return {
					content: [
						{
							type: "text",
							text: `✅ Payment successful!\n\nPaid: ${payment.amount}\nNetwork: ${payment.network}${balanceInfo}${receiptInfo}\n\nResource Data:\n${JSON.stringify(paymentResponse.data, null, 2)}`,
						},
					],
				};
			}

			if (paymentResponse.status === "error") {
				const errorText = paymentResponse.error?.includes("ERROR_TYPED_MESSAGE_TO_PROTECTED_7702_CONTRACT")
					? "❌ Fireblocks Policy Blocked: The signing request was blocked by policy. Please create a 'Typed Message Policy' that allows this transaction if you want this type of message to be signed."
					: `❌ Payment failed: ${paymentResponse.error}`;
				return {
					content: [
						{
							type: "text",
							text: errorText,
						},
					],
					isError: true,
				};
			}
		}

		return {
			content: [
				{
					type: "text",
					text: "❌ Unexpected response status",
				},
			],
			isError: true,
		};
	}

	/**
	 * Handle x402_get_payment_info tool - check payment requirements without paying
	 */
	private async handleX402GetPaymentInfo(args: { url: string }) {
		const { url } = args;

		const response = await this.httpService.get(url, { checkBalance: false });

		if (response.status === "ok") {
			return {
				content: [
					{
						type: "text",
						text: `✅ No payment required for this resource\n\nThe resource is publicly accessible.`,
					},
				],
			};
		}

		if (response.status === "error") {
			return {
				content: [
					{
						type: "text",
						text: `❌ Error checking resource: ${response.error}`,
					},
				],
				isError: true,
			};
		}

		if (response.status === "paymentRequired" && response.x402Payment) {
			const payment = response.x402Payment;
			const transferMethod = payment.accepted?.extra?.assetTransferMethod || "unknown";
			const scheme = payment.accepted?.scheme || "exact";
			const opt = payment.option;
			const balanceLine = opt
				? `\nBalance: ${opt.balance !== undefined ? `${opt.balance} (${opt.sufficient ? "sufficient" : "INSUFFICIENT"})` : `unknown (${opt.balanceNote ?? "n/a"})`}`
				: "";
			return {
				content: [
					{
						type: "text",
						text: `💳 Payment Required\n\nScheme: ${scheme}\nTransfer Method: ${transferMethod}\nAmount: ${payment.amount}\nNetwork: ${payment.network}\nAsset: ${payment.asset}\nPay To: ${payment.payTo}${balanceLine}\n\nUse x402_get with auto_pay=true to complete the payment.`,
					},
				],
			};
		}

		return {
			content: [
				{
					type: "text",
					text: "❌ Unexpected response status",
				},
			],
			isError: true,
		};
	}

	/**
	 * Handle http_get tool - generic GET request
	 */
	private async handleHttpGet(args: { url: string; headers?: Record<string, string> }) {
		const { url, headers = {} } = args;

		const safety = await validateUrlSafety(url);
		if (!safety.ok) {
			return {
				content: [{ type: "text", text: `❌ SSRF guard blocked request: ${safety.reason}` }],
				isError: true,
			};
		}

		try {
			const response = await axios.get(url, { ...HTTP_DEFAULTS, headers });

			return {
				content: [
					{
						type: "text",
						text: `✅ GET ${url}\n\nStatus: ${response.status} ${response.statusText}\n\nResponse:\n${JSON.stringify(response.data, null, 2)}`,
					},
				],
			};
		} catch (error: any) {
			if (axios.isAxiosError(error)) {
				const status = error.response?.status || "N/A";
				const statusText = error.response?.statusText || "N/A";
				const data = error.response?.data;

				// If it's a 402, suggest using x402 tools
				if (status === 402) {
					return {
						content: [
							{
								type: "text",
								text: `💳 HTTP 402 Payment Required\n\nThe resource requires payment. Use x402_get_payment_info to check payment details or x402_get_and_pay to complete the payment.\n\nStatus: ${status} ${statusText}\n\nResponse:\n${JSON.stringify(data, null, 2)}`,
							},
						],
					};
				}

				return {
					content: [
						{
							type: "text",
							text: `❌ GET ${url} failed\n\nStatus: ${status} ${statusText}\n\nError:\n${JSON.stringify(data || error.message, null, 2)}`,
						},
					],
					isError: true,
				};
			}

			throw error;
		}
	}

	/**
	 * Handle http_post tool - generic POST request
	 */
	private async handleHttpPost(args: { url: string; body?: any; headers?: Record<string, string> }) {
		const { url, body, headers = {} } = args;

		const safety = await validateUrlSafety(url);
		if (!safety.ok) {
			return {
				content: [{ type: "text", text: `❌ SSRF guard blocked request: ${safety.reason}` }],
				isError: true,
			};
		}

		// Set default Content-Type if not provided
		if (!headers["Content-Type"] && !headers["content-type"]) {
			headers["Content-Type"] = "application/json";
		}

		try {
			const response = await axios.post(url, body, { ...HTTP_DEFAULTS, headers });

			return {
				content: [
					{
						type: "text",
						text: `✅ POST ${url}\n\nStatus: ${response.status} ${response.statusText}\n\nResponse:\n${JSON.stringify(response.data, null, 2)}`,
					},
				],
			};
		} catch (error: any) {
			if (axios.isAxiosError(error)) {
				const status = error.response?.status || "N/A";
				const statusText = error.response?.statusText || "N/A";
				const data = error.response?.data;

				// If it's a 402, suggest using x402 tools
				if (status === 402) {
					return {
						content: [
							{
								type: "text",
								text: `💳 HTTP 402 Payment Required\n\nThe resource requires payment. Use x402_get_payment_info to check payment details or x402_get_and_pay to complete the payment.\n\nStatus: ${status} ${statusText}\n\nResponse:\n${JSON.stringify(data, null, 2)}`,
							},
						],
					};
				}

				return {
					content: [
						{
							type: "text",
							text: `❌ POST ${url} failed\n\nStatus: ${status} ${statusText}\n\nError:\n${JSON.stringify(data || error.message, null, 2)}`,
						},
					],
					isError: true,
				};
			}

			throw error;
		}
	}

	async run(): Promise<void> {
		const transport = new StdioServerTransport();
		await this.server.connect(transport);
		console.error("X402 Payment MCP Server running on stdio");
	}
}

// Start the server
const server = new X402McpServer();
server.run().catch(console.error);
