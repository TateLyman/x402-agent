#!/usr/bin/env node

import * as dotenv from "dotenv";
import { HttpX402Service } from "./HttpX402Service.js";

dotenv.config();

function resolveEndpoint(): string {
	const fromArgv = process.argv[2];
	if (fromArgv) return fromArgv;
	const fromEnv = process.env.TARGET_URL;
	if (fromEnv) return fromEnv;
	return "http://localhost:3010/premium";
}

async function main() {
	const endpoint = resolveEndpoint();
	const rawSelection = (process.env.SELECTION ?? "auto").toLowerCase();
	const selection: "auto" | "manual" = rawSelection === "manual" ? "manual" : "auto";
	const optionIndexRaw = process.env.OPTION_INDEX;
	const optionIndex =
		optionIndexRaw !== undefined && optionIndexRaw !== "" ? parseInt(optionIndexRaw, 10) : undefined;
	const checkBalance = (process.env.CHECK_BALANCE ?? "true").toLowerCase() !== "false";
	const requireIntegrity = (process.env.REQUIRE_INTEGRITY ?? "false").toLowerCase() === "true";

	console.error("🚀 X402 Payment CLI");
	console.error(`   Target: ${endpoint}`);
	console.error(
		`   Selection: ${selection}${optionIndex !== undefined ? ` (option_index=${optionIndex})` : ""}` +
			`   Balance check: ${checkBalance ? "on" : "off (optimistic)"}` +
			`   Integrity: ${requireIntegrity ? "REQUIRED" : process.env.VERIFY_INTEGRITY === "true" ? "verify-only" : "off"}\n`,
	);

	try {
		const httpService = new HttpX402Service();

		const response = await httpService.get(endpoint, {
			selection,
			optionIndex,
			checkBalance,
			requireIntegrity,
		});

		if (response.status === "ok") {
			console.error("✅ Request succeeded without payment required");
			console.error("   Data:", response.data);
			return;
		}

		if (response.status === "manualSelectionRequired" && response.options) {
			console.error("💳 Manual selection — choose an option:\n");
			for (const o of response.options) {
				const bal = o.balance !== undefined ? ` balance=${o.balance}` : o.balanceNote ? ` (${o.balanceNote})` : "";
				const marker = o.sufficient ? "✓" : "✗";
				console.error(`  [${o.index}] ${marker} ${o.mechanism} @ ${o.network} — ${o.amount} ${o.tokenName}${bal}`);
			}
			if (response.error) console.error(`\n⚠ ${response.error}`);
			console.error(`\nRe-run with OPTION_INDEX=<N> (and SELECTION=manual) to pay.`);
			return;
		}

		if (response.status === "error") {
			console.error("❌ Request failed:", response.error);
			process.exit(1);
		}

		if (response.status === "paymentRequired" && response.x402Payment) {
			console.error("💰 Proceeding with payment...\n");
			const paymentResponse = await httpService.getWithPayment(response.x402Payment);

			if (paymentResponse.status === "ok") {
				console.error("✅ Payment successful!");
				console.error("   Data:", paymentResponse.data);
				if (paymentResponse.receipt?.transaction) {
					console.error(`   tx:   ${paymentResponse.receipt.transaction}`);
				}
			} else if (paymentResponse.status === "error") {
				console.error("❌ Payment failed:", paymentResponse.error);
				process.exit(1);
			}
		}
	} catch (error) {
		if (error instanceof Error) {
			console.error("❌ Error:", error.message);
			if (process.env.DEBUG) console.error(error.stack);
		} else {
			console.error("❌ Unknown error:", error);
		}
		process.exit(1);
	}
}

main();
