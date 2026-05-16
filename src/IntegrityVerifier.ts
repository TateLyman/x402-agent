import crypto from "crypto";
import canonicalize from "canonicalize";

/**
 * Payment Instruction Integrity verifier.
 *
 * Decodes the base64url envelope the facilitator emits on the 402 body
 * (`integrity` field, also mirrored on the `X-402-Integrity` response
 * header by the merchant SDK), resolves `did:web` to fetch the signing
 * key, and verifies the ES256 signature covers the canonical form of
 * the payment-critical slice of the 402 body.
 *
 * Canonical bytes: SHA-256( JCS({x402Version, accepts}) || "\n" || iat || "\n" || exp )
 * Signature:       ES256 (SHA-256 + P-256), P1363 encoded (R||S, 64 bytes)
 *
 * `resource.url`, `error`, `extensions` are intentionally excluded —
 * the merchant SDK rewrites `resource.url` to its own origin before
 * emitting the 402, so signing them would invalidate every response.
 */

export interface IntegrityEnvelope {
	v: number;
	did: string;
	kid: string;
	alg: string;
	iat: number;
	exp: number;
	sig: string;
}

export interface IntegrityResult {
	ok: boolean;
	reason: string;
	envelope?: IntegrityEnvelope;
}

function base64urlToBuffer(s: string): Buffer {
	const pad = s.length % 4 === 0 ? 0 : 4 - (s.length % 4);
	const padded = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad);
	return Buffer.from(padded, "base64");
}

/**
 * did:web:example.com         → https://example.com/.well-known/did.json
 * did:web:example.com:path    → https://example.com/path/did.json
 * did:web:localhost%3A3000    → http://localhost:3000/.well-known/did.json
 */
function didWebToUrl(did: string): string {
	const body = did.replace(/^did:web(vh)?:/, "");
	const [domainRaw, ...rest] = body.split(":");
	const domain = decodeURIComponent(domainRaw);
	const scheme = /^localhost(?::\d+)?$|^127\.0\.0\.1(?::\d+)?$/.test(domain) ? "http" : "https";
	if (rest.length === 0) return `${scheme}://${domain}/.well-known/did.json`;
	return `${scheme}://${domain}/${rest.join("/")}/did.json`;
}

export async function verifyIntegrity(body: {
	x402Version?: number;
	accepts?: unknown[];
	integrity?: string;
}): Promise<IntegrityResult> {
	if (!body.integrity) {
		return { ok: false, reason: "no integrity envelope on the 402 response" };
	}

	let env: IntegrityEnvelope;
	try {
		env = JSON.parse(base64urlToBuffer(body.integrity).toString("utf-8"));
	} catch (e) {
		return { ok: false, reason: `malformed envelope: ${(e as Error).message}` };
	}

	if (env.v !== 1) return { ok: false, reason: `unsupported envelope version v=${env.v}`, envelope: env };
	if (env.alg !== "ES256") return { ok: false, reason: `unsupported alg ${env.alg}`, envelope: env };
	const now = Math.floor(Date.now() / 1000);
	if (env.exp < now) return { ok: false, reason: `envelope expired ${now - env.exp}s ago`, envelope: env };
	if (env.iat > now + 60) return { ok: false, reason: "iat is in the future", envelope: env };

	const didUrl = didWebToUrl(env.did);
	let didDoc: {
		verificationMethod?: Array<{
			id: string;
			type?: string;
			publicKeyJwk?: { kty?: string; crv?: string; x?: string; y?: string };
		}>;
	};
	try {
		const res = await fetch(didUrl);
		if (!res.ok) throw new Error(`GET ${didUrl} → ${res.status}`);
		didDoc = (await res.json()) as typeof didDoc;
	} catch (e) {
		return {
			ok: false,
			reason: `failed to resolve ${env.did} at ${didUrl}: ${(e as Error).message}`,
			envelope: env,
		};
	}

	const fullKid = env.kid.startsWith(env.did) ? env.kid : `${env.did}#${env.kid}`;
	const entry = didDoc.verificationMethod?.find(
		(m) => m.id === fullKid || m.id.endsWith(`#${env.kid}`),
	);
	if (!entry?.publicKeyJwk) {
		return { ok: false, reason: `kid '${env.kid}' not found in DID document at ${didUrl}`, envelope: env };
	}
	if (entry.publicKeyJwk.kty !== "EC" || entry.publicKeyJwk.crv !== "P-256") {
		return { ok: false, reason: "DID key is not ES256 / P-256", envelope: env };
	}

	const slice = {
		x402Version: body.x402Version ?? 2,
		accepts: Array.isArray(body.accepts) ? body.accepts : [],
	};
	const jcs = canonicalize(slice);
	if (jcs === undefined) return { ok: false, reason: "canonicalize() returned undefined", envelope: env };
	const canonicalBytes = Buffer.from(`${jcs}\n${env.iat}\n${env.exp}`, "utf-8");

	let publicKey: crypto.KeyObject;
	try {
		publicKey = crypto.createPublicKey({ key: entry.publicKeyJwk as crypto.JsonWebKey, format: "jwk" });
	} catch (e) {
		return { ok: false, reason: `failed to import public key: ${(e as Error).message}`, envelope: env };
	}

	const valid = crypto.verify(
		"SHA256",
		canonicalBytes,
		{ key: publicKey, dsaEncoding: "ieee-p1363" },
		base64urlToBuffer(env.sig),
	);
	if (!valid) return { ok: false, reason: "signature does not verify", envelope: env };
	return { ok: true, reason: `signature valid via ${env.did}#${env.kid}`, envelope: env };
}
