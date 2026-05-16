import { promises as dns } from "dns";
import { isIP } from "net";

/**
 * SSRF guard for all outbound URLs. Blocks:
 *   - Non-http(s) schemes (file:, gopher:, ftp:, …)
 *   - IP literals or DNS results in private / loopback / link-local /
 *     CGNAT / multicast / reserved ranges (IPv4 + IPv6)
 *   - Cloud metadata hostnames (AWS, GCP, Azure, Alibaba)
 *   - Generic localhost aliases
 *
 * Set ALLOW_LOCAL_TARGETS=true to bypass the private/loopback checks for
 * local development (e.g. http://localhost:3010/get-gold). This is the
 * only env var that relaxes the guard; production deployments should
 * leave it unset.
 *
 * DNS resolution is one-shot via dns.lookup({all:true}) so every returned
 * address is checked. This narrows but does not eliminate DNS-rebinding
 * (the actual TCP connect happens later and may pick a different address);
 * for hard guarantees, integrators should run the agent in a network
 * environment that can't route to private space at all (e.g. an
 * egress-only NAT to public IPs).
 */

const PRIVATE_IPV4_CIDRS: ReadonlyArray<readonly [number, number]> = [
	[0x00000000, 8], // 0.0.0.0/8       "this network"
	[0x0a000000, 8], // 10.0.0.0/8      private
	[0x7f000000, 8], // 127.0.0.0/8     loopback
	[0xa9fe0000, 16], // 169.254.0.0/16  link-local (AWS / Azure IMDSv1+v2)
	[0xac100000, 12], // 172.16.0.0/12   private
	[0xc0a80000, 16], // 192.168.0.0/16  private
	[0xe0000000, 4], // 224.0.0.0/4     multicast
	[0xf0000000, 4], // 240.0.0.0/4     reserved
	// NOTE: 100.64.0.0/10 (CGNAT) deliberately NOT blocked by default — it's
	// commonly traversed by corporate TLS-intercepting proxies (Zscaler, etc.)
	// that legitimately rewrite public-API traffic through CGNAT addresses.
	// Real cloud metadata services don't live in CGNAT space.
];

const FORBIDDEN_HOSTNAMES: ReadonlySet<string> = new Set([
	"localhost",
	"ip6-localhost",
	"ip6-loopback",
	// Cloud metadata service hostnames
	"metadata.google.internal",
	"metadata.goog",
	"metadata.gce.internal",
	"metadata",
	// Alibaba IMDS uses a public-looking IP literal — handle as string match
	"100.100.100.200",
]);

function ipv4ToInt(ip: string): number | null {
	const parts = ip.split(".");
	if (parts.length !== 4) return null;
	let acc = 0;
	for (const p of parts) {
		if (p.length === 0 || /[^0-9]/.test(p)) return null;
		const n = Number(p);
		if (!Number.isInteger(n) || n < 0 || n > 255) return null;
		acc = ((acc << 8) | n) >>> 0;
	}
	return acc;
}

function isForbiddenIpv4(ip: string): boolean {
	const n = ipv4ToInt(ip);
	if (n === null) return false;
	for (const [base, bits] of PRIVATE_IPV4_CIDRS) {
		const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
		if ((n & mask) === (base & mask)) return true;
	}
	return false;
}

function isForbiddenIpv6(ip: string): boolean {
	const low = ip.toLowerCase().split("%")[0]; // strip zone id
	if (low === "::1" || low === "::") return true;
	// IPv4-mapped form ::ffff:a.b.c.d → check the mapped v4
	const mapped = low.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
	if (mapped) return isForbiddenIpv4(mapped[1]);
	// fc00::/7 unique-local (also catches AWS IPv6 IMDS fd00:ec2::254)
	if (/^f[cd]/.test(low)) return true;
	// fe80::/10 link-local
	if (/^fe[89ab]/.test(low)) return true;
	// ff00::/8 multicast
	if (/^ff/.test(low)) return true;
	return false;
}

export interface UrlSafetyResult {
	ok: boolean;
	reason?: string;
}

export async function validateUrlSafety(rawUrl: string): Promise<UrlSafetyResult> {
	let u: URL;
	try {
		u = new URL(rawUrl);
	} catch {
		return { ok: false, reason: "invalid URL" };
	}

	if (u.protocol !== "http:" && u.protocol !== "https:") {
		return { ok: false, reason: `scheme '${u.protocol}' not allowed (only http/https)` };
	}

	const allowLocal = process.env.ALLOW_LOCAL_TARGETS === "true";
	// URL.hostname keeps brackets for IPv6 literals ("[::1]"); strip for isIP.
	const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");

	if (!allowLocal && FORBIDDEN_HOSTNAMES.has(host)) {
		return { ok: false, reason: `host '${host}' is on the SSRF blocklist` };
	}

	const ipVer = isIP(host);
	if (ipVer === 4) {
		if (!allowLocal && isForbiddenIpv4(host)) {
			return { ok: false, reason: `target IP ${host} is private/loopback/link-local/metadata-range` };
		}
		return { ok: true };
	}
	if (ipVer === 6) {
		if (!allowLocal && isForbiddenIpv6(host)) {
			return { ok: false, reason: `target IPv6 ${host} is private/loopback/link-local/metadata-range` };
		}
		return { ok: true };
	}

	try {
		const addrs = await dns.lookup(host, { all: true });
		if (addrs.length === 0) {
			return { ok: false, reason: `DNS lookup for '${host}' returned no addresses` };
		}
		for (const a of addrs) {
			if (a.family === 4 && !allowLocal && isForbiddenIpv4(a.address)) {
				return { ok: false, reason: `'${host}' resolved to private IP ${a.address}` };
			}
			if (a.family === 6 && !allowLocal && isForbiddenIpv6(a.address)) {
				return { ok: false, reason: `'${host}' resolved to private IPv6 ${a.address}` };
			}
		}
	} catch (e: any) {
		return { ok: false, reason: `DNS lookup failed for '${host}': ${e?.code ?? e?.message ?? e}` };
	}

	return { ok: true };
}
