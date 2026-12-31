import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map(Number);
  return (
    ((parts[0]! << 24) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0
  );
}

function isPrivateIpv4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  const ranges: Array<[number, number]> = [
    [ipv4ToInt("0.0.0.0"), ipv4ToInt("0.255.255.255")],
    [ipv4ToInt("10.0.0.0"), ipv4ToInt("10.255.255.255")],
    [ipv4ToInt("100.64.0.0"), ipv4ToInt("100.127.255.255")],
    [ipv4ToInt("127.0.0.0"), ipv4ToInt("127.255.255.255")],
    [ipv4ToInt("169.254.0.0"), ipv4ToInt("169.254.255.255")],
    [ipv4ToInt("172.16.0.0"), ipv4ToInt("172.31.255.255")],
    [ipv4ToInt("192.0.0.0"), ipv4ToInt("192.0.0.255")],
    [ipv4ToInt("192.0.2.0"), ipv4ToInt("192.0.2.255")],
    [ipv4ToInt("192.88.99.0"), ipv4ToInt("192.88.99.255")],
    [ipv4ToInt("192.168.0.0"), ipv4ToInt("192.168.255.255")],
    [ipv4ToInt("198.18.0.0"), ipv4ToInt("198.19.255.255")],
    [ipv4ToInt("198.51.100.0"), ipv4ToInt("198.51.100.255")],
    [ipv4ToInt("203.0.113.0"), ipv4ToInt("203.0.113.255")],
    [ipv4ToInt("224.0.0.0"), ipv4ToInt("255.255.255.255")],
  ];
  return ranges.some(([start, end]) => n >= start && n <= end);
}

function extractMappedIpv4(lowerIpv6: string): string | null {
  if (!lowerIpv6.startsWith("::ffff:")) return null;
  const tail = lowerIpv6.slice("::ffff:".length);
  if (net.isIPv4(tail)) return tail;
  const hexParts = tail.split(":");
  if (hexParts.length === 2) {
    const hi = Number.parseInt(hexParts[0]!, 16);
    const lo = Number.parseInt(hexParts[1]!, 16);
    if (!Number.isNaN(hi) && !Number.isNaN(lo) && hi <= 0xffff && lo <= 0xffff) {
      return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
  }
  return null;
}

export function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    return isPrivateIpv4(ip);
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    const mapped = extractMappedIpv4(lower);
    if (mapped) {
      return isPrivateIpv4(mapped);
    }
    return (
      lower === "::" ||
      lower === "::1" ||
      lower.startsWith("fe80:") ||
      lower.startsWith("fe9") ||
      lower.startsWith("fea") ||
      lower.startsWith("feb") ||
      lower.startsWith("fc") ||
      lower.startsWith("fd") ||
      lower.startsWith("ff") ||
      lower.startsWith("2001:db8:")
    );
  }
  return true;
}

function isAllowlistedPrivateHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  const extra = (process.env.ALLOWED_PRIVATE_HOSTS ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (extra.includes(lower)) return true;
  if (lower === "localhost" || lower === "127.0.0.1" || lower === "::1" || lower === "[::1]") {
    return true;
  }
  if (net.isIP(hostname) && isPrivateIp(hostname)) {
    return true;
  }
  return false;
}

/**
 * Validates an outbound URL against SSRF, requiring HTTPS except for allowlisted private hosts,
 * resolving DNS once, and returning the pinned IP address.
 */
export async function validateOutboundUrl(
  rawUrl: string,
  allowPrivateNetwork = false
): Promise<
  | { ok: true; url: URL; resolvedAddress: string; family: 4 | 6 }
  | { ok: false; reason: string }
> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: "Invalid URL" };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, reason: "Only http/https protocols are permitted" };
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, "");
  if (parsed.protocol === "http:") {
    if (!allowPrivateNetwork || !isAllowlistedPrivateHost(hostname)) {
      return {
        ok: false,
        reason: "HTTPS is required except for allowlisted private hosts",
      };
    }
  }

  if (net.isIP(hostname)) {
    if (!allowPrivateNetwork && isPrivateIp(hostname)) {
      return { ok: false, reason: `Blocked private IP address: ${hostname}` };
    }
    return {
      ok: true,
      url: parsed,
      resolvedAddress: hostname,
      family: net.isIPv6(hostname) ? 6 : 4,
    };
  }

  if (!allowPrivateNetwork && (hostname === "localhost" || hostname.endsWith(".local"))) {
    return { ok: false, reason: `Blocked local hostname: ${hostname}` };
  }

  try {
    const records = await dns.lookup(hostname, { all: true });
    if (records.length === 0) {
      return { ok: false, reason: `DNS resolution returned no records for ${hostname}` };
    }
    for (const rec of records) {
      if (!allowPrivateNetwork && isPrivateIp(rec.address)) {
        return {
          ok: false,
          reason: `Hostname ${hostname} resolved to blocked private IP ${rec.address}`,
        };
      }
    }
    const first = records[0]!;
    return {
      ok: true,
      url: parsed,
      resolvedAddress: first.address,
      family: first.family === 6 ? 6 : 4,
    };
  } catch {
    return { ok: false, reason: `DNS resolution failed for ${hostname}` };
  }
}

/**
 * Performs an HTTP(S) request pinned to the single validated IP address and refuses redirects.
 */
export async function pinnedFetch(
  rawUrl: string,
  options: {
    method: "GET" | "POST";
    headers?: Record<string, string>;
    body?: string;
    timeoutMs?: number;
  },
  allowPrivateNetwork = false
): Promise<{ ok: boolean; status: number; text: string }> {
  const check = await validateOutboundUrl(rawUrl, allowPrivateNetwork);
  if (!check.ok) {
    throw new Error(check.reason);
  }

  const { url, resolvedAddress, family } = check;
  const mod = url.protocol === "https:" ? https : http;

  return await new Promise((resolve, reject) => {
    const req = mod.request(
      url,
      {
        method: options.method,
        headers: options.headers,
        timeout: options.timeoutMs ?? 15_000,
        lookup: (_hostname, opts, cb) => {
          if (typeof opts === "object" && opts && "all" in opts && opts.all) {
            (
              cb as unknown as (
                err: NodeJS.ErrnoException | null,
                addresses: Array<{ address: string; family: number }>
              ) => void
            )(null, [{ address: resolvedAddress, family }]);
          } else {
            cb(null, resolvedAddress, family);
          }
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          res.resume();
          reject(new Error(`Outbound redirects are refused (HTTP ${status})`));
          return;
        }
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            ok: status >= 200 && status < 300,
            status,
            text: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error("Outbound request timed out"));
    });
    req.on("error", reject);
    if (options.body) {
      req.write(options.body);
    }
    req.end();
  });
}
