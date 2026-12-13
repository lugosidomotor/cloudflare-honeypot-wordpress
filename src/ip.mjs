/**
 * Minimal IPv4 / IPv6 parsing, CIDR arithmetic and canonical formatting (BigInt based, no dependencies).
 */

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function parseV4(s) {
  const m = V4.exec(s);
  if (!m) {
    return null;
  }
  const octets = m.slice(1).map(Number);
  if (octets.some((o) => o > 255) || m.slice(1).some((o) => o.length > 1 && o.startsWith('0'))) {
    return null;
  }
  return { v: 4, n: octets.reduce((acc, o) => (acc << 8n) | BigInt(o), 0n) };
}

function parseV6(input) {
  let s = input.toLowerCase();
  if (!s.includes(':') || s.includes('%')) {
    return null;
  }
  // Embedded IPv4 (e.g. ::ffff:192.0.2.1).
  const lastColon = s.lastIndexOf(':');
  const tail = s.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseV4(tail);
    if (!v4) {
      return null;
    }
    s = `${s.slice(0, lastColon + 1)}${(v4.n >> 16n).toString(16)}:${(v4.n & 0xffffn).toString(16)}`;
  }

  const halves = s.split('::');
  if (halves.length > 2) {
    return null;
  }
  const head = halves[0] ? halves[0].split(':') : [];
  let groups;
  if (halves.length === 1) {
    groups = head;
  } else {
    const rest = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - head.length - rest.length;
    if (missing < 1) {
      return null;
    }
    groups = [...head, ...Array(missing).fill('0'), ...rest];
  }
  if (groups.length !== 8) {
    return null;
  }

  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) {
      return null;
    }
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  return { v: 6, n };
}

export function parseIp(ip) {
  if (typeof ip !== 'string') {
    return null;
  }
  const s = ip.trim();
  return parseV4(s) || parseV6(s);
}

function maxBits(v) {
  return v === 4 ? 32 : 128;
}

function mask(v, bits) {
  const max = BigInt(maxBits(v));
  const host = max - BigInt(bits);
  return ((1n << max) - 1n) ^ ((1n << host) - 1n);
}

/**
 * "203.0.113.7", "203.0.113.0/24", "2001:db8::/32" → { v, bits, net } (host bits cleared), or null.
 */
export function parseCidr(input) {
  const parts = String(input).trim().split('/');
  if (parts.length > 2) {
    return null;
  }
  const ip = parseIp(parts[0]);
  if (!ip) {
    return null;
  }
  const max = maxBits(ip.v);
  if (parts.length === 2 && !/^\d{1,3}$/.test(parts[1])) {
    return null;
  }
  const bits = parts.length === 2 ? Number(parts[1]) : max;
  if (bits > max) {
    return null;
  }
  return { v: ip.v, bits, net: ip.n & mask(ip.v, bits) };
}

/**
 * True if `inner` (an IP string or a parsed CIDR) lies completely inside `outer` (a parsed CIDR).
 */
export function covers(outer, inner) {
  const c = typeof inner === 'string' ? parseCidr(inner) : inner;
  return Boolean(c) && c.v === outer.v && c.bits >= outer.bits && (c.net & mask(outer.v, outer.bits)) === outer.net;
}

/**
 * True if the two parsed CIDRs share at least one address.
 */
export function overlaps(a, b) {
  return Boolean(a && b) && a.v === b.v && (covers(a, b) || covers(b, a));
}

/**
 * Index of CIDRs for near-constant-time "is this network covered?" checks: one hash set per distinct
 * prefix length (in practice /32, /64, /128 and a few manual ranges), instead of scanning every entry.
 */
export function buildIndex(cidrs) {
  const sets = new Map();
  for (const c of cidrs) {
    if (!c) {
      continue;
    }
    const key = `${c.v}/${c.bits}`;
    if (!sets.has(key)) {
      sets.set(key, { v: c.v, bits: c.bits, nets: new Set() });
    }
    sets.get(key).nets.add(c.net.toString(16));
  }
  const groups = [...sets.values()];
  return {
    size: groups.reduce((n, g) => n + g.nets.size, 0),
    covers(target) {
      return groups.some((g) => g.v === target.v && g.bits <= target.bits && g.nets.has((target.net & mask(g.v, g.bits)).toString(16)));
    },
  };
}

function formatV4(n) {
  return [24n, 16n, 8n, 0n].map((s) => ((n >> s) & 255n).toString()).join('.');
}

function formatV6(n) {
  const g = [];
  for (let i = 7; i >= 0; i--) {
    g.push(((n >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  let best = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] !== '0') {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === '0') {
      j++;
    }
    if (j - i >= 2 && j - i > bestLen) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  if (best < 0) {
    return g.join(':');
  }
  return `${g.slice(0, best).join(':')}::${g.slice(best + bestLen).join(':')}`;
}

/**
 * Canonical text form ("203.0.113.7", "203.0.113.0/24", "2001:db8:1:2::/64").
 */
export function formatCidr(c) {
  const addr = c.v === 4 ? formatV4(c.net) : formatV6(c.net);
  return c.bits === maxBits(c.v) ? addr : `${addr}/${c.bits}`;
}

/**
 * What to ban for a client IP: the address itself for IPv4, its /prefix network for IPv6 (scanners rotate
 * addresses inside one allocation). Returns { key, cidr } or null for an invalid address.
 */
export function banTarget(ip, v6Prefix = 64) {
  const parsed = parseIp(ip);
  if (!parsed) {
    return null;
  }
  const bits = parsed.v === 4 ? 32 : v6Prefix;
  const cidr = { v: parsed.v, bits, net: parsed.n & mask(parsed.v, bits) };
  return { key: formatCidr(cidr), cidr };
}

/**
 * Comma / whitespace separated CIDRs or addresses. Throws on an invalid entry (configuration error).
 */
export function parseAllowlist(text) {
  return String(text || '')
    .split(/[\s,]+/)
    .filter(Boolean)
    .map((entry) => {
      const c = parseCidr(entry);
      if (!c) {
        throw new Error(`Invalid ALLOWLIST entry: ${entry}`);
      }
      return c;
    });
}
