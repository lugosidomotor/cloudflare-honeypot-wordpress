/**
 * The trap: one data file (config/trap-paths.json) produces both Cloudflare rule expressions and an
 * equivalent JavaScript classifier, so the false-positive tests check exactly what is deployed.
 *
 * Only operators available on every Cloudflare plan are used (no regular expressions, which need
 * Business or higher): contains, wildcard (case-insensitive, whole-path match), starts_with(), ends_with(), lower().
 *
 * Two tiers and two rules:
 *   trap_ban    ban-tier paths from anyone except verified bots → edge 404; its events feed the ban list
 *   trap_block  block-tier paths, and ban-tier paths from verified bots → edge 404; never banned
 */

const FIELD = 'http.request.uri.path';
const TYPES = new Set(['prefix', 'suffix', 'contains', 'wildcard']);
const TIERS = ['ban', 'block'];

function literal(value) {
  if (typeof value !== 'string' || value === '' || /["\\\u0000-\u001f]/.test(value)) {
    throw new Error(`Unsupported trap value: ${JSON.stringify(value)}`);
  }
  return `"${value}"`;
}

function validateTier(name, tier) {
  if (!tier || !Array.isArray(tier.patterns)) {
    throw new Error(`Trap tier "${name}" needs a "patterns" array`);
  }
  for (const p of tier.patterns) {
    if (!TYPES.has(p.type)) {
      throw new Error(`Unknown trap pattern type: ${p.type}`);
    }
    literal(p.value);
    if (p.type === 'wildcard' && p.lower) {
      throw new Error('wildcard is already case-insensitive; remove "lower"');
    }
  }
  for (const prefix of tier.dotfiles?.exceptPrefixes || []) {
    literal(prefix);
    if (!prefix.startsWith('/') || !prefix.endsWith('/')) {
      throw new Error(`Dotfile exception must start and end with "/": ${prefix}`);
    }
  }
}

export function validateSpec(spec) {
  if (!spec || !spec.tiers) {
    throw new Error('Trap spec needs "tiers" (ban, block)');
  }
  for (const name of TIERS) {
    validateTier(name, spec.tiers[name]);
  }
  return spec;
}

function dotfileParts(dotfiles) {
  if (!dotfiles?.enabled) {
    return [];
  }
  const prefixes = dotfiles.exceptPrefixes || [];
  const except = prefixes.map((p) => ` and not starts_with(${FIELD}, ${literal(p)})`).join('');
  // Under an excepted prefix (e.g. /.well-known/), a further dot segment is still trapped.
  const nested = prefixes.map((p) => `${FIELD} wildcard ${literal(`${p.slice(0, -1)}*/.*`)}`);
  return [`(${FIELD} contains "/."${except})`, ...nested];
}

/**
 * "(a or b or …)" for one tier, without any bot clause.
 */
export function tierCondition(tier) {
  const parts = [...dotfileParts(tier.dotfiles)];
  for (const p of tier.patterns) {
    const field = p.lower ? `lower(${FIELD})` : FIELD;
    const value = p.lower ? p.value.toLowerCase() : p.value;
    if (p.type === 'prefix') {
      parts.push(`starts_with(${field}, ${literal(value)})`);
    } else if (p.type === 'suffix') {
      parts.push(`ends_with(${field}, ${literal(value)})`);
    } else if (p.type === 'contains') {
      parts.push(`${field} contains ${literal(value)}`);
    } else {
      parts.push(`${FIELD} wildcard ${literal(p.value)}`);
    }
  }
  if (!parts.length) {
    throw new Error('Trap tier matches nothing');
  }
  return `(${parts.join(' or ')})`;
}

/**
 * Expressions of the two trap rules.
 */
export function buildTrapExpressions(spec) {
  validateSpec(spec);
  const ban = tierCondition(spec.tiers.ban);
  const block = tierCondition(spec.tiers.block);
  return {
    ban: `${ban} and not cf.client.bot`,
    block: `${block} or (${ban} and cf.client.bot)`,
  };
}

function wildcardToRegExp(pattern) {
  const body = pattern.split('*').map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('[\\s\\S]*');
  return new RegExp(`^${body}$`, 'i');
}

function tierMatches(path, tier) {
  const lowerPath = path.toLowerCase();
  const d = tier.dotfiles;
  if (d?.enabled) {
    const prefixes = d.exceptPrefixes || [];
    if (path.includes('/.') && !prefixes.some((p) => path.startsWith(p))) {
      return true;
    }
    if (prefixes.some((p) => wildcardToRegExp(`${p.slice(0, -1)}*/.*`).test(path))) {
      return true;
    }
  }
  return tier.patterns.some((p) => {
    const subject = p.lower ? lowerPath : path;
    const value = p.lower ? p.value.toLowerCase() : p.value;
    if (p.type === 'prefix') {
      return subject.startsWith(value);
    }
    if (p.type === 'suffix') {
      return subject.endsWith(value);
    }
    if (p.type === 'contains') {
      return subject.includes(value);
    }
    return wildcardToRegExp(p.value).test(path);
  });
}

/**
 * Same semantics as the generated expressions: 'ban', 'block' or null (not trapped).
 */
export function classifyPath(path, spec, { verifiedBot = false } = {}) {
  validateSpec(spec);
  if (tierMatches(path, spec.tiers.ban)) {
    return verifiedBot ? 'block' : 'ban';
  }
  return tierMatches(path, spec.tiers.block) ? 'block' : null;
}
