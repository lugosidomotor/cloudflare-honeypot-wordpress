/**
 * The trap: one data file (config/trap-paths.json) produces both the Cloudflare rule expression and an
 * equivalent JavaScript matcher, so the false-positive tests check exactly what is deployed.
 *
 * Only operators available on every Cloudflare plan are used (no regular expressions, which need
 * Business or higher): contains, wildcard (case-insensitive, whole-path match), starts_with(), lower().
 */

const FIELD = 'http.request.uri.path';
const TYPES = new Set(['prefix', 'contains', 'wildcard']);

function literal(value) {
  if (typeof value !== 'string' || value === '' || /["\\\u0000-\u001f]/.test(value)) {
    throw new Error(`Unsupported trap value: ${JSON.stringify(value)}`);
  }
  return `"${value}"`;
}

export function validateSpec(spec) {
  if (!spec || !Array.isArray(spec.patterns)) {
    throw new Error('Trap spec needs a "patterns" array');
  }
  for (const p of spec.patterns) {
    if (!TYPES.has(p.type)) {
      throw new Error(`Unknown trap pattern type: ${p.type}`);
    }
    literal(p.value);
    if (p.type === 'wildcard' && p.lower) {
      throw new Error('wildcard is already case-insensitive; remove "lower"');
    }
  }
  for (const prefix of spec.dotfiles?.exceptPrefixes || []) {
    literal(prefix);
  }
  return spec;
}

/**
 * Cloudflare Rules language expression for the trap rule.
 */
export function buildTrapExpression(spec) {
  validateSpec(spec);
  const parts = [];

  if (spec.dotfiles?.enabled) {
    const except = (spec.dotfiles.exceptPrefixes || []).map((p) => ` and not starts_with(${FIELD}, ${literal(p)})`).join('');
    parts.push(`(${FIELD} contains "/."${except})`);
  }
  for (const p of spec.patterns) {
    const field = p.lower ? `lower(${FIELD})` : FIELD;
    const value = p.lower ? p.value.toLowerCase() : p.value;
    if (p.type === 'prefix') {
      parts.push(`starts_with(${field}, ${literal(value)})`);
    } else if (p.type === 'contains') {
      parts.push(`${field} contains ${literal(value)}`);
    } else {
      parts.push(`${FIELD} wildcard ${literal(p.value)}`);
    }
  }
  if (!parts.length) {
    throw new Error('Trap spec matches nothing');
  }

  const expression = `(${parts.join(' or ')})`;
  return spec.excludeVerifiedBots ? `${expression} and not cf.client.bot` : expression;
}

function wildcardToRegExp(pattern) {
  const body = pattern.split('*').map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('[\\s\\S]*');
  return new RegExp(`^${body}$`, 'i');
}

/**
 * Same semantics as the generated expression (verified-bot exclusion aside): true if the path is trapped.
 */
export function matchesTrap(path, spec) {
  validateSpec(spec);
  const lowerPath = path.toLowerCase();

  if (spec.dotfiles?.enabled && path.includes('/.') && !(spec.dotfiles.exceptPrefixes || []).some((p) => path.startsWith(p))) {
    return true;
  }
  return spec.patterns.some((p) => {
    const subject = p.lower ? lowerPath : path;
    const value = p.lower ? p.value.toLowerCase() : p.value;
    if (p.type === 'prefix') {
      return subject.startsWith(value);
    }
    if (p.type === 'contains') {
      return subject.includes(value);
    }
    return wildcardToRegExp(p.value).test(path);
  });
}
