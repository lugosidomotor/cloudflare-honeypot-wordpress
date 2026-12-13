/**
 * Small Cloudflare API client (fetch based, works in Workers and Node 22+).
 */

export class CloudflareError extends Error {
  constructor(message, { status, errors } = {}) {
    super(message);
    this.name = 'CloudflareError';
    this.status = status;
    this.errors = errors || [];
  }
}

const EVENTS_QUERY = `query HoneypotEvents($zone: String!, $since: Time!, $until: Time!, $rules: [String!], $limit: Int!) {
  viewer {
    zones(filter: { zoneTag: $zone }) {
      firewallEventsAdaptive(limit: $limit, orderBy: [datetime_ASC], filter: { datetime_geq: $since, datetime_lt: $until, ruleId_in: $rules }) {
        datetime
        clientIP
        clientRequestPath
        clientCountryName
        clientAsn
        ruleId
        action
      }
    }
  }
}`;

export function createClient({ token, fetch: doFetch = globalThis.fetch, base = 'https://api.cloudflare.com/client/v4' } = {}) {
  if (!token) {
    throw new Error('Cloudflare API token missing');
  }
  const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };

  async function call(method, path, { body, query } = {}) {
    const url = new URL(base + path);
    for (const [k, v] of Object.entries(query || {})) {
      if (v !== undefined && v !== null && v !== '') {
        url.searchParams.set(k, String(v));
      }
    }
    const res = await doFetch(url.toString(), { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    let json;
    try {
      json = await res.json();
    } catch {
      throw new CloudflareError(`${method} ${path}: HTTP ${res.status}, response is not JSON`, { status: res.status });
    }
    if (!res.ok || json.success === false) {
      const detail = (json.errors || []).map((e) => `${e.code}: ${e.message}`).join('; ') || `HTTP ${res.status}`;
      throw new CloudflareError(`${method} ${path}: ${detail}`, { status: res.status, errors: json.errors });
    }
    return json;
  }

  return {
    call,

    async findList(accountId, name) {
      const res = await call('GET', `/accounts/${accountId}/rules/lists`);
      return (res.result || []).find((l) => l.name === name) || null;
    },

    async createList(accountId, name, description) {
      return (await call('POST', `/accounts/${accountId}/rules/lists`, { body: { name, kind: 'ip', description } })).result;
    },

    async listItems(accountId, listId) {
      const out = [];
      let cursor;
      for (let page = 0; page < 50; page++) {
        const res = await call('GET', `/accounts/${accountId}/rules/lists/${listId}/items`, { query: { per_page: 500, cursor } });
        out.push(...(res.result || []));
        cursor = res.result_info?.cursors?.after;
        if (!cursor) {
          return out;
        }
      }
      throw new CloudflareError('List pagination did not finish (more than 50 pages)');
    },

    async appendItems(accountId, listId, items) {
      return (await call('POST', `/accounts/${accountId}/rules/lists/${listId}/items`, { body: items })).result?.operation_id;
    },

    async replaceItems(accountId, listId, items) {
      return (await call('PUT', `/accounts/${accountId}/rules/lists/${listId}/items`, { body: items })).result?.operation_id;
    },

    async deleteItems(accountId, listId, ids) {
      return (await call('DELETE', `/accounts/${accountId}/rules/lists/${listId}/items`, { body: { items: ids.map((id) => ({ id })) } })).result?.operation_id;
    },

    /**
     * Security events of the given rules in [since, until).
     */
    async firewallEvents(zoneId, { since, until, ruleIds, limit = 1000 }) {
      const res = await doFetch(`${base}/graphql`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ query: EVENTS_QUERY, variables: { zone: zoneId, since, until, rules: ruleIds, limit } }),
      });
      let json;
      try {
        json = await res.json();
      } catch {
        throw new CloudflareError(`GraphQL: HTTP ${res.status}, response is not JSON`, { status: res.status });
      }
      if (!res.ok || (Array.isArray(json.errors) && json.errors.length)) {
        const detail = (json.errors || []).map((e) => e.message).join('; ') || `HTTP ${res.status}`;
        throw new CloudflareError(`GraphQL: ${detail}`, { status: res.status, errors: json.errors });
      }
      const zone = json.data?.viewer?.zones?.[0];
      if (!zone) {
        throw new CloudflareError('GraphQL: zone not found or not accessible with this token');
      }
      return zone.firewallEventsAdaptive || [];
    },
  };
}
