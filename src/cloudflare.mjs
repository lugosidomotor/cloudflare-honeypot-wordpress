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

/**
 * True if a list write was rejected because another bulk operation is still running (one per account).
 */
export function isBusyError(error) {
  return /bulk operation|outstanding|pending operation/i.test(String(error?.message || ''));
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

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export function createClient({ token, fetch: doFetch = globalThis.fetch, base = 'https://api.cloudflare.com/client/v4', sleep = defaultSleep } = {}) {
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

  async function graphql(query, variables) {
    const res = await doFetch(`${base}/graphql`, { method: 'POST', headers, body: JSON.stringify({ query, variables }) });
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
    return json.data;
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

    async getList(accountId, listId) {
      return (await call('GET', `/accounts/${accountId}/rules/lists/${listId}`)).result;
    },

    async updateListDescription(accountId, listId, description) {
      return (await call('PUT', `/accounts/${accountId}/rules/lists/${listId}`, { body: { description: description.slice(0, 500) } })).result;
    },

    async listItems(accountId, listId) {
      const out = [];
      let cursor;
      for (let page = 0; page < 25; page++) {
        const res = await call('GET', `/accounts/${accountId}/rules/lists/${listId}/items`, { query: { per_page: 500, cursor } });
        out.push(...(res.result || []));
        cursor = res.result_info?.cursors?.after;
        if (!cursor) {
          return out;
        }
      }
      throw new CloudflareError('List pagination did not finish (more than 25 pages)');
    },

    async appendItems(accountId, listId, items) {
      return (await call('POST', `/accounts/${accountId}/rules/lists/${listId}/items`, { body: items })).result?.operation_id;
    },

    async deleteItems(accountId, listId, ids) {
      return (await call('DELETE', `/accounts/${accountId}/rules/lists/${listId}/items`, { body: { items: ids.map((id) => ({ id })) } })).result?.operation_id;
    },

    /**
     * One status check of an asynchronous list operation: 'completed', 'failed' (with error), 'pending'
     * (pending / running) or 'unknown' (the operation record no longer exists).
     */
    async getOperation(accountId, operationId) {
      try {
        const res = await call('GET', `/accounts/${accountId}/rules/lists/bulk_operations/${operationId}`);
        const status = res.result?.status;
        return status === 'completed' || status === 'failed' ? { status, error: res.result?.error } : { status: 'pending' };
      } catch (error) {
        if (error.status === 404) {
          return { status: 'unknown' };
        }
        throw error;
      }
    },

    /**
     * Polls an operation until it finishes or the attempts run out (then 'pending').
     */
    async waitForOperation(accountId, operationId, { attempts = 5, delayMs = 1000 } = {}) {
      for (let i = 0; i < attempts; i++) {
        if (i > 0) {
          await sleep(delayMs);
        }
        const outcome = await this.getOperation(accountId, operationId);
        if (outcome.status !== 'pending') {
          return outcome;
        }
      }
      return { status: 'pending' };
    },

    /**
     * Security events of the given rules in [since, until), paginated by time (max `maxPages` pages).
     * The dataset is adaptively sampled: under heavy load individual events can be missing.
     */
    async firewallEvents(zoneId, { since, until, ruleIds, limit = 1000, maxPages = 5 }) {
      const events = [];
      let from = since;
      let truncated = false;
      for (let page = 0; page < maxPages; page++) {
        const data = await graphql(EVENTS_QUERY, { zone: zoneId, since: from, until, rules: ruleIds, limit });
        const zone = data?.viewer?.zones?.[0];
        if (!zone) {
          throw new CloudflareError('GraphQL: zone not found or not accessible with this token');
        }
        const batch = zone.firewallEventsAdaptive || [];
        events.push(...batch);
        if (batch.length < limit) {
          return { events, truncated };
        }
        const last = batch[batch.length - 1].datetime;
        if (last === from) {
          // A whole page within one second: skip the rest of that second and keep going.
          truncated = true;
          from = new Date(Date.parse(last) + 1000).toISOString();
        } else {
          from = last; // Inclusive: boundary events may repeat; the planner deduplicates per source.
        }
        if (Date.parse(from) >= Date.parse(until)) {
          return { events, truncated };
        }
      }
      return { events, truncated: true };
    },
  };
}
