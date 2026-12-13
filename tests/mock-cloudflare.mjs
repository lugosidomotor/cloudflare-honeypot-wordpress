/**
 * In-memory stand-in for the parts of the Cloudflare API this project uses (lists, list items, bulk
 * operation status, custom rules entrypoint, zone plan, GraphQL security events). List writes are
 * asynchronous like the real API: they stay "pending" for `opPolls` status checks before being applied (or
 * failing). Like the real API, appending an IP that is already listed replaces that entry and its comment.
 */
let seq = 0;
const id = () => (++seq).toString(16).padStart(32, '0');

export function mockCloudflare({
  items = [],
  allowItems = [],
  permanentItems = [],
  plan = 'pro',
  events = [],
  lists = null,
  rules = null,
  graphqlErrors = null,
  failWrites = null,
  opPolls = 1,
  opOutcome = 'completed',
  pageSize = 2,
  onItemsRead = null,
} = {}) {
  const state = {
    lists: lists ?? [
      { id: 'list1', name: 'honeypot_ban', kind: 'ip', description: 'Sources that hit the honeypot trap.', num_items: items.length },
      { id: 'perm1', name: 'honeypot_permanent', kind: 'ip', description: 'Permanent bans.', num_items: permanentItems.length },
      { id: 'allow1', name: 'honeypot_allow', kind: 'ip', description: 'Never banned.', num_items: allowItems.length },
    ],
    items: { list1: items.map((i) => ({ ...i })), perm1: permanentItems.map((i) => ({ ...i })), allow1: allowItems.map((i) => ({ ...i })) },
    ruleset: rules ? { id: 'rs1', rules: rules.map((r) => ({ ...r })) } : null,
    operations: new Map(),
    calls: [],
    notifications: [],
  };

  const reply = (result, extra = {}, status = 200) => new Response(JSON.stringify({ success: true, errors: [], messages: [], result, ...extra }), { status });
  const fail = (status, code, message) => new Response(JSON.stringify({ success: false, errors: [{ code, message }], messages: [], result: null }), { status });

  const place = (rule, position) => {
    const rs = state.ruleset.rules;
    const existing = rs.findIndex((r) => r.id === rule.id);
    if (existing >= 0) {
      rs.splice(existing, 1);
    }
    if (position && 'before' in position) {
      const at = position.before ? rs.findIndex((r) => r.id === position.before) : 0;
      rs.splice(Math.max(0, at), 0, rule);
    } else if (position && 'after' in position) {
      rs.splice(rs.findIndex((r) => r.id === position.after) + 1, 0, rule);
    } else if (existing >= 0) {
      rs.splice(existing, 0, rule);
    } else {
      rs.push(rule);
    }
  };

  const queue = (apply) => {
    const opId = `op-${id()}`;
    state.operations.set(opId, { polls: 0, apply });
    return opId;
  };

  async function fetch(url, init = {}) {
    const u = new URL(url);
    const method = init.method || 'GET';
    if (u.hostname !== 'api.cloudflare.com') {
      state.notifications.push({ url, title: init.headers?.Title, body: init.body });
      return new Response('ok', { status: 200 });
    }
    const path = u.pathname.replace(/^\/client\/v4/, '');
    const body = init.body ? JSON.parse(init.body) : undefined;
    state.calls.push({ method, path, query: Object.fromEntries(u.searchParams), body, auth: init.headers?.Authorization });

    if (path === '/graphql') {
      if (graphqlErrors) {
        return new Response(JSON.stringify({ data: null, errors: graphqlErrors }), { status: 200 });
      }
      const { since, limit } = body.variables;
      const page = events.filter((e) => e.datetime >= since).slice(0, limit);
      return new Response(JSON.stringify({ data: { viewer: { zones: [{ firewallEventsAdaptive: page }] } }, errors: null }), { status: 200 });
    }

    let m;
    if (/^\/accounts\/[^/]+\/rules\/lists$/.test(path)) {
      if (method === 'GET') {
        return reply(state.lists);
      }
      const list = { id: id(), name: body.name, kind: body.kind, description: body.description };
      state.lists.push(list);
      state.items[list.id] = [];
      return reply(list);
    }
    if ((m = /^\/accounts\/[^/]+\/rules\/lists\/bulk_operations\/([^/]+)$/.exec(path))) {
      const op = state.operations.get(m[1]);
      if (!op) {
        return fail(404, 10001, 'operation not found');
      }
      op.polls++;
      if (op.polls < opPolls) {
        return reply({ id: m[1], status: 'running' });
      }
      if (!op.done) {
        op.done = true;
        if (opOutcome === 'completed') {
          op.apply();
        }
      }
      return reply({ id: m[1], status: opOutcome, ...(opOutcome === 'failed' ? { error: 'item limit exceeded' } : {}) });
    }
    if ((m = /^\/accounts\/[^/]+\/rules\/lists\/([^/]+)$/.exec(path))) {
      const list = state.lists.find((l) => l.id === m[1]);
      if (!list) {
        return fail(404, 10000, 'list not found');
      }
      if (method === 'GET') {
        return reply({ ...list, num_items: (state.items[list.id] || []).length });
      }
      if (method === 'PUT') {
        list.description = body.description;
        return reply(list);
      }
      if (method === 'DELETE') {
        state.lists = state.lists.filter((l) => l.id !== m[1]);
        return reply({ id: m[1] });
      }
    }
    if ((m = /^\/accounts\/[^/]+\/rules\/lists\/([^/]+)\/items$/.exec(path))) {
      const listId = m[1];
      if (!state.lists.some((l) => l.id === listId)) {
        return fail(404, 10000, 'list not found');
      }
      if (method === 'GET') {
        const all = state.items[listId] || [];
        const start = Number(u.searchParams.get('cursor') || 0);
        const page = all.slice(start, start + pageSize);
        const after = start + pageSize < all.length ? String(start + pageSize) : undefined;
        if (!after && onItemsRead) {
          onItemsRead(state);
        }
        return reply(page, { result_info: { cursors: after ? { after } : {} } });
      }
      if (failWrites) {
        return fail(400, 10000, failWrites);
      }
      if (method === 'POST') {
        return reply({
          operation_id: queue(() => {
            for (const item of body) {
              const at = state.items[listId].findIndex((i) => i.ip === item.ip);
              if (at >= 0) {
                state.items[listId][at] = { ...state.items[listId][at], ...item }; // replaces the comment
              } else {
                state.items[listId].push({ id: id(), ...item });
              }
            }
          }),
        });
      }
      if (method === 'DELETE') {
        const gone = new Set(body.items.map((i) => i.id));
        return reply({ operation_id: queue(() => (state.items[listId] = state.items[listId].filter((i) => !gone.has(i.id)))) });
      }
      return fail(405, 10000, `${method} not allowed on list items in this mock`);
    }

    if (/^\/zones\/[^/]+$/.test(path) && method === 'GET') {
      return plan ? reply({ id: 'zone', plan: { legacy_id: plan, name: `${plan} Website` } }) : fail(403, 9109, 'Unauthorized to access requested resource');
    }
    if (/^\/zones\/[^/]+\/rulesets\/phases\/http_request_firewall_custom\/entrypoint$/.test(path)) {
      if (method === 'GET') {
        return state.ruleset ? reply(state.ruleset) : fail(404, 10003, 'could not find entrypoint ruleset');
      }
      state.ruleset = { id: 'rs1', rules: body.rules.map((r) => ({ id: id(), ...r })) };
      return reply(state.ruleset);
    }
    if (/^\/zones\/[^/]+\/rulesets\/[^/]+\/rules$/.test(path) && method === 'POST') {
      const { position, ...rule } = body;
      place({ id: id(), ...rule }, position);
      return reply(state.ruleset);
    }
    if ((m = /^\/zones\/[^/]+\/rulesets\/[^/]+\/rules\/([^/]+)$/.exec(path))) {
      const at = state.ruleset.rules.findIndex((r) => r.id === m[1]);
      if (at < 0) {
        return fail(404, 10004, 'rule not found');
      }
      if (method === 'PATCH') {
        const { position, ...rule } = body;
        place({ id: m[1], ...rule }, position);
      } else if (method === 'DELETE') {
        state.ruleset.rules.splice(at, 1);
      }
      return reply(state.ruleset);
    }
    return fail(404, 7003, `no route for ${method} ${path}`);
  }

  return { fetch, state };
}
