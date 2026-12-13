/**
 * In-memory stand-in for the parts of the Cloudflare API this project uses (lists, list items, custom
 * rules entrypoint, GraphQL security events). Records every call.
 */
let seq = 0;
const id = () => (++seq).toString(16).padStart(32, '0');

export function mockCloudflare({ items = [], events = [], lists = [], rules = null, graphqlErrors = null, failWrites = false, pageSize = 2 } = {}) {
  const state = {
    lists: lists.map((l) => ({ ...l })),
    items: items.map((i) => ({ ...i })),
    ruleset: rules ? { id: 'rs1', rules: rules.map((r) => ({ ...r })) } : null,
    calls: [],
  };

  const reply = (result, extra = {}, status = 200) => new Response(JSON.stringify({ success: true, errors: [], messages: [], result, ...extra }), { status });
  const fail = (status, code, message) => new Response(JSON.stringify({ success: false, errors: [{ code, message }], messages: [], result: null }), { status });

  const place = (rule, position) => {
    const rs = state.ruleset.rules;
    if (position && 'before' in position) {
      const at = position.before ? rs.findIndex((r) => r.id === position.before) : 0;
      rs.splice(Math.max(0, at), 0, rule);
    } else if (position && 'after' in position) {
      rs.splice(rs.findIndex((r) => r.id === position.after) + 1, 0, rule);
    } else {
      rs.push(rule);
    }
  };

  async function fetch(url, init = {}) {
    const u = new URL(url);
    const path = u.pathname.replace(/^\/client\/v4/, '');
    const method = init.method || 'GET';
    const body = init.body ? JSON.parse(init.body) : undefined;
    state.calls.push({ method, path, query: Object.fromEntries(u.searchParams), body, auth: init.headers?.Authorization });

    if (path === '/graphql') {
      if (graphqlErrors) {
        return new Response(JSON.stringify({ data: null, errors: graphqlErrors }), { status: 200 });
      }
      return new Response(JSON.stringify({ data: { viewer: { zones: [{ firewallEventsAdaptive: events }] } }, errors: null }), { status: 200 });
    }

    let m;
    if ((m = /^\/accounts\/[^/]+\/rules\/lists$/.exec(path))) {
      if (method === 'GET') {
        return reply(state.lists);
      }
      const list = { id: id(), name: body.name, kind: body.kind, description: body.description };
      state.lists.push(list);
      return reply(list);
    }
    if ((m = /^\/accounts\/[^/]+\/rules\/lists\/([^/]+)$/.exec(path)) && method === 'DELETE') {
      state.lists = state.lists.filter((l) => l.id !== m[1]);
      return reply({ id: m[1] });
    }
    if (/^\/accounts\/[^/]+\/rules\/lists\/[^/]+\/items$/.test(path)) {
      if (method === 'GET') {
        const start = Number(u.searchParams.get('cursor') || 0);
        const page = state.items.slice(start, start + pageSize);
        const after = start + pageSize < state.items.length ? String(start + pageSize) : undefined;
        return reply(page, { result_info: { cursors: after ? { after } : {} } });
      }
      if (failWrites) {
        return fail(400, 10000, 'There is an outstanding bulk operation on this account');
      }
      if (method === 'POST') {
        state.items.push(...body.map((i) => ({ id: id(), ...i })));
      } else if (method === 'PUT') {
        state.items = body.map((i) => ({ id: id(), ...i }));
      } else if (method === 'DELETE') {
        const gone = new Set(body.items.map((i) => i.id));
        state.items = state.items.filter((i) => !gone.has(i.id));
      }
      return reply({ operation_id: `op-${id()}` });
    }

    if (/^\/zones\/[^/]+\/rulesets\/phases\/http_request_firewall_custom\/entrypoint$/.test(path)) {
      if (method === 'GET') {
        return state.ruleset ? reply(state.ruleset) : fail(404, 10003, 'could not find entrypoint ruleset');
      }
      state.ruleset = { id: 'rs1', rules: body.rules.map((r) => ({ id: id(), ...r })) };
      return reply(state.ruleset);
    }
    if ((m = /^\/zones\/[^/]+\/rulesets\/([^/]+)\/rules$/.exec(path)) && method === 'POST') {
      const { position, ...rule } = body;
      place({ id: id(), ...rule }, position);
      return reply(state.ruleset);
    }
    if ((m = /^\/zones\/[^/]+\/rulesets\/([^/]+)\/rules\/([^/]+)$/.exec(path))) {
      const at = state.ruleset.rules.findIndex((r) => r.id === m[2]);
      if (at < 0) {
        return fail(404, 10004, 'rule not found');
      }
      if (method === 'PATCH') {
        state.ruleset.rules[at] = { id: m[2], ...body };
      } else if (method === 'DELETE') {
        state.ruleset.rules.splice(at, 1);
      }
      return reply(state.ruleset);
    }
    return fail(404, 7003, `no route for ${method} ${path}`);
  }

  return { fetch, state };
}
