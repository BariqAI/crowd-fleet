// report.bariq.ai: stores install reports. They are encrypted on the PC; only ftower's inbox.pem can read them.
// READ_TOKEN_SHA256 is the hash of ftower's random 256-bit token, so publishing it is harmless.
const READ_TOKEN_SHA256 = '354ae5a968418306dfb23f9f13b302d0db74856baa1f21ef9f49b67a5259f478';
const MAX_BYTES = 32768;
async function authorized(request) {
  const token = (request.headers.get('Authorization') || '').replace(/^Bearer /, '');
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token)));
  return [...hash].map(b => b.toString(16).padStart(2, '0')).join('') === READ_TOKEN_SHA256;
}
export default {
  async fetch(request, env) {
    const id = new URL(request.url).pathname.slice(1);
    if (request.method === 'POST' && !id) {
      // shortcut: no rate limit beyond the KV daily write quota; add a Cloudflare rate rule if anyone spams it.
      if (Number(request.headers.get('Content-Length') || 0) > MAX_BYTES) return new Response('too large', { status: 413 });
      const body = await request.text();
      if (body.length > MAX_BYTES) return new Response('too large', { status: 413 });
      let report;
      try { report = JSON.parse(body); } catch { return new Response('bad report', { status: 400 }); }
      if (!report || report.v !== 1 || !['key', 'iv', 'data', 'mac'].every(f => typeof report[f] === 'string')) return new Response('bad report', { status: 400 });
      await env.REPORTS.put(`${new Date().toISOString()}_${crypto.randomUUID()}`, body, { expirationTtl: 30 * 86400 });
      return new Response('stored', { status: 201 });
    }
    if (!(await authorized(request))) return new Response('not found', { status: 404 });
    if (request.method === 'GET' && !id) return Response.json((await env.REPORTS.list()).keys.map(k => k.name));
    if (request.method === 'GET') { const body = await env.REPORTS.get(decodeURIComponent(id)); return new Response(body ?? 'not found', { status: body ? 200 : 404 }); }
    if (request.method === 'DELETE' && id) { await env.REPORTS.delete(decodeURIComponent(id)); return new Response('deleted'); }
    return new Response('not found', { status: 404 });
  },
};
