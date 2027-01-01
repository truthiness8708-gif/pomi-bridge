// Vercel serverless inbox: receives Pomi's approved ActivityPub reply
// and posts it into the SetTalk room encoded in inReplyTo (?room=<id>).
// Env: SETTOK_TOKEN (SetTalk acct-ai bearer token)
const crypto = require('crypto');

async function getRawBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return Buffer.concat(chunks);
}

function parseSignature(header) {
  const out = {};
  for (const part of String(header || '').split(',')) {
    const m = part.trim().match(/^(\w+)="([^"]*)"$/);
    if (m) out[m[1]] = m[2];
  }
  return out;
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ ok: false });
  const raw = await getRawBody(req);
  let activity;
  try { activity = JSON.parse(raw.toString('utf8')); }
  catch { return res.status(400).json({ ok: false }); }

  // Verify HTTP signature against the sender actor's public key.
  try {
    const sig = parseSignature(req.headers.signature);
    const actorUrl = String(activity.actor || '');
    if (!actorUrl.startsWith('https://in.pomi.to/')) throw new Error('actor');
    const actor = await (await fetch(actorUrl, { headers: { Accept: 'application/activity+json' } })).json();
    const pem = actor.publicKey && actor.publicKey.publicKeyPem;
    if (!pem) throw new Error('key');
    const digest = 'SHA-256=' + crypto.createHash('sha256').update(raw).digest('base64');
    if (req.headers.digest !== digest) throw new Error('digest');
    const signed = (sig.headers || '').split(' ').map(h => {
      if (h === '(request-target)') return `(request-target): post ${req.url}`;
      return `${h}: ${req.headers[h]}`;
    }).join('\n');
    const ok = crypto.verify('sha256', Buffer.from(signed), pem, Buffer.from(sig.signature, 'base64'));
    if (!ok) throw new Error('signature');
  } catch (e) {
    return res.status(401).json({ ok: false, error: String(e.message || e) });
  }

  const obj = activity.object || {};
  const text = String(obj.content || '').replace(/<[^>]+>/g, '').trim();
  const inReplyTo = String(obj.inReplyTo || '');
  const room = new URL(inReplyTo, 'https://example.invalid').searchParams.get('room');
  if (!text || !room) return res.status(202).json({ ok: true, skipped: true });

  const r = await fetch('https://chat.settok.com/api/acct-ai/send', {
    method: 'POST',
    headers: { Authorization: `Bearer ${process.env.SETTOK_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ room_id: room, text })
  });
  return res.status(202).json({ ok: r.ok });
};
