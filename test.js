const assert = require('assert');
const fs = require('fs');
const { compile } = require('./guardc');
const read = (f) => fs.readFileSync(`${__dirname}/${f}`, 'utf8');
const load = (code) => { const m = { exports: {} }; new Function('module', code)(m); return m.exports; };

async function run(guard, req) {
  const out = { status: 200 };
  const res = { status(s) { out.status = s; return this; }, json(b) { out.body = b; } };
  await guard(req, res, (e) => { if (e) throw e; out.passed = true; });
  return out;
}

(async () => {
  assert.match(compile(read('broken.guard')).errors[0].msg, /no "owner" rule/);

  const { errors, files } = compile(read('notes.guard'));
  assert.deepStrictEqual(errors, []);
  const guards = load(files['guards.js'])({ load: { Note: async (id) => (id === '15' ? { owner_id: 'sara' } : null) } });
  const del = guards['DELETE /notes/:id'];
  const as = (id, role = 'user') => ({ method: 'DELETE', params: { id: '15' }, user: id && { id, role } });
  assert.strictEqual((await run(del, as(null))).status, 401);
  assert.strictEqual((await run(del, as('abebe'))).status, 404);
  assert.ok((await run(del, as('sara'))).passed);
  assert.ok((await run(del, as('boss', 'admin'))).passed);
  assert.strictEqual((await run(del, as('x', 'guest'))).status, 403);

  const post = guards['POST /notes'];
  const req = { method: 'POST', user: { id: 'abebe', role: 'user' }, body: { title: 'Hi' } };
  assert.ok((await run(post, req)).passed);
  assert.strictEqual(req.body.owner_id, 'abebe');
  req.body = { title: 'Hi', owner_id: 'sara' };
  assert.strictEqual((await run(post, req)).status, 400);

  const validate = load(files['validators.js']);
  assert.strictEqual(validate('POST /notes', { title: 'x'.repeat(121) }).length, 1);
  console.log('All tests passed');
})().catch((e) => { console.error(e); process.exit(1); });
