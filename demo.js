// Real Express app protected by GuardLang. Run: node demo.js
const express = require('express');
const createGuards = require('./generated/guards');

const notes = { 15: { owner_id: 'sara', title: 'Sara secret' } };
const guards = createGuards({ load: { Note: (id) => notes[id] } });

const app = express();
app.use(express.json());
// Fake login for testing only. Never do this in a real app.
app.use((req, res, next) => {
  const id = req.get('x-user');
  if (id) req.user = { id, role: 'user' };
  next();
});
app.delete('/notes/:id', guards['DELETE /notes/:id'], (req, res) => {
  delete notes[req.params.id];
  res.json({ deleted: true });
});

const server = app.listen(0, async () => {
  const url = `http://localhost:${server.address().port}/notes/15`;
  let failed = false;
  for (const [who, user, expected] of [['Nobody', null, 401], ['Abebe', 'abebe', 404], ['Sara', 'sara', 200]]) {
    const res = await fetch(url, { method: 'DELETE', headers: user ? { 'x-user': user } : {} });
    if (res.status !== expected) failed = true;
    console.log(`${who} tries to delete Sara's note: ${res.status} ${res.status === expected ? 'PASS' : 'FAIL'}`);
  }
  server.close();
  process.exitCode = failed ? 1 : 0;
});
