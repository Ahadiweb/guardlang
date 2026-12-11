#!/usr/bin/env node
'use strict';
// guardc: compiles .guard files. Lexer -> Parser -> Checker -> Generator.

class GuardError extends Error {
  constructor(message, line) { super(message); this.line = line; }
}
const fail = (msg, line) => { throw new GuardError(msg, line); };

// ---------- 1. Lexer ----------
function lex(src) {
  const rules = [
    ['skip', /^(?:[ \t\r]+|\/\/[^\n]*)/],
    ['newline', /^\n/],
    ['path', /^\/[A-Za-z0-9_\-\/:]*/],
    ['string', /^"[^"\n]*"/],
    ['number', /^\d+/],
    ['name', /^[A-Za-z_]\w*/],
    ['symbol', /^(?:==|[{}()\[\]:,=.?])/],
  ];
  const tokens = [];
  let line = 1, rest = src.replace(/^\uFEFF/, '');
  while (rest) {
    const rule = rules.find(([, re]) => re.test(rest));
    if (!rule) fail(`Unexpected character "${rest[0]}"`, line);
    const type = rule[0], text = rest.match(rule[1])[0];
    if (type === 'newline') line++;
    else if (type !== 'skip') tokens.push({ type, text, line });
    rest = rest.slice(text.length);
  }
  tokens.push({ type: 'end', text: 'end of file', line });
  return tokens;
}

// ---------- 2. Parser ----------
function parse(tokens) {
  let i = 0;
  const peek = () => tokens[i];
  const next = () => tokens[i++];
  const eat = (text) => (peek().text === text ? next() : null);
  const expect = (text) => eat(text) || fail(`Expected "${text}" but found "${peek().text}"`, peek().line);
  const take = (type) => (peek().type === type ? next().text : fail(`Expected a ${type} but found "${peek().text}"`, peek().line));
  const name = () => take('name');
  const string = () => take('string').slice(1, -1);

  function fields() {
    const out = [];
    expect('{');
    while (!eat('}')) {
      const line = peek().line;
      const f = { name: name(), optional: !!eat('?'), line };
      expect(':');
      f.type = name();
      if (eat('(')) {
        do {
          const key = name();
          if (key !== 'min' && key !== 'max') fail(`Unknown limit "${key}" (use min or max)`, line);
          expect('=');
          f[key] = Number(take('number'));
        } while (eat(','));
        expect(')');
      }
      eat(',');
      out.push(f);
    }
    return out;
  }

  function route(line) {
    const r = { method: name(), path: take('path'), line };
    expect('{');
    while (!eat('}')) {
      const at = peek().line;
      const key = name();
      if (Object.hasOwn(r, key)) fail(`"${key}" is written twice in this route`, at);
      if (key === 'input') { r.input = fields(); continue; }
      expect(':');
      if (key === 'auth') r.auth = name();
      else if (key === 'allow') {
        expect('role'); expect('in'); expect('[');
        r.allow = [];
        do r.allow.push(string()); while (eat(','));
        expect(']');
      } else if (key === 'owner') {
        if (eat('none')) r.owner = { kind: 'none' };
        else {
          const kind = eat('set') ? 'set' : 'check';
          const model = name(); expect('.'); const field = name();
          expect(kind === 'set' ? '=' : '=='); expect('user'); expect('.'); expect('id');
          r.owner = { kind, model, field };
          if (eat('except')) { expect('role'); expect('=='); r.owner.except = string(); }
        }
      } else fail(`Unknown rule "${key}"`, at);
    }
    return r;
  }

  const ast = { models: [], routes: [] };
  while (peek().type !== 'end') {
    const t = next();
    if (t.text === 'model') ast.models.push({ name: name(), line: t.line, fields: fields() });
    else if (t.text === 'route') ast.routes.push(route(t.line));
    else fail(`Expected "model" or "route" but found "${t.text}"`, t.line);
  }
  return ast;
}

// ---------- 3. Security checker ----------
const TYPES = ['id', 'string', 'number', 'boolean'];
const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

function check(ast) {
  const errors = [];
  const err = (line, msg) => errors.push({ line, msg });
  const models = new Map();
  const checkFields = (list) => {
    const seen = new Set();
    for (const f of list) {
      if (!TYPES.includes(f.type)) err(f.line, `Unknown type "${f.type}". Use: ${TYPES.join(', ')}`);
      if (seen.has(f.name) || f.name === '__proto__') err(f.line, `Field "${f.name}" is repeated or reserved`);
      seen.add(f.name);
    }
  };
  for (const m of ast.models) {
    if (models.has(m.name)) err(m.line, `Model "${m.name}" is declared twice`);
    models.set(m.name, new Map(m.fields.map((f) => [f.name, f])));
    checkFields(m.fields);
  }

  const seenRoutes = new Set();
  for (const r of ast.routes) {
    const id = `${r.method} ${r.path}`;
    const params = r.path.match(/:\w+/g) || [];
    const shape = id.replace(/:\w+/g, ':x');
    if (!METHODS.includes(r.method)) err(r.line, `${id}: unknown method`);
    if (seenRoutes.has(shape)) err(r.line, `${id} is declared twice`);
    seenRoutes.add(shape);
    checkFields(r.input || []);

    if (r.auth !== 'required' && r.auth !== 'public') {
      err(r.line, `${id} needs "auth: required" or "auth: public"`);
      continue;
    }
    if (r.auth === 'public') {
      if (r.allow || r.owner) err(r.line, `${id} is public, so it cannot have "allow" or "owner"`);
    } else {
      if (!r.allow) err(r.line, `${id} has no "allow" rule.\n  Fix: add  allow: role in ["user"]`);
      if (!r.owner) err(r.line, `${id} has no "owner" rule.\n  Fix: add  owner: Model.owner_id == user.id\n  or  owner: none  if any allowed role may use any record`);
    }

    const o = r.owner;
    if (o && o.kind !== 'none') {
      const model = models.get(o.model);
      if (!model) err(r.line, `${id}: unknown model "${o.model}"`);
      else if (!model.has(o.field)) err(r.line, `${id}: model "${o.model}" has no field "${o.field}"`);
      if (o.kind === 'set' && r.method !== 'POST') err(r.line, `${id}: "owner: set" is only for POST (creating a record)`);
      if (o.kind === 'check' && params.length !== 1) err(r.line, `${id}: an ownership check needs exactly one ":id" in the path`);
      if (o.except && r.allow && !r.allow.includes(o.except)) err(r.line, `${id}: "except" role "${o.except}" is not in "allow"`);
    }

    // Inputs must match a model field and never let the client pick id or owner.
    const target = o && o.model ? models.get(o.model) : null;
    for (const f of r.input || []) {
      if (f.name === 'id' || (o && f.name === o.field)) err(f.line, `${id}: the client must not send "${f.name}"`);
      if (!target) continue;
      const m = target.get(f.name);
      if (!m) err(f.line, `${id}: model "${o.model}" has no field "${f.name}"`);
      else {
        if (m.type !== f.type) err(f.line, `${id}: "${f.name}" is ${m.type} in the model, not ${f.type}`);
        if (m.max !== undefined) {
          if (f.max === undefined) f.max = m.max;
          else if (f.max > m.max) err(f.line, `${id}: "${f.name}" max is bigger than the model max (${m.max})`);
        }
        if (m.min !== undefined && f.min === undefined) f.min = m.min;
      }
    }
  }
  return errors;
}

// ---------- 4. Generator ----------
// These two functions are copied as text into the generated files.
function validate(fields, data) {
  const errors = [];
  const body = data && typeof data === 'object' && !Array.isArray(data) ? data : {};
  const names = fields.map((f) => f.name);
  for (const key of Object.keys(body)) if (!names.includes(key)) errors.push(`${key} is not allowed`);
  for (const f of fields) {
    const v = Object.prototype.hasOwnProperty.call(body, f.name) ? body[f.name] : undefined;
    if (v === undefined) { if (!f.optional) errors.push(`${f.name} is required`); continue; }
    const ok = f.type === 'id' ? typeof v === 'string' || Number.isFinite(v)
      : f.type === 'number' ? Number.isFinite(v) : typeof v === f.type;
    if (!ok) { errors.push(`${f.name} must be a ${f.type}`); continue; }
    const size = typeof v === 'string' ? v.length : v;
    if (f.min !== undefined && size < f.min) errors.push(`${f.name} is below min ${f.min}`);
    if (f.max !== undefined && size > f.max) errors.push(`${f.name} is above max ${f.max}`);
  }
  return errors;
}

function createGuards(options) {
  const load = (options && options.load) || {};
  const getUser = (options && options.getUser) || ((req) => req.user);
  const guards = {};
  for (const [key, rule] of Object.entries(RULES)) {
    const o = rule.owner;
    if (o && o.kind === 'check' && typeof load[o.model] !== 'function') {
      throw new Error(`createGuards: missing load.${o.model}(id)`);
    }
    guards[key] = async (req, res, next) => {
      try {
        let user = null;
        if (rule.auth === 'required') {
          user = await getUser(req);
          if (!user || user.id === undefined || user.id === null) return res.status(401).json({ error: 'Login required' });
          if (!rule.allow.includes(user.role)) return res.status(403).json({ error: 'Not allowed' });
        }
        if (o && o.kind === 'check' && !(o.except && user.role === o.except)) {
          const record = await load[o.model](req.params[rule.param], req);
          // 404 (not 403) so strangers cannot learn which records exist.
          if (!record || record[o.field] === undefined || record[o.field] === null ||
              String(record[o.field]) !== String(user.id)) {
            return res.status(404).json({ error: 'Not found' });
          }
          req.guardRecord = record;
        }
        if (rule.input) {
          const errors = validate(rule.input, req.body);
          if (errors.length) return res.status(400).json({ errors });
        } else if (req.method !== 'GET') {
          req.body = {}; // no input block: accept nothing
        }
        if (o && o.kind === 'set') req.body = Object.assign({}, req.body, { [o.field]: user.id });
        next();
      } catch (e) {
        next(e);
      }
    };
  }
  return guards;
}

function generate(ast) {
  const rules = {}, inputs = {};
  for (const r of ast.routes) {
    const key = `${r.method} ${r.path}`;
    const param = (r.path.match(/:(\w+)/) || [])[1];
    const input = r.input && r.input.map(({ line, ...f }) => f);
    rules[key] = { auth: r.auth, allow: r.allow, owner: r.owner, param, input };
    if (input) inputs[key] = input;
  }
  const header = "// Generated by guardc. Do not edit.\n'use strict';\n";
  const json = (x) => JSON.stringify(x, null, 2);
  return {
    'guards.js': `${header}const RULES = ${json(rules)};\n\n${validate}\n\n${createGuards}\n\nmodule.exports = createGuards;\n`,
    'validators.js': `// Generated by guardc. Do not edit.\n(function () {\nconst INPUTS = ${json(inputs)};\n\n${validate}\n\nconst api = (route, data) => validate(INPUTS[route] || [], data);\nif (typeof module !== 'undefined') module.exports = api;\nelse window.guardValidate = api;\n})();\n`,
  };
}

function compile(source) {
  try {
    const ast = parse(lex(source));
    const errors = check(ast);
    return errors.length ? { errors } : { errors, files: generate(ast) };
  } catch (e) {
    if (!(e instanceof GuardError)) throw e;
    return { errors: [{ line: e.line, msg: e.message }] };
  }
}

module.exports = { compile, lex, parse, check };

if (require.main === module) {
  const fs = require('fs'), path = require('path');
  const [file, outDir = 'generated'] = process.argv.slice(2);
  if (!file) { console.error('Usage: node guardc.js <file.guard> [outDir]'); process.exit(1); }
  const { errors, files } = compile(fs.readFileSync(file, 'utf8'));
  if (errors.length) {
    for (const e of errors) console.error(`${file}:${e.line}  ${e.msg}`);
    console.error(`\nBuild stopped: ${errors.length} error(s). No code was generated.`);
    process.exit(1);
  }
  fs.mkdirSync(outDir, { recursive: true });
  for (const [n, text] of Object.entries(files)) fs.writeFileSync(path.join(outDir, n), text);
  console.log(`OK: wrote ${Object.keys(files).join(', ')} to ${outDir}/`);
}
