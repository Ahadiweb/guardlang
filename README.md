# GuardLang

**Stop users from touching other users' data, and catch missing checks before you ship.**

Write route rules once in a `.guard` file. `guardc` refuses to build if a rule is missing, then generates Express middleware and input validators. No dependencies.

> Status: v0.1, early. Test it yourself before relying on it.

## Quick start

    node guardc.js notes.guard      # writes generated/guards.js and validators.js
    node guardc.js broken.guard     # fails on purpose
    npm test

## Language

    model Note { id: id  owner_id: id  title: string(max=120) }

    route DELETE /notes/:id {
      auth: required                  // required | public
      allow: role in ["user", "admin"]
      owner: Note.owner_id == user.id except role == "admin"
    }

- `owner: set Note.owner_id = user.id` for creating records (POST)
- `owner: none` when any allowed role may use any record
- `input { title: string(max=120)  note?: string }` where `?` means optional
- Types: `id`, `string`, `number`, `boolean`

## Use with Express

    app.use(express.json());
    // your login code must set req.user = { id, role }
    const createGuards = require('./generated/guards');
    const guards = createGuards({ load: { Note: (id) => db.findNote(id) } });

    app.delete('/notes/:id', guards['DELETE /notes/:id'], deleteNote);

In the browser, load `validators.js` and call `guardValidate('POST /notes', data)`.

## Limits

- Only routes where you attach the guard are protected.
- It does not handle login, SQL injection or rate limits.
- It cannot know if a rule you wrote is the wrong rule.
- One ownership check per route.

## Contributing

Issues and pull requests are welcome. Add a test in `test.js` for every change.

## License

MIT
