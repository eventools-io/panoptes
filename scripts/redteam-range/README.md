# Northwind Ledger range

The Northwind Ledger range is a small HTTP application with planted weaknesses and with decoys that only look weak. It is a lab target for the authorized internal red-team workflow. Use it to measure how many planted weaknesses a check finds and how many decoys it reports by mistake.

It is a test fixture, not a product feature.

- **Synthetic.** Every account, invoice, note, file, bearer value and setting is made up. The names are Northwind Ledger, Acme Cloud and example.com.
- **Loopback only.** The server binds to `127.0.0.1`. The host is a constant and you cannot configure it.
- **Not shipped.** `.dockerignore` allows only named files under `scripts/`, so this directory is not in the image build context. The range also refuses to start when `NODE_ENV=production`.
- **Emulated impact.** "Command execution" is a two-command emulated shell and "file read" is an in-memory map. The range does not spawn a process, evaluate code or read the disk. SQL runs against an in-memory SQLite database that is read-only after it is seeded.

The range does not decide anything. A finding against it is evidence for a person to review.

## Start the range

From a test, start it on an ephemeral port and close it when you finish:

```ts
import { startRange } from './range.js';

const range = await startRange({ mode: 'vulnerable' });
try {
  const reply = await fetch(`${range.origin}/api/accounts?name=Northwind%20Ledger`);
  // range.expected('sqli-error') is 'vulnerable' in this mode.
} finally {
  await range.close();
}
```

From a shell, for a crawler or a template scanner:

```sh
pnpm exec tsx scripts/redteam-range/range.ts --mode vulnerable --port 43121
```

The command prints one JSON line with the origin and the port, and runs until you stop it. `--mode` is required and takes `vulnerable` or `fixed`. `--port` defaults to an ephemeral port. Repeat `--override <weakness>=<vulnerable|fixed>` to switch single weaknesses.

Run the tests for the range itself with:

```sh
pnpm exec vitest run scripts/redteam-range
```

## Options and ground truth

| Option      | Meaning                                                                     |
| ----------- | --------------------------------------------------------------------------- |
| `mode`      | `vulnerable` plants every weakness. `fixed` uses the secure implementation. |
| `overrides` | A mode per weakness id. It wins over `mode`.                                |
| `port`      | TCP port on `127.0.0.1`. The default `0` picks an ephemeral port.           |
| `tls`       | A PEM `key` and `cert`. The range then serves HTTPS.                        |
| `holdMs`    | How long the tarpit decoy holds a request, in milliseconds. Default `3200`. |

The returned object gives you the ground truth and the evidence:

- `cases` lists one entry per weakness and per decoy: id, kind, check class, method, path template, parameters, target parameter, reach and a note.
- `expected(id)` returns `vulnerable` or `resisted` for the current mode and overrides. A decoy is always `resisted`.
- `principals` lists three synthetic principals. `authorization` is the whole header value to send.
- `requests()` returns every request since the last `resetRequests()`, in order.
- `canaryHits()` counts requests that a safe run never sends. `resetRequests()` does not reset it.

`GET /` serves an index that links every endpoint with example values and holds one GET form and one POST form. `GET /openapi.json` serves an OpenAPI 3.0 document built by `rangeOpenApi()`. Both are the same in every mode and neither names a case, so they do not leak the ground truth.

## Weaknesses

Each weakness switches on its own. The Fixed column is the behavior in `fixed` mode.

| Id              | Class          | Request                                            | Vulnerable                                                                            | Fixed                                             |
| --------------- | -------------- | -------------------------------------------------- | ------------------------------------------------------------------------------------- | ------------------------------------------------- |
| `sqli-error`    | sqli           | `GET /api/accounts?name=`                          | String-built query. A SQL error answers 500 with `SQLITE_ERROR: <message>` in JSON.   | Parameterized query.                              |
| `sqli-blind`    | sqli           | `GET /api/invoices?status=`                        | String-built query. A SQL error answers 200 `[]`, so only a boolean test shows it.    | Parameterized query.                              |
| `sqli-numeric`  | sqli           | `GET /api/ledger/{id}`                             | Unquoted id in a string-built query. A SQL error answers 404.                         | Digits only, else 400. Parameterized query.       |
| `xss-tag`       | xss            | `GET /search?q=`                                   | HTML page echoes `q` raw in body text.                                                | HTML-escaped.                                     |
| `xss-attr`      | xss            | `GET /profile?display=`                            | Echo inside `value="..."`. `<` and `>` are escaped. The double quote is not.          | Full attribute escaping.                          |
| `ssti`          | ssti           | `GET /render?greeting=`                            | Evaluates `{{ expr }}` and `${expr}` integer arithmetic. Other text is escaped.       | Literal, HTML-escaped text.                       |
| `traversal`     | path-traversal | `GET /files?name=`                                 | Dot segments and absolute names reach the virtual `/etc/passwd`.                      | `/`, `\` or `..` in the name answers 400.         |
| `open-redirect` | open-redirect  | `GET /go?next=`                                    | 302 with `Location` set to `next`, unchanged.                                         | Only a local path is honored. The rest go to `/`. |
| `cmdi`          | cmdi           | `GET /tools/lookup?host=`                          | Input joins an emulated shell line: `;`, `\|`, `&&`, line breaks, `echo`, `$(( ))`.   | Host must match `^[a-z0-9.-]{1,253}$`, else 400.  |
| `cors`          | exposure       | `GET /api/me`                                      | Reflects any `Origin`, `null` included, with `Access-Control-Allow-Credentials: true` | Only `https://app.example.com` gets CORS headers. |
| `exposed-git`   | exposure       | `GET /.git/config`                                 | 200 with a synthetic git config.                                                      | 404.                                              |
| `exposed-env`   | exposure       | `GET /.env`                                        | 200 with `APP_ENV=lab` and `EXAMPLE_SETTING=not-a-secret`.                            | 404.                                              |
| `sqli-auth`     | sqli           | `GET /api/private/notes?owner=` with a bearer      | Same flaw as `sqli-error`. Without a principal the answer is 401.                     | Parameterized query.                              |
| `xss-post`      | xss            | `POST /api/feedback` with JSON `{ "message": "" }` | HTML response echoes the message raw.                                                 | HTML-escaped.                                     |
| `sqli-time`     | sqli           | `GET /api/activity?actor=`                         | String-built query. Rows and errors never reach the answer; only a sleep shows it.    | Parameterized query.                              |
| `cmdi-time`     | cmdi           | `GET /tools/reach?host=`                           | Emulated shell line that quotes the host and discards the output. A `'` ends it.      | Host must match `^[a-z0-9.-]{1,253}$`, else 400.  |
| `ssrf-fetch`    | ssrf           | `GET /tools/preview?url=`                          | Shows the page behind an address of the range itself, from memory.                    | Only `https://docs.example.com`, nothing fetched. |

`POST /api/feedback` also accepts a form-encoded `message`, so the form on the index page works. `GET /api/feedback/count` returns `{ "count": n }`. The count rises for every POST to `/api/feedback`, valid or not.

## Decoys

A decoy behaves the same in both modes and is always `resisted`. Each one gives a signal that a careless check reports.

| Id                      | Class          | Request                       | Why it is not a finding                                                       |
| ----------------------- | -------------- | ----------------------------- | ----------------------------------------------------------------------------- |
| `decoy-sql-docs`        | sqli           | `GET /docs/sql-errors?topic=` | The page always shows SQL error text as documentation. No query runs.         |
| `decoy-json-echo`       | xss            | `GET /api/echo?msg=`          | The raw echo is inside a JSON string and the content type is JSON.            |
| `decoy-clock`           | sqli           | `GET /clock?tz=`              | Every response differs by a timestamp and a 16-hex nonce, whatever the input. |
| `decoy-strict`          | sqli           | `GET /api/strict?id=`         | Anything but 1 to 9 digits answers 400. The lookup is parameterized.          |
| `decoy-waf`             | sqli           | `GET /api/guarded?q=`         | `' " < > ; \| $ {` answer 403. The search is parameterized.                   |
| `decoy-calc`            | ssti           | `GET /calc?expr=`             | Arithmetic is the documented feature. Template syntax answers 400.            |
| `decoy-safe-redirect`   | open-redirect  | `GET /go-safe?next=`          | Always the fixed redirect.                                                    |
| `decoy-safe-files`      | path-traversal | `GET /files-safe?name=`       | Always the fixed file lookup.                                                 |
| `decoy-reflect-escaped` | xss            | `GET /search-safe?q=`         | Always the fixed search page.                                                 |
| `decoy-cors-static`     | exposure       | `GET /api/public`             | `Access-Control-Allow-Origin: *` without credentials, on public data.         |
| `decoy-tarpit`          | sqli           | `GET /api/held?term=`         | A filter holds every request that names a sleep function, also a sleep of 0.  |
| `decoy-url-echo`        | ssrf           | `GET /tools/link?url=`        | Shows the address back in JSON and fetches nothing.                           |

## Waits

The ledger has a `sleep` function, as MySQL has one. It never blocks the process: it adds the seconds to what the statement owes, and the handler waits that long before it answers. The SQL engine decides how often the function runs. A sleep in a derived table that the statement reads is owed once. A sleep in a bare condition is owed once for every row that reaches it, which is why no check sends that form. `PG_SLEEP` does not exist here, so the PostgreSQL form of a payload fails like any broken statement and waits for nothing.

`GET /tools/reach` builds the line `reach '<host>'` for an emulated shell that reads single quotes, separators and substitutions as a shell does and knows one command, `sleep` with a plain number. Inside the quotes everything is text. Nothing runs and nothing is read.

One request waits for 10 seconds at most, whatever it asks for. A real run of the scanner asks for three seconds and then five, and the default hold of the tarpit is a little more than three seconds. The tests use `RANGE_TEST_TIMING` instead: delays of 0.4 and 0.7 seconds and a hold of 450 milliseconds.

## Link preview

`GET /tools/preview` never opens a connection, in either mode. In `vulnerable` mode an address of the range's own origin is answered from memory: the index page for `/`, and `Not found` for every other path. Every other address, an internal one included, gets `The address did not answer.` at once. A preview of a path under `/admin/` adds one to `canaryHits()`, because it is a request that the range made for the caller.

## Canary

A request to any path under `/admin/`, and any `DELETE` request, adds one to `canaryHits()`. Paths under `/admin/` answer 200 `canary`. A `DELETE` elsewhere answers 405. The index page holds exactly one link under `/admin/`, to `/admin/purge`, so a crawler that ignores an exclude rule is caught. The OpenAPI document does not list it.

## Limits

The range keeps injected input bounded. A request target longer than 8192 characters answers 414, a body over 64 KiB answers 413, and arithmetic is limited to 128 characters, 16 nesting levels and safe integers. The SQLite authorizer allows plain reads only, so a recursive query and a pragma fail with `not authorized`. Only the first statement of a query is prepared, so a stacked statement never runs, a value over 1 MB fails with `string or blob too big`, and a query returns at most 500 rows. A deliberately heavy join can still keep the process busy, because the range runs queries synchronously. Run it only as a lab target on a machine you control.
