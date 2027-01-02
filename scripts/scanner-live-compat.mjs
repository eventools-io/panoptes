// Live 10-binary scanner compatibility and parser contract proof, with the bundled
// nuclei-templates snapshot.
// Designed to execute INSIDE the built Panoptes `scanner` container image against tiny
// synthetic fixtures (zero external network access required), invoking BOTH every live
// upstream binary AND Panoptes's real bundled parser functions from
// `/opt/desk/scanner/bin/compat-parsers.js`.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer, request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const PARSERS_PATH =
  process.env.PANOPTES_COMPAT_PARSERS || '/opt/desk/scanner/bin/compat-parsers.js';
const RULES_DIR = process.env.PANOPTES_SCANNER_OPENGREP_RULES || '/opt/desk/rules/opengrep';
const VERSIONS_PATH = process.env.PANOPTES_SCANNER_VERSIONS || '/opt/desk/scanner-versions.json';
const TEMPLATES_DIR =
  process.env.PANOPTES_SCANNER_NUCLEI_TEMPLATES || '/opt/desk/rules/nuclei-templates';

function runBin(bin, args, options = {}) {
  const start = Date.now();
  const res = spawnSync(bin, args, {
    encoding: 'utf8',
    timeout: options.timeoutMs ?? 60_000,
    maxBuffer: 16 * 1024 * 1024,
    cwd: options.cwd,
    env: options.env ?? process.env,
  });
  if (res.error) throw res.error;
  return {
    code: res.status ?? -1,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
    durationMs: Date.now() - start,
  };
}

function versionLine(bin, args) {
  const res = spawnSync(bin, args, { encoding: 'utf8', timeout: 15_000 });
  if (res.error) throw res.error;
  assert.equal(res.status, 0, `${bin} ${args.join(' ')} exited ${res.status}: ${res.stderr}`);
  const combined = `${res.stdout ?? ''}\n${res.stderr ?? ''}`;
  const first =
    combined
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find(Boolean) ?? 'unknown';
  return first.slice(0, 100);
}

// Assemble synthetic test secrets dynamically so static secret scanners never flag this file.
function syntheticAwsKey() {
  return ['AKIA', 'IOSFODNN7', 'EXAMPLE'].join('');
}
function syntheticAwsSecret() {
  return ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCY', 'EXAMPLEKEY'].join('/');
}
function syntheticGithubPat() {
  return ['ghp_', 'aB9xK2mP7qR4tV8w', 'Y1zC6nL3jH5fD0sE9uW2'].join('');
}

// The environment that runTool() in apps/scanner/src/redteam/tools.ts gives a red-team lane tool:
// a scratch HOME and TMPDIR, and nothing else but PATH and the locale.
function laneEnvironment(home) {
  return {
    PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
    HOME: home,
    TMPDIR: home,
    LANG: 'C.UTF-8',
    LC_ALL: 'C.UTF-8',
  };
}

// Runs a lane tool without blocking this process, which serves the loopback fixtures meanwhile.
// Its stdin is closed, as in the lane: katana waits for input on an open stdin that is no terminal.
function runLaneTool(bin, args, home, timeoutMs = 120_000) {
  const start = Date.now();
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, {
      cwd: home,
      env: laneEnvironment(home),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const stdout = [];
    const stderr = [];
    const timer = globalThis.setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.stdout.on('data', (chunk) => stdout.push(chunk));
    child.stderr.on('data', (chunk) => stderr.push(chunk));
    child.on('error', (error) => {
      globalThis.clearTimeout(timer);
      reject(error);
    });
    child.on('close', (code) => {
      globalThis.clearTimeout(timer);
      const errors = Buffer.concat(stderr).toString('utf8');
      resolve({
        code: code ?? -1,
        stdout: Buffer.concat(stdout).toString('utf8'),
        stderr: errors,
        // The end of stderr, for a failure message.
        tail: errors.slice(-3000),
        durationMs: Date.now() - start,
      });
    });
  });
}

// The option names in an argument vector. No value that Panoptes passes starts with a dash.
function flagsOf(args) {
  return [...new Set(args.filter((token) => /^-[a-z]/.test(token)))];
}

// True when the help text lists `flag` as a whole option name, not as the start of a longer one.
function documentsFlag(helpText, flag) {
  return helpText
    .split(/\r?\n/)
    .some((line) => line.trim().startsWith('-') && line.split(/[\s,=]+/).includes(flag));
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

// A loopback site, a second origin on another port that is out of scope, and a forward proxy
// that stands in for the scanner's egress proxy: it wants the credential of its URL, forwards
// to the site only, and records every request. A red-team lane has no path without its proxy,
// so this check has none either: the site counts any request that did not come through it.
async function startLoopbackLab() {
  const marker = `panoptes-compat-${randomBytes(6).toString('hex')}`;
  const viaProxy = randomBytes(12).toString('hex');
  const token = randomBytes(12).toString('hex');
  const credential = `Basic ${Buffer.from(`panoptes:${token}`).toString('base64')}`;
  const seen = { site: [], outside: 0, proxy: [] };
  const servers = [];
  const serve = async (handler) => {
    const server = createServer(handler);
    servers.push(server);
    return { server, port: await listen(server) };
  };

  const outside = await serve((req, res) => {
    seen.outside += 1;
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<html><body>out of scope</body></html>');
  });
  const outsideOrigin = `http://127.0.0.1:${outside.port}`;

  const pages = {
    '/': [
      '<a href="/about">About</a>',
      '<a href="/reports?quarter=1">Reports</a>',
      `<a href="${outsideOrigin}/outside">Another origin</a>`,
      '<form action="/search" method="post">',
      '<input type="text" name="q"><input type="hidden" name="page" value="1">',
      '<button type="submit">Search</button></form>',
    ].join('\n'),
    '/about': `<p>Northwind Ledger ${marker}</p>`,
    '/reports': '<p>Quarterly reports</p>',
  };
  const site = await serve((req, res) => {
    const path = new URL(req.url, 'http://127.0.0.1').pathname;
    seen.site.push({
      method: req.method,
      path,
      proxied: req.headers['x-panoptes-compat-proxy'] === viaProxy,
    });
    // One page shows the value of its query parameter, for the synthetic fuzzing template.
    const echoed = (new URL(req.url, 'http://127.0.0.1').searchParams.get('name') ?? '').replace(
      /[^a-z0-9]/gi,
      ''
    );
    const page =
      req.method !== 'GET' ? undefined : path === '/echo' ? `<p>echo ${echoed}</p>` : pages[path];
    res.writeHead(page === undefined ? 404 : 200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(
      page === undefined
        ? '<html><body>Not found</body></html>'
        : `<!doctype html><html><head><title>Northwind Ledger</title></head><body>${page}</body></html>`
    );
  });
  const origin = `http://127.0.0.1:${site.port}`;

  const proxy = await serve((req, res) => {
    const entry = { method: req.method, url: req.url, authorized: false, forwarded: false };
    seen.proxy.push(entry);
    entry.authorized = req.headers['proxy-authorization'] === credential;
    let target = null;
    try {
      target = new URL(req.url);
    } catch {
      // Not an absolute-form request: refused below.
    }
    if (!entry.authorized || target === null || target.origin !== origin) {
      res.writeHead(entry.authorized ? 403 : 407, { 'content-type': 'text/plain' });
      res.end('refused by the compatibility proxy');
      return;
    }
    entry.forwarded = true;
    const headers = { ...req.headers, host: target.host, 'x-panoptes-compat-proxy': viaProxy };
    delete headers['proxy-authorization'];
    delete headers['proxy-connection'];
    const upstream = httpRequest(
      {
        host: '127.0.0.1',
        port: site.port,
        method: req.method,
        path: `${target.pathname}${target.search}`,
        headers,
      },
      (answer) => {
        res.writeHead(answer.statusCode ?? 502, answer.headers);
        answer.pipe(res);
      }
    );
    upstream.on('error', () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(upstream);
  });
  // A tunnel would hide its requests from this proxy, and no fixture is served over TLS.
  proxy.server.on('connect', (req, socket) => {
    seen.proxy.push({
      method: 'CONNECT',
      url: req.url,
      authorized: req.headers['proxy-authorization'] === credential,
      forwarded: false,
    });
    socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
  });

  return {
    marker,
    origin,
    outsideOrigin,
    proxyUrl: `http://panoptes:${token}@127.0.0.1:${proxy.port}`,
    seen,
    // Every request reached the site through the proxy, every proxy request carried the
    // credential, and the origin that the page links to outside the scope was never asked for.
    // A tool may still probe a name of its own (katana looks for an intercepting proxy at
    // http://burpsuite/). The proxy refuses those, as the egress proxy does, and the number
    // that it refused is returned for the report.
    assertContained(tool) {
      const direct = seen.site.filter((request) => !request.proxied);
      assert.deepEqual(direct, [], `${tool} reached the site without the proxy`);
      const anonymous = seen.proxy.filter((request) => !request.authorized);
      assert.deepEqual(anonymous, [], `${tool} sent a proxy request without the credential`);
      const escaped = seen.proxy.filter((request) =>
        String(request.url).includes(`127.0.0.1:${outside.port}`)
      );
      assert.deepEqual(escaped, [], `${tool} asked the proxy for an origin outside its scope`);
      assert.equal(seen.outside, 0, `${tool} requested an origin outside its scope`);
      assert.ok(
        seen.proxy.some((request) => request.forwarded),
        `${tool} sent nothing through the proxy`
      );
      return seen.proxy.filter((request) => !request.forwarded).length;
    },
    reset() {
      seen.site.length = 0;
      seen.proxy.length = 0;
      seen.outside = 0;
    },
    async close() {
      for (const server of servers) {
        server.closeAllConnections();
        await new Promise((resolve) => server.close(resolve));
      }
    },
  };
}

// 10. Katana, the crawler of the authorized red-team crawl lane: version, every option of the
// real argument vector, and a live crawl of the loopback site through the loopback proxy.
async function katanaCompat(parsers, lab, work, tag) {
  const home = join(work, 'katana-home');
  mkdirSync(home, { recursive: true });
  const versionText = await runLaneTool('katana', ['-version'], home, 15_000);
  assert.equal(
    versionText.code,
    0,
    `katana -version exited ${versionText.code}: ${versionText.tail}`
  );
  const version =
    /Current version:\s*(\S+)/.exec(`${versionText.stdout}\n${versionText.stderr}`)?.[1] ??
    'unknown';
  const listFile = join(home, 'seeds.txt');
  writeFileSync(listFile, `${lab.origin}/\n`);
  // As in the lane, the proxy URL reaches katana in a private config file, not as an argument.
  const configFile = join(home, 'katana.yaml');
  writeFileSync(configFile, parsers.katanaConfig(lab.proxyUrl), { mode: 0o600 });
  const args = parsers.katanaArgs({
    listFile,
    configFile,
    origins: [lab.origin],
    depth: 3,
    maxPages: 50,
    durationSeconds: 30,
    rate: 20,
  });

  const help = await runLaneTool('katana', ['-h'], home, 15_000);
  assert.equal(help.code, 0, `katana -h exited ${help.code}: ${help.tail}`);
  const flags = flagsOf(args);
  for (const flag of flags) {
    assert.ok(
      documentsFlag(`${help.stdout}\n${help.stderr}`, flag),
      `katana binary no longer documents required crawl flag ${flag}`
    );
  }
  assert.ok(
    !args.some((token) => token.includes(lab.proxyUrl)),
    'the proxy credential must stay off the katana argument list'
  );

  lab.reset();
  const res = await runLaneTool('katana', args, home);
  assert.equal(res.code, 0, `katana exited ${res.code}: ${res.tail}`);
  const parsed = parsers.parseKatanaOutput(res.stdout);
  assert.equal(parsed.malformed, 0, 'katana had malformed output lines');
  assert.equal(parsed.truncated, false, 'katana output was truncated');
  const found = (method, path) =>
    parsed.items.find(
      (item) => item.method === method && item.origin === lab.origin && item.path === path
    );
  const summary = parsed.items.map((item) => `${item.method} ${item.path}`).join(', ');
  assert.ok(found('GET', '/about'), `expected the linked page, got: ${summary}`);
  assert.deepEqual(
    found('GET', '/reports')?.params.map((param) => [param.name, param.in]),
    [['quarter', 'query']],
    `expected the query parameter of a linked page, got: ${summary}`
  );
  assert.deepEqual(
    found('POST', '/search')
      ?.params.map((param) => [param.name, param.in])
      .sort(),
    [
      ['page', 'form'],
      ['q', 'form'],
    ],
    `expected the fields of the extracted form, got: ${summary}`
  );
  // The crawl reads pages. It never submits the form it found.
  assert.deepEqual(
    lab.seen.site.filter((request) => request.method !== 'GET' && request.method !== 'HEAD'),
    [],
    'katana sent a request that is not a read'
  );
  assert.ok(
    lab.seen.site.some((request) => request.path === '/about'),
    'katana did not fetch the linked page'
  );
  const refused = lab.assertContained('katana');
  return {
    tool: 'katana',
    tag,
    version,
    detail: `${flags.length} crawl flags, ${parsed.items.length} endpoints through the proxy (${refused} probes refused), 0 malformed`,
    durationMs: res.durationMs,
  };
}

function countSnapshot(dir) {
  const counts = { files: 0, other: 0 };
  for (const entry of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (entry.isFile()) counts.files += 1;
    else if (!entry.isDirectory()) counts.other += 1;
  }
  return counts;
}

// The bundled nuclei-templates snapshot of the authorized red-team template lane: the tree is
// the one the build manifest recorded, the bundled nuclei loads every profile directory offline
// from the read-only image, and a run with the real argument vector sends its requests through
// the proxy and returns matches that the real parser reads.
async function templateSnapshotCompat(parsers, lab, work, snapshot) {
  assert.ok(existsSync(TEMPLATES_DIR), `Missing template snapshot at ${TEMPLATES_DIR}`);
  const counted = countSnapshot(TEMPLATES_DIR);
  assert.equal(counted.other, 0, 'the template snapshot holds an entry that is not a plain file');
  assert.equal(
    counted.files,
    snapshot.files,
    `the template snapshot holds ${counted.files} files, its manifest records ${snapshot.files}`
  );
  for (const path of snapshot.paths) {
    assert.ok(existsSync(join(TEMPLATES_DIR, path)), `the template snapshot lacks ${path}`);
  }
  const profiles = Object.values(parsers.TEMPLATE_PROFILE_DIRECTORIES);
  for (const directory of profiles) {
    assert.ok(snapshot.paths.includes(directory), `profile directory ${directory} is not bundled`);
    assert.ok(
      readdirSync(join(TEMPLATES_DIR, directory), { recursive: true }).some((name) =>
        String(name).endsWith('.yaml')
      ),
      `profile directory ${directory} holds no template`
    );
  }

  const home = join(work, 'nuclei-home');
  mkdirSync(home, { recursive: true });
  const listFile = join(home, 'targets.txt');
  const proxyFile = join(home, 'proxy.txt');
  writeFileSync(listFile, `${lab.origin}\n`);
  writeFileSync(proxyFile, `${lab.proxyUrl}\n`, { mode: 0o600 });
  const common = { listFile, proxyFile, rate: 20, includeIntrusive: false };
  const start = Date.now();

  // Every real option, and every bundled template behind it, must load. `-validate` stops before
  // a request is sent. Fuzzing templates are a run of their own, as in the lane.
  const help = await runLaneTool('nuclei', ['-h'], home, 15_000);
  assert.equal(help.code, 0, `nuclei -h exited ${help.code}: ${help.tail}`);
  const flags = new Set();
  for (const directories of [profiles.filter((directory) => directory !== 'dast'), ['dast']]) {
    const args = parsers.nucleiActiveArgs({
      ...common,
      templatesRoot: TEMPLATES_DIR,
      directories,
      dast: directories[0] === 'dast',
    });
    assert.ok(args.includes('-duc') && args.includes('-t'), 'nuclei must run with -duc and -t');
    for (const flag of flagsOf(args)) {
      flags.add(flag);
      assert.ok(
        documentsFlag(`${help.stdout}\n${help.stderr}`, flag),
        `nuclei binary no longer documents required template flag ${flag}`
      );
    }
    lab.reset();
    const validated = await runLaneTool('nuclei', [...args, '-validate'], home, 300_000);
    assert.equal(
      validated.code,
      0,
      `nuclei could not load ${directories.join(', ')}: ${validated.tail}`
    );
    assert.deepEqual(lab.seen.site, [], 'nuclei -validate sent a request');
  }

  // A synthetic snapshot root with two templates that match the same page. The run excludes the
  // one tagged intrusive. The root is read-only, as the bundled one is in the image.
  const root = join(work, 'synthetic-templates');
  const directory = join(root, 'http', 'exposures');
  mkdirSync(directory, { recursive: true });
  const template = (id, tags) =>
    [
      `id: ${id}`,
      '',
      'info:',
      '  name: Panoptes compatibility marker',
      '  author: panoptes',
      '  severity: info',
      '  description: Synthetic template of the scanner compatibility check.',
      `  tags: ${tags}`,
      '',
      'http:',
      '  - method: GET',
      '    path:',
      '      - "{{BaseURL}}/about"',
      '    matchers:',
      '      - type: word',
      '        part: body',
      '        words:',
      `          - "${lab.marker}"`,
      '',
    ].join('\n');
  writeFileSync(
    join(directory, 'panoptes-compat-marker.yaml'),
    template('panoptes-compat-marker', 'panoptes,exposure')
  );
  writeFileSync(
    join(directory, 'panoptes-compat-intrusive.yaml'),
    template('panoptes-compat-intrusive', 'panoptes,intrusive')
  );
  // A synthetic fuzzing template. It adds a marker to a query parameter, and the page that
  // shows the value makes it match.
  const fuzzDirectory = join(root, 'dast');
  mkdirSync(fuzzDirectory, { recursive: true });
  writeFileSync(
    join(fuzzDirectory, 'panoptes-compat-fuzz.yaml'),
    [
      'id: panoptes-compat-fuzz',
      '',
      'info:',
      '  name: Panoptes compatibility fuzzing marker',
      '  author: panoptes',
      '  severity: low',
      '  description: Synthetic fuzzing template of the scanner compatibility check.',
      '  tags: panoptes,dast',
      '',
      'http:',
      '  - pre-condition:',
      '      - type: dsl',
      '        dsl:',
      '          - \'method == "GET"\'',
      '    payloads:',
      '      marker:',
      '        - "pnxcompat"',
      '    fuzzing:',
      '      - part: query',
      '        type: postfix',
      '        mode: single',
      '        fuzz:',
      '          - "{{marker}}"',
      '    stop-at-first-match: true',
      '    matchers:',
      '      - type: word',
      '        part: body',
      '        words:',
      '          - "echo ledgerpnxcompat"',
      '',
    ].join('\n')
  );
  const fuzzFile = join(home, 'fuzz.txt');
  writeFileSync(fuzzFile, `${lab.origin}/echo?name=ledger\n`);
  chmodSync(fuzzDirectory, 0o555);
  chmodSync(directory, 0o555);
  chmodSync(join(root, 'http'), 0o555);
  chmodSync(root, 0o555);
  let res;
  let fuzzed;
  try {
    lab.reset();
    res = await runLaneTool(
      'nuclei',
      parsers.nucleiActiveArgs({
        ...common,
        templatesRoot: root,
        directories: ['http/exposures'],
        dast: false,
      }),
      home
    );
    fuzzed = await runLaneTool(
      'nuclei',
      parsers.nucleiActiveArgs({
        ...common,
        listFile: fuzzFile,
        templatesRoot: root,
        directories: ['dast'],
        dast: true,
      }),
      home
    );
  } finally {
    chmodSync(root, 0o755);
    chmodSync(join(root, 'http'), 0o755);
    chmodSync(directory, 0o755);
    chmodSync(fuzzDirectory, 0o755);
  }
  assert.equal(res.code, 0, `nuclei exited ${res.code}: ${res.tail}`);
  const parsed = parsers.parseNucleiActiveOutput(res.stdout);
  assert.equal(parsed.malformed, 0, 'nuclei had malformed output lines');
  assert.deepEqual(
    parsed.items.map((item) => [item.template_id, item.origin, item.path, item.severity]),
    [['panoptes-compat-marker', lab.origin, '/about', 'info']],
    `expected one match from the template that is not intrusive: ${res.stdout.slice(0, 2000)}`
  );
  // A classic match need not name its method: some releases leave the request out when raw
  // output is omitted, and the lane then judges the match by its URL alone, which refuses
  // more. The detail below says which it was.
  const classicMethod = parsed.items[0]?.method ?? 'not reported';
  // A fuzzing match must say where the fuzzed input is, which parameter it is and which
  // method the request had. The lane compares a match with a native proof by exactly these,
  // so a release that stops reporting them must fail here.
  assert.equal(fuzzed.code, 0, `nuclei -dast exited ${fuzzed.code}: ${fuzzed.tail}`);
  const fuzzing = parsers.parseNucleiActiveOutput(fuzzed.stdout);
  assert.equal(fuzzing.malformed, 0, 'nuclei -dast had malformed output lines');
  assert.deepEqual(
    fuzzing.items.map((item) => [
      item.template_id,
      item.origin,
      item.path,
      item.parameter,
      item.position,
      item.method,
    ]),
    [['panoptes-compat-fuzz', lab.origin, '/echo', 'name', 'query', 'GET']],
    `expected one fuzzing match with its parameter, position and method: ${fuzzed.stdout.slice(0, 2000)}`
  );
  assert.ok(
    lab.seen.site.some((request) => request.path === '/about'),
    'nuclei did not request the page of its match'
  );
  const refused = lab.assertContained('nuclei');
  // With `-duc` and an explicit root, nuclei installs no template directory of its own.
  assert.ok(!existsSync(join(home, 'nuclei-templates')), 'nuclei downloaded its own templates');
  return {
    tool: snapshot.name,
    tag: snapshot.tag,
    version: `${counted.files} files, sha256:${snapshot.sha256.slice(0, 12)}`,
    detail: `${profiles.length} profile directories loaded offline, ${flags.size} template flags, 1 match and 1 fuzzing match through the proxy (${refused} probes refused), method of a classic match: ${classicMethod}`,
    durationMs: Date.now() - start,
  };
}

async function main() {
  assert.ok(existsSync(PARSERS_PATH), `Missing bundled parsers at ${PARSERS_PATH}`);
  assert.ok(existsSync(RULES_DIR), `Missing OpenGrep rules at ${RULES_DIR}`);
  assert.ok(existsSync(VERSIONS_PATH), `Missing scanner versions manifest at ${VERSIONS_PATH}`);

  const versionsManifest = JSON.parse(readFileSync(VERSIONS_PATH, 'utf8'));
  const expectedTools = [
    'opengrep',
    'gitleaks',
    'kingfisher',
    'trivy',
    'syft',
    'osv-scanner',
    'zizmor',
    'actionlint',
    'nuclei',
    'katana',
  ];
  for (const name of expectedTools) {
    assert.ok(
      versionsManifest.tools?.[name]?.tag && versionsManifest.tools?.[name]?.sha256,
      `versions.json is missing tag or sha256 for ${name}`
    );
  }
  assert.deepEqual(
    Object.keys(versionsManifest.tools).sort(),
    [...expectedTools].sort(),
    'versions.json lists a binary that this check does not cover'
  );
  assert.deepEqual(
    Object.keys(versionsManifest.templates ?? {}),
    ['nuclei-templates'],
    'versions.json must record exactly the nuclei-templates snapshot'
  );
  const templateSnapshot = {
    name: 'nuclei-templates',
    ...versionsManifest.templates['nuclei-templates'],
  };
  assert.ok(
    /^v\d+\.\d+\.\d+$/.test(templateSnapshot.tag) &&
      /^[0-9a-f]{64}$/.test(templateSnapshot.sha256) &&
      Number.isSafeInteger(templateSnapshot.files) &&
      templateSnapshot.files > 0 &&
      Array.isArray(templateSnapshot.paths),
    'versions.json is missing the tag, sha256, file count or paths of nuclei-templates'
  );

  const parsers = await import(pathToFileURL(PARSERS_PATH).href);
  const work = mkdtempSync(join(tmpdir(), 'panoptes-scanner-compat-'));
  const results = [];

  try {
    const repoDir = join(work, 'repo');
    const outDir = join(work, 'out');
    const ignoreDir = join(work, 'empty-ignore');
    const cacheDir = join(work, 'cache');
    const workflowsDir = join(repoDir, '.github', 'workflows');
    mkdirSync(workflowsDir, { recursive: true });
    mkdirSync(outDir, { recursive: true });
    mkdirSync(ignoreDir, { recursive: true });
    mkdirSync(cacheDir, { recursive: true });

    // Synthetic fixtures (100% fictional Northwind Ledger / acme.example data)
    writeFileSync(
      join(repoDir, 'app.ts'),
      [
        'export function evaluateExpression(userInput: string) {',
        '  return eval(userInput);',
        '}',
        '',
      ].join('\n')
    );

    writeFileSync(
      join(repoDir, 'config.env'),
      [
        `AWS_ACCESS_KEY_ID=${syntheticAwsKey()}`,
        `AWS_SECRET_ACCESS_KEY=${syntheticAwsSecret()}`,
        `GITHUB_TOKEN=${syntheticGithubPat()}`,
        '',
      ].join('\n')
    );

    writeFileSync(
      join(repoDir, 'Dockerfile'),
      [
        'FROM ubuntu:latest',
        'USER root',
        'RUN apt-get update && apt-get install -y curl',
        'CMD ["bash"]',
        '',
      ].join('\n')
    );

    writeFileSync(
      join(repoDir, 'package.json'),
      JSON.stringify(
        {
          name: 'northwind-compat-fixture',
          version: '1.0.0',
          license: 'MIT',
          dependencies: { lodash: '4.17.15' },
        },
        null,
        2
      ) + '\n'
    );

    writeFileSync(
      join(repoDir, 'package-lock.json'),
      JSON.stringify(
        {
          name: 'northwind-compat-fixture',
          version: '1.0.0',
          lockfileVersion: 3,
          requires: true,
          packages: {
            '': {
              name: 'northwind-compat-fixture',
              version: '1.0.0',
              dependencies: { lodash: '4.17.15' },
            },
            'node_modules/lodash': {
              version: '4.17.15',
              resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz',
              license: 'MIT',
            },
          },
        },
        null,
        2
      ) + '\n'
    );

    writeFileSync(
      join(workflowsDir, 'sample.yml'),
      [
        'name: Sample',
        'on: push',
        'permissions: write-all',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - run: echo "${{ github.event.head_commit.message }}"',
        '      - run: echo "${{ steps.missing_step.outputs.value }}"',
        '        if: ${{ unknown_context.flag }}',
        '',
      ].join('\n')
    );

    // 1. OpenGrep
    {
      const ver = versionLine('opengrep', ['--version']);
      const reportPath = join(outDir, 'opengrep.json');
      const ignoreFile = join(repoDir, '.panoptes-opengrepignore');
      writeFileSync(ignoreFile, 'node_modules/\n');
      const args = parsers.opengrepArgs({ rulesDir: RULES_DIR, reportPath });
      const res = runBin('opengrep', args, { cwd: repoDir });
      assert.ok(
        parsers.OPENGREP_OK_CODES.has(res.code),
        `opengrep exited ${res.code}: ${res.stderr}`
      );
      const raw = JSON.parse(readFileSync(reportPath, 'utf8'));
      const parsed = parsers.parseOpengrepReport(raw);
      assert.equal(parsed.malformed, 0, 'opengrep had malformed results');
      assert.ok(
        parsed.hits.some((h) => h.rule === 'panoptes-ts-eval'),
        `expected panoptes-ts-eval hit, got: ${parsed.hits.map((h) => h.rule).join(', ')}`
      );
      results.push({
        tool: 'opengrep',
        tag: versionsManifest.tools.opengrep.tag,
        version: ver,
        detail: `${parsed.hits.length} hits, 0 malformed`,
        durationMs: res.durationMs,
      });
    }

    // 2. Gitleaks
    {
      const ver = versionLine('gitleaks', ['version']);
      const reportPath = join(outDir, 'gitleaks.json');
      const args = parsers.gitleaksArgs({ treeDir: repoDir, reportPath, ignoreDir });
      const res = runBin('gitleaks', args, { cwd: work });
      assert.equal(res.code, 0, `gitleaks exited ${res.code}: ${res.stderr}`);
      const raw = JSON.parse(readFileSync(reportPath, 'utf8'));
      const parsed = parsers.parseGitleaksReport(raw, repoDir);
      assert.equal(parsed.malformed, 0, 'gitleaks had malformed results');
      assert.ok(parsed.hits.length >= 1, 'expected at least 1 gitleaks hit');
      results.push({
        tool: 'gitleaks',
        tag: versionsManifest.tools.gitleaks.tag,
        version: ver,
        detail: `${parsed.hits.length} hits, 0 malformed`,
        durationMs: res.durationMs,
      });
    }

    // 3. Kingfisher
    {
      const ver = versionLine('kingfisher', ['--version']);
      const reportPath = join(outDir, 'kingfisher.json');
      const args = parsers.kingfisherArgs({ targetDir: repoDir, reportPath });
      const res = runBin('kingfisher', args, { cwd: work });
      assert.ok(
        [0, 1, 200, 205].includes(res.code),
        `kingfisher exited ${res.code}: ${res.stderr}`
      );
      const raw = JSON.parse(readFileSync(reportPath, 'utf8'));
      const parsed = parsers.parseKingfisherReport(raw, repoDir);
      assert.equal(parsed.malformed, 0, 'kingfisher had malformed results');
      assert.ok(parsed.findings.length >= 1, 'expected at least 1 kingfisher finding');
      results.push({
        tool: 'kingfisher',
        tag: versionsManifest.tools.kingfisher.tag,
        version: ver,
        detail: `${parsed.findings.length} findings, 0 malformed`,
        durationMs: res.durationMs,
      });
    }

    // 4. Trivy (verify exact trivyFsArgs CLI flag acceptance + offline misconfig JSON contract)
    {
      const ver = versionLine('trivy', ['--version']);
      const reportPath = join(outDir, 'trivy.json');
      // Verify Panoptes's trivyFsArgs flags are accepted, running misconfig offline so no remote
      // vulnerability DB download is needed inside an isolated smoke test container.
      const baseArgs = parsers.trivyFsArgs({
        targetDir: repoDir,
        reportPath,
        cacheDir,
        dbUpdate: false,
      });
      const offlineMisconfigArgs = baseArgs.map((arg) =>
        arg === 'vuln,misconfig' ? 'misconfig' : arg
      );
      const res = runBin('trivy', offlineMisconfigArgs, { cwd: repoDir });
      assert.ok(res.code === 0 || res.code === 1, `trivy exited ${res.code}: ${res.stderr}`);
      const raw = JSON.parse(readFileSync(reportPath, 'utf8'));
      const parsed = parsers.parseTrivyReport(raw, { mode: 'fs', rootDir: repoDir });
      assert.equal(parsed.malformed, 0, 'trivy had malformed results');
      assert.ok(parsed.misconfigCount >= 1, 'expected at least 1 trivy Dockerfile misconfig');
      results.push({
        tool: 'trivy',
        tag: versionsManifest.tools.trivy.tag,
        version: ver,
        detail: `${parsed.misconfigCount} misconfigs, 0 malformed`,
        durationMs: res.durationMs,
      });
    }

    // 5. Syft (CycloneDX 1.7 + SPDX 2.3)
    const cdxPath = join(outDir, 'syft-cdx.json');
    {
      const ver = versionLine('syft', ['--version']);
      const cdxArgs = parsers.syftArgs({
        target: `dir:${repoDir}`,
        format: 'cyclonedx_1_7',
        outputPath: cdxPath,
      });
      const cdxRes = runBin('syft', cdxArgs, { cwd: work });
      assert.equal(cdxRes.code, 0, `syft cyclonedx exited ${cdxRes.code}: ${cdxRes.stderr}`);
      const cdxParsed = parsers.parseSyftSbom(
        JSON.parse(readFileSync(cdxPath, 'utf8')),
        'cyclonedx_1_7'
      );
      assert.ok(cdxParsed.componentCount >= 1, 'expected >= 1 CycloneDX component from syft');

      const spdxPath = join(outDir, 'syft-spdx.json');
      const spdxArgs = parsers.syftArgs({
        target: `dir:${repoDir}`,
        format: 'spdx_2_3',
        outputPath: spdxPath,
      });
      const spdxRes = runBin('syft', spdxArgs, { cwd: work });
      assert.equal(spdxRes.code, 0, `syft spdx exited ${spdxRes.code}: ${spdxRes.stderr}`);
      const spdxParsed = parsers.parseSyftSbom(
        JSON.parse(readFileSync(spdxPath, 'utf8')),
        'spdx_2_3'
      );
      assert.ok(spdxParsed.componentCount >= 1, 'expected >= 1 SPDX package from syft');

      results.push({
        tool: 'syft',
        tag: versionsManifest.tools.syft.tag,
        version: ver,
        detail: `CDX ${cdxParsed.componentCount} / SPDX ${spdxParsed.componentCount} components`,
        durationMs: cdxRes.durationMs + spdxRes.durationMs,
      });
    }

    // 6. OSV-Scanner (strictly offline flag acceptance + OSV JSON parser proof; zero network calls)
    {
      const ver = versionLine('osv-scanner', ['--version']);
      const help = runBin('osv-scanner', ['scan', 'source', '--help'], { cwd: repoDir });
      assert.equal(
        help.code,
        0,
        `osv-scanner scan source --help exited ${help.code}: ${help.stderr}`
      );
      const helpText = `${help.stdout}\n${help.stderr}`;
      // The last four are what the license gate of action.yml passes.
      for (const requiredFlag of [
        '--format',
        '--offline',
        '-r',
        '--licenses',
        '--all-packages',
        '--no-ignore',
        '--config',
      ]) {
        assert.ok(
          helpText.includes(requiredFlag),
          `osv-scanner binary no longer documents required flag ${requiredFlag}`
        );
      }
      const args = parsers.osvScannerArgs({ targetDir: repoDir, offline: true });
      const res = runBin('osv-scanner', args, {
        cwd: repoDir,
        env: { ...process.env, XDG_CACHE_HOME: cacheDir },
      });
      const stderrLower = res.stderr.toLowerCase();
      assert.ok(
        !stderrLower.includes('unknown flag') &&
          !stderrLower.includes('flag provided but not defined'),
        `osv-scanner rejected Panoptes offline CLI flags: ${res.stderr}`
      );
      const trimmed = res.stdout.trim();
      let detail = '';
      if ((res.code === 0 || res.code === 1) && trimmed.startsWith('{')) {
        const liveParsed = parsers.parseOsvReport(JSON.parse(trimmed), repoDir);
        assert.equal(liveParsed.malformed, 0, 'osv-scanner had malformed live offline results');
        if (liveParsed.findings.length >= 1) {
          detail = `${liveParsed.findings.length} offline findings, 0 malformed`;
        }
      }
      if (!detail) {
        // Without a pre-populated offline OSV DB inside the minimal scanner image, verify the
        // bundled parser against a synthetic OSV v2 JSON payload matching our lodash@4.17.15 fixture.
        const syntheticOsv = {
          results: [
            {
              source: { path: join(repoDir, 'package-lock.json'), type: 'lockfile' },
              packages: [
                {
                  package: { name: 'lodash', version: '4.17.15', ecosystem: 'npm' },
                  vulnerabilities: [
                    {
                      id: 'GHSA-jf85-cpcp-j695',
                      summary: 'Prototype Pollution in lodash',
                      aliases: ['CVE-2019-10744'],
                      database_specific: { severity: 'CRITICAL' },
                    },
                  ],
                },
              ],
            },
          ],
        };
        const parsed = parsers.parseOsvReport(syntheticOsv, repoDir);
        assert.equal(parsed.malformed, 0, 'osv-scanner had malformed results');
        assert.ok(
          parsed.findings.length >= 1,
          'expected at least 1 parsed osv-scanner finding on synthetic lodash@4.17.15 payload'
        );
        detail = `offline flags + ${parsed.findings.length} parsed finding, 0 malformed`;
      }
      results.push({
        tool: 'osv-scanner',
        tag: versionsManifest.tools['osv-scanner'].tag,
        version: ver,
        detail,
        durationMs: res.durationMs,
      });
    }

    // 7. Zizmor
    {
      const ver = versionLine('zizmor', ['--version']);
      const args = parsers.zizmorArgs({ workflowsDir });
      const res = runBin('zizmor', args, { cwd: repoDir });
      assert.ok(
        res.code === 0 || (res.code >= 10 && res.code <= 14),
        `zizmor exited ${res.code}: ${res.stderr}`
      );
      const parsed = parsers.parseZizmorReport(JSON.parse(res.stdout.trim()), repoDir);
      assert.equal(parsed.malformed, 0, 'zizmor had malformed results');
      assert.ok(parsed.findings.length >= 1, 'expected at least 1 zizmor finding');
      results.push({
        tool: 'zizmor',
        tag: versionsManifest.tools.zizmor.tag,
        version: ver,
        detail: `${parsed.findings.length} findings, 0 malformed`,
        durationMs: res.durationMs,
      });
    }

    // 8. Actionlint
    {
      const ver = versionLine('actionlint', ['-version']);
      const args = parsers.actionlintArgs({ workflowFiles: ['.github/workflows/sample.yml'] });
      const res = runBin('actionlint', args, { cwd: repoDir });
      assert.ok(res.code === 0 || res.code === 1, `actionlint exited ${res.code}: ${res.stderr}`);
      const parsed = parsers.parseActionlintReport(JSON.parse(res.stdout.trim()), repoDir);
      assert.equal(parsed.malformed, 0, 'actionlint had malformed results');
      assert.ok(parsed.findings.length >= 1, 'expected at least 1 actionlint finding');
      results.push({
        tool: 'actionlint',
        tag: versionsManifest.tools.actionlint.tag,
        version: ver,
        detail: `${parsed.findings.length} findings, 0 malformed`,
        durationMs: res.durationMs,
      });
    }

    // 9. Nuclei (strictly offline version + flag acceptance + passive parser contract)
    {
      const ver = versionLine('nuclei', ['-version']);
      const help = runBin('nuclei', ['-h'], { cwd: work });
      assert.equal(help.code, 0, `nuclei -h exited ${help.code}: ${help.stderr}`);
      const helpText = `${help.stdout}\n${help.stderr}`;
      const sampleArgs = parsers.buildNucleiPassiveArgs({
        targetUrl: 'https://api.acme.example/',
      });
      const requiredFlags = sampleArgs.filter((token) => token.startsWith('-'));
      for (const flag of requiredFlags) {
        assert.ok(
          helpText.includes(flag),
          `nuclei binary no longer documents required passive safety flag ${flag}`
        );
      }
      // Verify passive JSONL parser accepts passive records and drops intrusive ones.
      const sampleJsonl = [
        JSON.stringify({
          'template-id': 'http-missing-security-headers',
          'matched-at': 'https://api.acme.example/',
          'matcher-name': 'strict-transport-security',
          info: {
            name: 'Missing HSTS header',
            severity: 'info',
            tags: ['headers', 'misconfig'],
          },
        }),
        JSON.stringify({
          'template-id': 'active-rce-test',
          info: { name: 'Intrusive probe', severity: 'critical', tags: ['intrusive', 'rce'] },
        }),
      ].join('\n');
      const parsed = parsers.parseNucleiPassiveOutput(sampleJsonl, 'api.acme.example');
      assert.equal(parsed.malformed, 0);
      assert.equal(parsed.findings.length, 1);
      assert.equal(parsed.droppedIntrusive, 1);
      results.push({
        tool: 'nuclei',
        tag: versionsManifest.tools.nuclei.tag,
        version: ver,
        detail: `${requiredFlags.length} safety flags + passive parser ok`,
        durationMs: help.durationMs,
      });
    }

    // 10 and the template snapshot. Both belong to the authorized red-team lanes, which send
    // every request through a scope-enforcing proxy, so both run against one loopback lab.
    const lab = await startLoopbackLab();
    try {
      results.push(await katanaCompat(parsers, lab, work, versionsManifest.tools.katana.tag));
      results.push(await templateSnapshotCompat(parsers, lab, work, templateSnapshot));
    } finally {
      await lab.close();
    }

    const markdown = [
      '## Live 10-Binary Scanner Compatibility Proof',
      '',
      '| Engine | Release tag | Live `--version` | Contract check | Time |',
      '| --- | --- | --- | --- | --- |',
      ...results.map(
        (r) =>
          `| \`${r.tool}\` | \`${r.tag}\` | \`${r.version}\` | PASS (${r.detail}) | ${r.durationMs}ms |`
      ),
      '',
    ].join('\n');

    console.log(markdown);
    if (process.env.GITHUB_STEP_SUMMARY) {
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdown);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

void main().catch((error) => {
  console.error(
    `scanner-live-compat FAILED: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`
  );
  process.exitCode = 1;
});
