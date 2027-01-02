// scripts/scanner-live-compat.mjs is plain JavaScript and runs only inside the built scanner
// image, so nothing checks its calls before an image build. This test does: every function the
// script calls must be exported, and the red-team vectors must accept the options it passes.
// When the script changes how it calls a function below, change the call here as well.
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import * as parsers from './compat-parsers.js';

const script = readFileSync(
  new URL('../../../scripts/scanner-live-compat.mjs', import.meta.url),
  'utf8'
);

describe('the live compatibility check', () => {
  it('calls only functions that the bundled parsers export', () => {
    const called = new Set(
      // Not the file name `compat-parsers.js`.
      [...script.matchAll(/(?<![\w-])parsers\.([A-Za-z_][A-Za-z0-9_]*)/g)].map((match) => match[1]!)
    );
    for (const name of called) expect(Object.keys(parsers), name).toContain(name);
    for (const name of [
      'opengrepArgs',
      'buildNucleiPassiveArgs',
      'katanaConfig',
      'katanaArgs',
      'parseKatanaOutput',
      'nucleiActiveArgs',
      'parseNucleiActiveOutput',
      'TEMPLATE_PROFILE_DIRECTORIES',
    ])
      expect([...called], name).toContain(name);
  });

  it('builds the crawl vector from the options that the check passes', () => {
    const proxyUrl = 'http://panoptes:0123456789abcdef@127.0.0.1:18080';
    expect(parsers.katanaConfig(proxyUrl)).toContain(proxyUrl);
    const args = parsers.katanaArgs({
      listFile: '/scratch/seeds.txt',
      configFile: '/scratch/katana.yaml',
      origins: ['http://127.0.0.1:18081'],
      depth: 3,
      maxPages: 50,
      durationSeconds: 30,
      rate: 20,
    });
    expect(args).toEqual(
      expect.arrayContaining(['-list', '/scratch/seeds.txt', '-config', '/scratch/katana.yaml'])
    );
    expect(args).toEqual(expect.arrayContaining(['-cs', '-fx', '-j', '-duc']));
    // The check refuses a vector that carries the proxy credential.
    expect(args.join(' ')).not.toContain('0123456789abcdef');
    const parsed = parsers.parseKatanaOutput(
      JSON.stringify({
        request: { method: 'GET', endpoint: 'http://127.0.0.1:18081/reports?quarter=1' },
      })
    );
    expect(parsed).toMatchObject({ malformed: 0, truncated: false });
    expect(parsed.items).toEqual([
      {
        method: 'GET',
        origin: 'http://127.0.0.1:18081',
        path: '/reports',
        params: [{ name: 'quarter', in: 'query', value: '1' }],
      },
    ]);
  });

  it('builds the template vectors from the options that the check passes', () => {
    const profiles = Object.values(parsers.TEMPLATE_PROFILE_DIRECTORIES);
    expect(profiles).toContain('dast');
    const common = {
      listFile: '/scratch/targets.txt',
      proxyFile: '/scratch/proxy.txt',
      rate: 20,
      includeIntrusive: false,
    };
    const classic = parsers.nucleiActiveArgs({
      ...common,
      templatesRoot: '/opt/desk/rules/nuclei-templates',
      directories: profiles.filter((directory) => directory !== 'dast'),
      dast: false,
    });
    const fuzzing = parsers.nucleiActiveArgs({
      ...common,
      templatesRoot: '/opt/desk/rules/nuclei-templates',
      directories: ['dast'],
      dast: true,
    });
    for (const args of [classic, fuzzing]) {
      // The check appends `-validate` to these vectors: both must pin the root and the update
      // check, or nuclei would look for templates of its own.
      expect(args).toEqual(
        expect.arrayContaining([
          '-l',
          '/scratch/targets.txt',
          '-ud',
          '/opt/desk/rules/nuclei-templates',
          '-proxy',
          '/scratch/proxy.txt',
          '-duc',
          '-j',
        ])
      );
      expect(args).toContain('-t');
      expect(args[args.indexOf('-etags') + 1]?.split(',')).toContain('intrusive');
    }
    expect(classic).toContain('/opt/desk/rules/nuclei-templates/http/exposures');
    expect(fuzzing).toContain('-dast');
    const parsed = parsers.parseNucleiActiveOutput(
      JSON.stringify({
        'template-id': 'panoptes-compat-marker',
        'matched-at': 'http://127.0.0.1:18081/about',
        info: { name: 'Panoptes compatibility marker', severity: 'info', tags: ['panoptes'] },
      })
    );
    expect(parsed.malformed).toBe(0);
    // A classic match as nuclei 3.12 writes it with raw output omitted: no request, so no
    // method. The live check accepts that and reports it.
    expect(
      parsed.items.map((item) => [
        item.template_id,
        item.origin,
        item.path,
        item.severity,
        item.method,
      ])
    ).toEqual([['panoptes-compat-marker', 'http://127.0.0.1:18081', '/about', 'info', null]]);
    // A fuzzing match, with the six fields that the live check requires.
    const fuzzed = parsers.parseNucleiActiveOutput(
      JSON.stringify({
        'template-id': 'panoptes-compat-fuzz',
        'matched-at': 'http://127.0.0.1:18081/echo?name=ledgerpnxcompat',
        fuzzing_method: 'GET',
        fuzzing_parameter: 'name',
        fuzzing_position: 'query',
        info: { name: 'Panoptes compatibility fuzzing marker', severity: 'low', tags: ['dast'] },
      })
    );
    expect(
      fuzzed.items.map((item) => [
        item.template_id,
        item.origin,
        item.path,
        item.parameter,
        item.position,
        item.method,
      ])
    ).toEqual([
      ['panoptes-compat-fuzz', 'http://127.0.0.1:18081', '/echo', 'name', 'query', 'GET'],
    ]);
  });
});
