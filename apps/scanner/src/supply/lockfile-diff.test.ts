// The package names the pull request lockfile diff reads: the same ones the branch inventory reads
// (inventory/parse.ts), so an advisory or a name check sees the package that is installed.

import { describe, expect, it } from 'vitest';
import {
  type LockedPackage,
  diffLockfiles,
  parsePackageLockfile,
  parsePnpmLockfile,
  parseYarnLockfile,
} from './lockfile-diff.js';

function names(packages: readonly LockedPackage[]): string[] {
  return packages.map((pkg) => `${pkg.name}@${pkg.version}`);
}

describe('pnpm lockfile 5 keys', () => {
  const lock = (reactDom: string, react: string): string => `lockfileVersion: 5.4

dependencies:
  react: ${react}
  react-dom: ${reactDom}_react@${react}

packages:

  /@babel/plugin-syntax-jsx/7.18.6_@babel+core@7.20.5:
    resolution: {integrity: sha512-AAAA}
    dev: true

  /react-dom/${reactDom}_react@${react}:
    resolution: {integrity: sha512-BBBB}
    dev: false

  /react/${react}:
    resolution: {integrity: sha512-CCCC}
    dev: false

  /webpack-cli/4.10.0_9b8c7d6e5f4a3b2c1d0e:
    resolution: {integrity: sha512-DDDD}
    dev: true
`;

  it('cuts the peers off the version and keeps them apart, as for a later lockfile', () => {
    const packages = parsePnpmLockfile(lock('17.0.2', '17.0.2'));
    expect(names(packages)).toEqual([
      '@babel/plugin-syntax-jsx@7.18.6',
      'react-dom@17.0.2',
      'react@17.0.2',
      'webpack-cli@4.10.0',
    ]);
    const reactDom = packages.find((pkg) => pkg.name === 'react-dom');
    expect(reactDom).toMatchObject({ direct: true, peerSignature: 'peers:_react@17.0.2' });
  });

  it('reads the keys of later lockfiles, and of the first lockfile 6, as before', () => {
    const packages = parsePnpmLockfile(`packages:
  /react-dom/18.2.0(react@18.2.0): {}
  /@babel/core@7.20.5(@types/node@24.1.0): {}
  lodash@4.17.21: {}
`);
    expect(packages.map((pkg) => [pkg.name, pkg.version, pkg.peerSignature])).toEqual([
      ['react-dom', '18.2.0', 'peers:(react@18.2.0)'],
      ['@babel/core', '7.20.5', 'peers:(@types/node@24.1.0)'],
      ['lodash', '4.17.21', null],
    ]);
  });

  it('gathers the digests of one package under different peers, so a changed one still shows', () => {
    const packages = parsePnpmLockfile(`lockfileVersion: 5.4

packages:

  /react-dom/17.0.2_react@17.0.1:
    resolution: {integrity: sha512-changed==}

  /react-dom/17.0.2_react@17.0.2:
    resolution: {integrity: sha512-clean==}
`);
    expect(names(packages)).toEqual(['react-dom@17.0.2']);
    expect(packages[0]?.integrities).toEqual(['sha512-changed==', 'sha512-clean==']);
  });

  it('reads a bump of a package with peers as one version change', () => {
    const deltas = diffLockfiles('pnpm-lock', lock('17.0.1', '17.0.2'), lock('17.0.2', '17.0.2'));
    expect(
      deltas.map((delta) => [
        delta.name,
        delta.before?.version ?? null,
        delta.after?.version ?? null,
      ])
    ).toEqual([['react-dom', '17.0.1', '17.0.2']]);
  });
});

describe('npm aliases', () => {
  it('names the package a yarn classic alias installs', () => {
    const lock = [
      '# yarn lockfile v1',
      '',
      '',
      '"lodash-old@npm:lodash@4.17.20":',
      '  version "4.17.20"',
      '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#aaaa"',
      '',
      '"node-types@npm:@types/node@^24.0.0":',
      '  version "24.1.0"',
      '',
      '"string-width-cjs@npm:string-width@^4.2.0", string-width@^4.1.0:',
      '  name string-width-cjs',
      '  version "4.2.3"',
      '',
      '"left-pad@^1.3.0":',
      '  version "1.3.0"',
      '',
    ].join('\n');
    expect(names(parseYarnLockfile(lock))).toEqual([
      'lodash@4.17.20',
      '@types/node@24.1.0',
      'string-width@4.2.3',
      'left-pad@1.3.0',
    ]);
  });

  it('names the package a package-lock version 1 alias installs', () => {
    const packages = parsePackageLockfile(
      JSON.stringify({
        name: 'northwind-ledger',
        lockfileVersion: 1,
        dependencies: {
          'lodash-old': {
            version: 'npm:lodash@4.17.20',
            resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
            integrity: 'sha512-AAAA',
          },
          'node-types': { version: 'npm:@types/node@24.1.0', dev: true },
          pinned: { version: 'git+https://example.com/pinned.git#0a1b2c3d' },
        },
      })
    );
    expect(names(packages)).toEqual([
      'lodash@4.17.20',
      '@types/node@24.1.0',
      'pinned@git+https://example.com/pinned.git#0a1b2c3d',
    ]);
    expect(packages[0]).toMatchObject({ direct: true, isGitOrUrl: false });
  });
});
