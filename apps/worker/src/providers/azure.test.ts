import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { collectProviders } from '../providers.js';
import { collectAzure } from './azure.js';
import type { PageClock } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const MINUTE = 60_000;
const TENANT = '11111111-1111-4111-8111-111111111111';
const feed: RemoteFeed = {
  provider: 'azure',
  source: 'provider-azure-aaaaaaaaaaaaaaaa',
  label: 'Northwind Ledger',
  configured: true,
  resource: TENANT,
  credential: 'synthetic-bearer-token',
};
const AUDITS = '/v1.0/auditLogs/directoryAudits';
const SIGN_INS = '/v1.0/auditLogs/signIns';

/** Time that only passes when the collector waits. */
function fakeClock() {
  let elapsed = 0;
  const clock: PageClock = {
    now: () => elapsed,
    sleep: (ms) => {
      elapsed += ms;
      return Promise.resolve();
    },
  };
  return { clock, elapsed: () => elapsed };
}

/** Microsoft Graph, where a log answers what is given here and everything else is empty. */
const graph =
  (logs: Record<string, (url: URL) => Response>): typeof fetch =>
  (input) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.hostname === 'login.microsoftonline.com') {
      return Promise.resolve(Response.json({ access_token: 'synthetic-access-token' }));
    }
    return Promise.resolve(logs[url.pathname]?.(url) ?? Response.json({ value: [] }));
  };

const collect = (logs: Record<string, (url: URL) => Response>) =>
  collectAzure(feed, NOW, null, NOW, graph(logs), undefined, fakeClock().clock);

/** One sign-in as Graph answers it, nulls included. */
const signIn = (id: string, at: number, errorCode = 50126, conditionalAccess = 'notApplied') => ({
  id,
  createdDateTime: new Date(at).toISOString(),
  userId: `user-${id}`,
  userPrincipalName: null,
  ipAddress: '198.51.100.20',
  conditionalAccessStatus: conditionalAccess,
  status: { errorCode, failureReason: null, additionalDetails: null },
});

const audit = (id: string, at: number, result = 'success') => ({
  id,
  activityDateTime: new Date(at).toISOString(),
  activityDisplayName: 'Add member to role',
  result,
  initiatedBy: { app: null, user: { id: 'user-1', displayName: null, ipAddress: null } },
  targetResources: [{ id: 'role-1', type: 'Role', displayName: null }],
});

describe('what Entra recorded', () => {
  it('reads rows with the nulls Graph sends', async () => {
    const at = NOW.getTime() - 20 * MINUTE;
    const byApp = {
      ...audit('a-2', at),
      initiatedBy: { app: { appId: null, displayName: 'Sync' }, user: null },
      targetResources: [{ id: null, type: null }],
    };
    const { events } = await collect({
      [AUDITS]: () => Response.json({ value: [audit('a-1', at), byApp] }),
      [SIGN_INS]: () => Response.json({ value: [{ ...signIn('s-1', at), userId: null }] }),
    });
    expect(events).toMatchObject([
      { action: 'role_change', outcome: 'success', actor: { kind: 'user' } },
      { action: 'role_change', actor: { kind: 'system' }, target: { kind: 'directory_object' } },
      { action: 'sign_in_failed', outcome: 'failure', actor: { kind: 'anonymous' } },
    ]);
  });

  it.each(['failure', 'timeout'])(
    'stores a change that ended in %s as a failure',
    async (result) => {
      const { events } = await collect({
        [AUDITS]: () =>
          Response.json({ value: [audit('a-1', NOW.getTime() - 20 * MINUTE, result)] }),
      });
      expect(events).toMatchObject([{ action: 'role_change', outcome: 'failure' }]);
    }
  );

  it('does not call a sign-in no policy applied to an MFA bypass', async () => {
    const at = NOW.getTime() - 20 * MINUTE;
    const { events } = await collect({
      [SIGN_INS]: () =>
        Response.json({ value: [signIn('s-1', at, 0), signIn('s-2', at, 0, 'success')] }),
    });
    expect(events).toMatchObject([
      { action: 'sign_in', outcome: 'success', detail: { conditional_access: 'notApplied' } },
    ]);
  });
});

describe('paging Entra logs', () => {
  interface Entry {
    readonly id: string;
    readonly at: number;
  }

  const activity = (start: number, end: number, perMinute: number): Entry[] =>
    Array.from({ length: Math.floor(((end - start) / MINUTE) * perMinute) }, (_, index) => ({
      id: `row-${index}`,
      at: Math.floor(start + (index * MINUTE) / perMinute),
    })).reverse();

  /** Answers a log newest first and in pages, with a paging link that points somewhere else. */
  const serve =
    (log: readonly Entry[], row: (id: string, at: number) => unknown, asked: URL[] = []) =>
    (url: URL) => {
      asked.push(url);
      const [from, until] = [...url.searchParams.get('$filter')!.matchAll(/\d{4}-[^ ]+Z/g)].map(
        ([date]) => Date.parse(date)
      );
      const top = Number(url.searchParams.get('$top'));
      const offset = Number(url.searchParams.get('$skiptoken') ?? 0);
      const found = log.filter((entry) => entry.at >= from! && entry.at <= until!);
      return Response.json({
        value: found.slice(offset, offset + top).map((entry) => row(entry.id, entry.at)),
        ...(found.length > offset + top
          ? { '@odata.nextLink': `https://elsewhere.example.com/?$skiptoken=${offset + top}` }
          : {}),
      });
    };

  it.each([
    ['a steady tenant', 12, 24, 7],
    ['a busy tenant', 90, 24, 7],
    ['a three hour outage', 12, 24, 182],
  ])(
    'never moves the checkpoint past a row it did not read, for %s',
    async (_name, perMinute, polls, behind) => {
      const first = NOW.getTime() - behind * MINUTE;
      const log = activity(first - 15 * MINUTE, NOW.getTime() + polls * 5 * MINUTE, perMinute);
      const fetcher = graph({
        [AUDITS]: serve(log, audit),
        [SIGN_INS]: serve(log, signIn),
      });
      const stored = new Set<string>();
      let cursor = new Date(first);
      let at = NOW.getTime();
      for (let poll = 0; poll < polls; poll += 1) {
        const { events, through } = await collectAzure(
          feed,
          new Date(at),
          cursor,
          cursor,
          fetcher,
          undefined,
          fakeClock().clock
        );
        for (const event of events) stored.add(event.event_id);
        expect(through.getTime()).toBeGreaterThan(cursor.getTime());
        cursor = through;
        // The worker polls again after a minute while a feed is more than ten minutes behind.
        at += at - through.getTime() > 10 * MINUTE ? MINUTE : 5 * MINUTE;
      }
      const due = log.filter((entry) => entry.at > first && entry.at <= cursor.getTime());
      const missed = (kind: string) =>
        due.filter((entry) => !stored.has(digest(`azure:${kind}:${entry.id}`))).length;
      expect({ audits: missed('audit'), signIns: missed('signin') }).toEqual({
        audits: 0,
        signIns: 0,
      });
    }
  );

  it('asks for the next page itself instead of following the link', async () => {
    const asked: URL[] = [];
    const log = activity(NOW.getTime() - 62 * MINUTE, NOW.getTime(), 12);
    const { events } = await collect({ [SIGN_INS]: serve(log, signIn, asked) });
    expect(events.length).toBeGreaterThan(500);
    expect(asked.map((url) => url.origin + url.pathname)).toEqual([
      `https://graph.microsoft.com${SIGN_INS}`,
      `https://graph.microsoft.com${SIGN_INS}`,
    ]);
    expect(asked[1]?.searchParams.get('$skiptoken')).toBe('500');
  });

  it('asks Graph for no more than five report pages in ten seconds', async () => {
    const { clock, elapsed } = fakeClock();
    const sent: number[] = [];
    const log = activity(NOW.getTime() - 62 * MINUTE, NOW.getTime(), 600);
    const timed = (row: (id: string, at: number) => unknown) => (url: URL) => {
      sent.push(elapsed());
      return serve(log, row)(url);
    };
    const { events } = await collectAzure(
      feed,
      NOW,
      null,
      NOW,
      graph({ [AUDITS]: timed(audit), [SIGN_INS]: timed(signIn) }),
      undefined,
      clock
    );
    expect(events.length).toBeGreaterThan(0);
    expect(sent.length).toBeGreaterThan(5);
    for (const [index, at] of sent.entries()) {
      expect(at - (sent[index - 5] ?? -Infinity)).toBeGreaterThanOrEqual(10_000);
    }
  });

  it('reports a minute with more rows than it can page through', async () => {
    const log = activity(NOW.getTime() - 62 * MINUTE, NOW.getTime(), 5_000);
    await expect(collect({ [SIGN_INS]: serve(log, signIn) })).rejects.toMatchObject({
      kind: 'window_full',
    });
  });
});

describe('when the sign-in log does not answer', () => {
  const env = {
    PANOPTES_PROVIDER_AZURE_TENANTS: `Corp=${TENANT}`,
    PANOPTES_PROVIDER_AZURE_CLIENT_ID: '33333333-3333-4333-8333-333333333333',
    PANOPTES_PROVIDER_AZURE_CLIENT_SECRET: 'synthetic-client-secret',
  };

  it('keeps the checkpoint after a failure, and reads the sign-in on the next poll', () =>
    withRuntimeTestDb(async (db) => {
      const missed = signIn('s-1', NOW.getTime() - 40 * MINUTE);
      const inWindow = (url: URL) => {
        const [from, until] = [...url.searchParams.get('$filter')!.matchAll(/\d{4}-[^ ]+Z/g)].map(
          ([date]) => Date.parse(date)
        );
        const at = Date.parse(missed.createdDateTime);
        return Response.json({ value: at >= from! && at <= until! ? [missed] : [] });
      };
      const state = async () => {
        const [row] = await db<{ last_error: string | null; collected_through: Date | null }[]>`
          select last_error, collected_through from provider_feeds where provider = 'azure'`;
        return row;
      };
      await collectProviders(
        db,
        NOW,
        env,
        graph({ [SIGN_INS]: () => new Response('', { status: 500 }) })
      );
      expect(await state()).toEqual({ last_error: 'http_error', collected_through: null });

      await collectProviders(
        db,
        new Date(NOW.getTime() + 10 * MINUTE),
        env,
        graph({ [SIGN_INS]: inWindow })
      );
      expect((await state())?.last_error).toBeNull();
      expect(await db`select action, outcome from events`).toEqual([
        { action: 'sign_in_failed', outcome: 'failure' },
      ]);
    }));

  it('still advances when the tenant may not read the log, and says it was not read', () =>
    withRuntimeTestDb(async (db) => {
      await collectProviders(
        db,
        NOW,
        env,
        graph({ [SIGN_INS]: () => new Response('', { status: 403 }) })
      );
      expect(
        await db`select last_error, collected_through from provider_feeds where provider = 'azure'`
      ).toEqual([{ last_error: null, collected_through: new Date(NOW.getTime() - 2 * MINUTE) }]);
      expect(
        await db`select status, evidence from posture_checks
                 where check_id = 'cspm.azure.entra_sign_in_log'`
      ).toEqual([{ status: 'skipped', evidence: { reason: 'not_permitted' } }]);
    }));

  it.each([
    ['an answer it cannot read', () => new Response('{'), 'malformed'],
    ['a rate limit', () => new Response('', { status: 429 }), 'rate_limited'],
  ])('does not advance after %s', async (_name, answer, kind) => {
    await expect(collect({ [SIGN_INS]: answer })).rejects.toMatchObject({ kind });
  });
});
