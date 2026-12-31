import { describe, expect, it } from 'vitest';
import { collectAws } from './aws.js';
import { type PageClock, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const MINUTE = 60_000;
const feed: RemoteFeed = {
  provider: 'aws',
  source: 'provider-aws-aaaaaaaaaaaaaaaa',
  label: 'Northwind Ledger',
  configured: true,
  resource: '123456789012:us-east-1',
  credential: 'synthetic-secret-access-key',
  options: { accessKeyId: 'AKIAIOSFODNN7EXAMPLE' },
};

/** Time that only passes when the collector waits. */
function fakeClock() {
  let elapsed = 0;
  const waits: number[] = [];
  const clock: PageClock = {
    now: () => elapsed,
    sleep: (ms) => {
      waits.push(ms);
      elapsed += ms;
      return Promise.resolve();
    },
  };
  return { clock, waits };
}

interface Lookup {
  readonly StartTime: number;
  readonly EndTime: number;
  readonly MaxResults: number;
  readonly NextToken?: string;
  readonly LookupAttributes?: readonly { AttributeKey: string; AttributeValue: string }[];
}

/** An account where only CloudTrail answers. */
const account =
  (lookup: (query: Lookup) => Response): typeof fetch =>
  (input, init) => {
    const { hostname } = new URL(input instanceof Request ? input.url : input);
    return Promise.resolve(
      hostname.startsWith('cloudtrail.')
        ? lookup(JSON.parse(init?.body as string) as Lookup)
        : new Response('', { status: 403 })
    );
  };

const row = (name: string, record?: Record<string, unknown> | string) => ({
  EventId: `event-${name}`,
  EventName: name,
  EventSource: 'iam.amazonaws.com',
  EventTime: NOW.getTime() / 1000 - 1_200,
  Username: 'mallory',
  ReadOnly: 'false',
  Resources: [{ ResourceType: 'AWS::IAM::User', ResourceName: 'mallory' }],
  ...(record === undefined
    ? {}
    : { CloudTrailEvent: typeof record === 'string' ? record : JSON.stringify(record) }),
});

async function store(name: string, record?: Record<string, unknown> | string) {
  const { events } = await collectAws(
    feed,
    NOW,
    null,
    NOW,
    account(() => Response.json({ Events: [row(name, record)] })),
    undefined,
    fakeClock().clock
  );
  expect(events).toHaveLength(1);
  return events[0]!;
}

const from = { eventVersion: '1.08', sourceIPAddress: '203.0.113.9' };

describe('what CloudTrail recorded', () => {
  it.each([
    'AccessDenied',
    'AccessDeniedException',
    'UnauthorizedOperation',
    'Client.UnauthorizedOperation',
  ])('stores a call refused with %s as denied, with its address', async (errorCode) => {
    expect(await store('AttachUserPolicy', { ...from, errorCode })).toMatchObject({
      action: 'iam_policy_changed',
      outcome: 'denied',
      ip: '203.0.113.9',
    });
  });

  it('stores a call that failed for another reason as a failure', async () => {
    expect(
      await store('CreateAccessKey', { ...from, errorCode: 'LimitExceededException' })
    ).toMatchObject({ action: 'key_created', outcome: 'failure' });
  });

  it('stores a call that worked as a success', async () => {
    expect(
      await store('AttachUserPolicy', { ...from, responseElements: null, errorCode: null })
    ).toMatchObject({ outcome: 'success', ip: '203.0.113.9' });
  });

  it('stores console sign-ins as sign-ins by the user', async () => {
    const user = { kind: 'user', id: digest(`${feed.source}:mallory`) };
    expect(
      await store('ConsoleLogin', {
        ...from,
        errorMessage: 'Failed authentication',
        responseElements: { ConsoleLogin: 'Failure' },
      })
    ).toMatchObject({
      action: 'sign_in_failed',
      outcome: 'failure',
      actor: user,
      target: user,
      ip: '203.0.113.9',
    });
    expect(
      await store('ConsoleLogin', { ...from, responseElements: { ConsoleLogin: 'Success' } })
    ).toMatchObject({ action: 'sign_in', outcome: 'success', target: user });
  });

  it.each([
    ['CreateAccessKey', 'key_created'],
    ['UpdateAccessKey', 'cloud_config_changed'],
    ['DeleteAccessKey', 'key_revoked'],
    ['SwitchRole', 'cloud_config_changed'],
    ['AttachRolePolicy', 'iam_policy_changed'],
    ['EnableMFADevice', 'mfa_changed'],
    ['RunInstances', 'cloud_config_changed'],
  ])('classifies %s as %s', async (name, action) => {
    expect(await store(name, from)).toMatchObject({ action, outcome: 'success' });
  });

  it('keeps no address for a call an AWS service made', async () => {
    expect(
      await store('CreateRole', { ...from, sourceIPAddress: 'cloudformation.amazonaws.com' })
    ).not.toHaveProperty('ip');
  });

  it('does not claim success for a record it cannot read', async () => {
    expect(await store('AttachUserPolicy', '{"errorCode":"Acce')).toMatchObject({
      action: 'iam_policy_changed',
      outcome: 'failure',
      detail: { record_unreadable: true },
    });
  });

  it('stores a row without the record as before', async () => {
    expect(await store('CreateAccessKey')).toEqual({
      source: feed.source,
      event_id: digest('aws:ct:event-CreateAccessKey'),
      at: '2026-12-10T11:40:00.000Z',
      action: 'key_created',
      outcome: 'success',
      actor: { kind: 'user', id: digest(`${feed.source}:mallory`) },
      target: { kind: 'aws::iam::user', id: digest('mallory') },
      detail: {
        event_name: 'CreateAccessKey',
        region: 'us-east-1',
        account: digest('123456789012').slice(0, 16),
      },
    });
  });

  it('never keeps the record or its error text', async () => {
    const event = await store('CreateAccessKey', {
      ...from,
      errorCode: 'AccessDenied',
      errorMessage: 'User arn:aws:iam::123456789012:user/mallory is not authorized',
    });
    expect(JSON.stringify(event)).not.toMatch(/not authorized|errorMessage|arn:aws/);
  });
});

describe('paging CloudTrail', () => {
  interface Entry {
    readonly id: string;
    readonly at: number;
    readonly read: boolean;
  }

  /** An even log of so many writes and reads a minute, newest first as CloudTrail answers. */
  function activity(start: number, end: number, writes: number, reads: number): Entry[] {
    const step = MINUTE / (writes + reads);
    return Array.from({ length: Math.floor((end - start) / step) }, (_, index) => ({
      id: `event-${index}`,
      at: Math.floor((start + index * step) / 1_000) * 1_000,
      read: index % (writes + reads) >= writes,
    })).reverse();
  }

  const serve = (log: readonly Entry[]) =>
    account((query) => {
      const only = query.LookupAttributes?.find(({ AttributeKey }) => AttributeKey === 'ReadOnly');
      const found = log.filter(
        (entry) =>
          entry.at >= query.StartTime * 1_000 &&
          entry.at <= query.EndTime * 1_000 &&
          (only === undefined || String(entry.read) === only.AttributeValue)
      );
      const offset = Number(query.NextToken ?? 0);
      const next = offset + query.MaxResults;
      return Response.json({
        Events: found.slice(offset, next).map((entry) => ({
          EventId: entry.id,
          EventName: entry.read ? 'DescribeInstances' : 'CreateAccessKey',
          EventTime: entry.at / 1_000,
          ReadOnly: String(entry.read),
        })),
        ...(found.length > next ? { NextToken: String(next) } : {}),
      });
    });

  it.each([
    ['a steady account', 5, 45, 24, 7],
    ['a busy account', 60, 0, 24, 7],
    ['a three hour outage', 10, 40, 24, 182],
  ])(
    'never moves the checkpoint past a write it did not read, for %s',
    async (_name, writes, reads, polls, behind) => {
      const first = NOW.getTime() - behind * MINUTE;
      const end = NOW.getTime() + polls * 5 * MINUTE;
      const log = activity(first - 15 * MINUTE, end, writes, reads);
      const stored = new Set<string>();
      let cursor = new Date(first);
      let at = NOW.getTime();
      for (let poll = 0; poll < polls; poll += 1) {
        const { events, through } = await collectAws(
          feed,
          new Date(at),
          cursor,
          cursor,
          serve(log),
          undefined,
          fakeClock().clock
        );
        for (const event of events) stored.add(event.event_id);
        expect(through.getTime()).toBeGreaterThan(cursor.getTime());
        cursor = through;
        // The worker polls again after a minute while a feed is more than ten minutes behind.
        at += at - through.getTime() > 10 * MINUTE ? MINUTE : 5 * MINUTE;
      }
      const missed = log.filter(
        (entry) =>
          !entry.read &&
          entry.at > first &&
          entry.at <= cursor.getTime() &&
          !stored.has(digest(`aws:ct:${entry.id}`))
      );
      expect(missed).toHaveLength(0);
    }
  );

  it('waits between pages, as AWS allows two lookups a second', async () => {
    const { clock, waits } = fakeClock();
    const log = activity(NOW.getTime() - 60 * MINUTE, NOW.getTime(), 3, 0);
    await collectAws(feed, NOW, null, NOW, serve(log), undefined, clock);
    expect(waits.length).toBeGreaterThan(1);
    expect(waits.every((ms) => ms >= 500)).toBe(true);
  });

  it('reports a minute with more writes than it can page through', async () => {
    const start = NOW.getTime() - 7 * MINUTE;
    const log = activity(start - 15 * MINUTE, NOW.getTime(), 2_000, 0);
    await expect(
      collectAws(feed, NOW, new Date(start), NOW, serve(log), undefined, fakeClock().clock)
    ).rejects.toMatchObject({ kind: 'window_full' });
  });

  it('keeps going after an empty page that has a token', async () => {
    const answers = [{ Events: [], NextToken: 'more' }, { Events: [row('CreateAccessKey', from)] }];
    const { events } = await collectAws(
      feed,
      NOW,
      null,
      NOW,
      account(() => Response.json(answers.shift())),
      undefined,
      fakeClock().clock
    );
    expect(events).toHaveLength(1);
  });

  it('treats the throttling AWS answers as a 400 as a rate limit', async () => {
    const refuse = (body: unknown) =>
      collectAws(
        feed,
        NOW,
        null,
        NOW,
        account(() => Response.json(body, { status: 400 })),
        undefined,
        fakeClock().clock
      );
    await expect(
      refuse({ __type: 'ThrottlingException', message: 'Rate exceeded' })
    ).rejects.toEqual(new ReadError('rate_limited', 900_000));
    await expect(refuse({ __type: 'InvalidTimeRangeException' })).rejects.toMatchObject({
      kind: 'http_error',
      status: 400,
    });
  });
});
