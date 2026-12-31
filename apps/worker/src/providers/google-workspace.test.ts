import { describe, expect, it } from 'vitest';
import { collectGoogleWorkspace } from './google-workspace.js';
import { digest, type RemoteFeed } from './settings.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const MINUTE = 60_000;
const minute = (n: number) => new Date(NOW.getTime() + n * MINUTE);
const feed: RemoteFeed = {
  provider: 'google_workspace',
  source: 'provider-google_workspace-0123456789abcdef',
  label: 'Acme Workspace',
  configured: true,
  resource: 'C0ACME',
  credential: 'synthetic-google-token-1234567890',
};

type App = 'login' | 'admin' | 'token' | 'drive';
interface Entry {
  app: App;
  id: string;
  at: Date;
  names: string[];
  status?: string;
}
const entry = (app: App, name: string, at: Date, id = `${app}-${name}`): Entry => ({
  app,
  id,
  at,
  names: [name],
});
const evenly = (app: App, name: string, from: Date, to: Date, perMinute: number) =>
  Array.from({ length: ((to.getTime() - from.getTime()) / MINUTE) * perMinute }, (_, i) =>
    entry(app, name, new Date(from.getTime() + Math.floor((i * MINUTE) / perMinute)), `${app}-${i}`)
  );

/** Answers like the Reports API: newest first, `maxResults` at a time, one event name at most. */
function domain(entries: readonly Entry[]) {
  const asked: URL[] = [];
  const fetcher: typeof fetch = (input) => {
    const url = new URL(input instanceof Request ? input.url : input);
    asked.push(url);
    const app = url.pathname.split('/').at(-1);
    const ask = (name: string) => url.searchParams.get(name);
    const found = entries
      .filter(
        (row) =>
          row.app === app &&
          row.at >= new Date(ask('startTime')!) &&
          row.at <= new Date(ask('endTime')!) &&
          (ask('eventName') === null || row.names.includes(ask('eventName')!))
      )
      .sort((a, b) => b.at.getTime() - a.at.getTime());
    const skip = Number(ask('pageToken') ?? 0);
    const next = skip + Number(ask('maxResults'));
    return Promise.resolve(
      Response.json({
        ...(next < found.length ? { nextPageToken: String(next) } : {}),
        items: found.slice(skip, next).map((row) => ({
          id: { time: row.at.toISOString(), uniqueQualifier: row.id, applicationName: row.app },
          actor: { profileId: `profile-${row.id}` },
          ipAddress: '203.0.113.9',
          events: row.names.map((name) => ({
            name,
            ...(row.status
              ? { parameters: [{ name: 'login_challenge_status', value: row.status }] }
              : {}),
          })),
        })),
      })
    );
  };
  return { asked, fetcher };
}

describe('Google Workspace event names', () => {
  // Names from https://developers.google.com/workspace/admin/reports/v1/appendix/activity
  it.each([
    // Changed: these were stored as successful sign-ins or as new keys.
    ['login', 'logout', 'sign_out success'],
    ['login', 'user_signed_out_due_to_suspicious_session_cookie', 'sign_out denied'],
    ['login', 'login_challenge', 'verification_requested success'],
    ['login', 'login_verification', 'verification_requested success'],
    ['login', 'account_disabled_hijacked', 'account_changed denied'],
    ['login', 'account_disabled_password_leak', 'account_changed denied'],
    ['login', 'risky_sensitive_action_blocked', 'account_changed denied'],
    ['login', 'risky_sensitive_action_allowed', 'account_changed success'],
    ['login', 'password_edit', 'password_changed success'],
    ['login', 'passkey_enrolled', 'mfa_changed success'],
    ['login', 'recovery_email_edit', 'account_changed success'],
    ['login', 'email_forwarding_out_of_domain', 'account_changed success'],
    ['login', 'a_name_added_later', 'provider_change success'],
    ['token', 'deny', 'key_created denied'],
    ['token', 'request', 'provider_change success'],
    ['token', 'activity', undefined],
    // Unchanged.
    ['login', 'login_success', 'sign_in success'],
    ['login', 'login_failure', 'sign_in_failed failure'],
    ['login', 'suspicious_login', 'sign_in_failed failure'],
    ['login', '2sv_disable', 'idp_mfa_bypassed failure'],
    ['login', '2sv_enroll', 'mfa_changed success'],
    ['login', 'gov_attack_warning', 'idp_mfa_bypassed failure'],
    ['token', 'authorize', 'key_created success'],
    ['token', 'revoke', 'key_revoked success'],
    ['admin', 'ASSIGN_ROLE', 'role_change success'],
    ['admin', 'CREATE_USER', 'admin_action success'],
    ['drive', 'change_user_access', 'share_created success'],
    ['drive', 'change_document_visibility', 'share_created success'],
    ['drive', 'change_document_access_scope', 'provider_change success'],
    ['drive', 'view', undefined],
  ] as const)('files %s %s as %s', async (app, name, expected) => {
    const { fetcher } = domain([entry(app, name, minute(-5))]);
    const { events } = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(events.map((event) => `${event.action} ${event.outcome}`)).toEqual(
      expected ? [expected] : []
    );
  });

  it('records a challenge that was not passed as a failure', async () => {
    const { fetcher } = domain([
      { ...entry('login', 'login_challenge', minute(-5)), status: 'Challenge Failed.' },
    ]);
    const { events } = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(events).toMatchObject([{ action: 'verification_requested', outcome: 'failure' }]);
  });
});

describe('Google Workspace log reads', () => {
  it.each([
    ['12 sign-ins a minute', 12, 7, 24],
    ['300 sign-ins a minute', 300, 7, 12],
    ['a three hour outage at 60 a minute', 60, 182, 12],
  ])(
    'never moves the checkpoint past a record it did not read, at %s',
    async (_name, rate, minutesBehind, polls) => {
      const first = minute(-minutesBehind);
      const log = [
        ...evenly('login', 'login_success', first, minute(polls * 5), rate),
        ...evenly('admin', 'CREATE_USER', first, minute(polls * 5), rate / 4),
      ];
      const { fetcher } = domain(log);
      const read = new Set<string>();
      let cursor = first;
      let at = NOW;
      for (let poll = 0; poll < polls; poll += 1) {
        const { events, through } = await collectGoogleWorkspace(feed, at, cursor, first, fetcher);
        // Postgres takes 65,535 values in one statement: about 3,400 events.
        expect(events.length).toBeLessThanOrEqual(3_000);
        for (const event of events) read.add(event.event_id);
        expect(through.getTime()).toBeGreaterThan(cursor.getTime());
        cursor = through;
        at = new Date(at.getTime() + (at.getTime() - cursor.getTime() > 600_000 ? 1 : 5) * MINUTE);
      }
      const missing = log.filter(
        (row) =>
          row.at > first &&
          row.at.getTime() < cursor.getTime() - 10 * MINUTE &&
          !read.has(digest(`gws:${row.app}:${row.id}:0`))
      );
      expect(missing).toHaveLength(0);
    }
  );

  it('finds a share behind 60 document views', async () => {
    const { fetcher } = domain([
      entry('drive', 'change_user_access', minute(-6)),
      ...evenly('drive', 'view', minute(-5), minute(-3), 30),
    ]);
    const { events } = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(events.map((event) => event.action)).toEqual(['share_created']);
  });

  it('keeps every change of one Drive activity', async () => {
    const { fetcher } = domain([
      {
        ...entry('drive', 'edit', minute(-5)),
        names: ['edit', 'change_user_access', 'change_user_access', 'change_document_visibility'],
      },
    ]);
    const { events } = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(new Set(events.map((event) => event.event_id)).size).toBe(3);
  });

  it('finds an app grant that Google published two hours late', async () => {
    const { fetcher } = domain([entry('token', 'authorize', minute(-127))]);
    const { events } = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-600), fetcher);
    expect(events.map((event) => event.action)).toEqual(['key_created']);
  });

  it('gives up the overlap of a full log only, and keeps the checkpoint moving', async () => {
    const { fetcher } = domain([
      ...evenly('login', 'login_success', minute(-17), minute(-7), 200),
      ...evenly('login', 'logout', minute(-7), minute(-2), 100),
      entry('token', 'authorize', minute(-127)),
    ]);
    const result = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-600), fetcher);
    expect(result.events.filter((event) => event.action === 'sign_out')).toHaveLength(500);
    expect(result.events.filter((event) => event.action === 'key_created')).toHaveLength(1);
  });

  it('gives up the three hours of app grants before the ten minutes of the other logs', async () => {
    const { fetcher } = domain([
      ...evenly('token', 'authorize', minute(-187), minute(-7), 10),
      ...evenly('token', 'revoke', minute(-187), minute(-7), 10),
      entry('login', 'login_failure', minute(-9)),
    ]);
    const { events, through } = await collectGoogleWorkspace(
      feed,
      NOW,
      minute(-7),
      minute(-600),
      fetcher
    );
    expect(events.map((event) => event.action)).toContain('sign_in_failed');
    expect(through).toEqual(minute(-2));
  });

  it('fails closed when one minute holds more than a poll can read', async () => {
    const { asked, fetcher } = domain(
      evenly('login', 'login_failure', minute(-7), minute(-2), 2_100)
    );
    await expect(
      collectGoogleWorkspace(feed, NOW, minute(-7), minute(-60), fetcher)
    ).rejects.toMatchObject({ kind: 'window_full' });
    expect(asked.length).toBeLessThanOrEqual(144);
  });
});
