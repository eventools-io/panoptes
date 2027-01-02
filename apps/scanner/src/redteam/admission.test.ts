import { createHash, randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { redteamRecords, type RedteamRequester } from '@panoptes/core';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import { ADMISSION_REFUSALS, createAdmissionGate, requesterActive } from './admission.js';

const ORIGIN = 'http://127.0.0.1:9';

async function seed(owner: Sql, origin = ORIGIN) {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic admission', 'Example', 'gray_box', 'Northwind Ledger range') returning id`;
  const [raw] = await owner`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, rate_limit, write_acknowledged,
       execution_mode, auto_advance)
    values
      (${engagement!.id}, 'Admission workflow', 'internal', 'local', ${origin}, 100, true,
       'offensive', false) returning *`;
  const workflow = redteamRecords.redteam_workflows.row.parse(raw);
  for (const pattern of [`${origin}/*`, origin])
    await owner`insert into redteam_scope_rules (workflow_id, pattern, exclude)
      values (${workflow.id}, ${pattern}, false)`;
  return workflow;
}

async function account(owner: Sql, role: 'admin' | 'member' = 'admin'): Promise<string> {
  const [row] = await owner<{ id: string }[]>`
    insert into accounts (email, display_name, role)
    values (${`${randomUUID()}@example.com`}, 'Synthetic operator', ${role}) returning id`;
  return row!.id;
}

async function token(
  owner: Sql,
  accountId: string,
  options: { scopes?: string[]; expires?: string } = {}
): Promise<string> {
  const secret = randomUUID();
  const [row] = await owner<{ id: string }[]>`
    insert into api_tokens (name, owner_account_id, prefix, token_hash, scopes, expires_at)
    values ('synthetic agent', ${accountId}, ${secret.slice(0, 8)},
      ${createHash('sha256').update(secret).digest('hex')}, ${options.scopes ?? ['run']},
      now() + ${options.expires ?? '1 hour'}::interval)
    returning id`;
  return row!.id;
}

function gateFor(
  scanner: Sql,
  workflow: Awaited<ReturnType<typeof seed>>,
  requester: RedteamRequester,
  includeMutating = true
) {
  return createAdmissionGate({
    db: scanner,
    workflow,
    origins: new Set([ORIGIN]),
    principal: null,
    requester,
    includeMutating,
    maxRequests: 100,
    signal: new AbortController().signal,
    resolve: () => Promise.resolve([{ address: '127.0.0.1', family: 4 }]),
    now: () => new Date(),
    sleep: () => Promise.resolve(),
  });
}

describe('red-team admission gate', () => {
  it('asks the database whether a requester may still run active tests, and learns nothing else', () =>
    withScannerTestDb(async (scanner, owner) => {
      const admin = await account(owner);
      const member = await account(owner, 'member');
      const valid = await token(owner, admin);
      const narrow = await token(owner, admin, { scopes: ['read', 'triage'] });
      const expired = await token(owner, admin, { expires: '-1 minute' });
      const foreign = await token(owner, member);
      const cases: [RedteamRequester, boolean][] = [
        [{ account_id: admin }, true],
        [{ account_id: admin, token_id: valid }, true],
        [{ account_id: member }, false],
        [{ account_id: randomUUID() }, false],
        [{ account_id: admin, token_id: narrow }, false],
        [{ account_id: admin, token_id: expired }, false],
        // A token counts only for the account that owns it.
        [{ account_id: admin, token_id: foreign }, false],
        [{ account_id: admin, token_id: randomUUID() }, false],
      ];
      for (const [requester, expected] of cases)
        expect(await requesterActive(scanner, requester), JSON.stringify(requester)).toBe(expected);
      await owner`update api_tokens set revoked_at = now() where id = ${valid}`;
      expect(await requesterActive(scanner, { account_id: admin, token_id: valid })).toBe(false);
      await owner`update accounts set disabled_at = now() where id = ${admin}`;
      expect(await requesterActive(scanner, { account_id: admin })).toBe(false);
      // The scanner role still reads neither table.
      await expect(scanner`select id from accounts limit 1`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(scanner`select id from api_tokens limit 1`).rejects.toMatchObject({
        code: '42501',
      });
    }));

  it('refuses the next request once the requester is demoted or the token is revoked', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflow = await seed(owner);
      const admin = await account(owner);
      const agent = await token(owner, admin);
      const url = new URL(`${ORIGIN}/ledger?year=2026`);
      const byToken = gateFor(scanner, workflow, { account_id: admin, token_id: agent });
      const byPerson = gateFor(scanner, workflow, { account_id: admin });
      expect(await byToken.admit({ url, method: 'GET' })).toMatchObject({ allow: true });
      await owner`update api_tokens set revoked_at = now() where id = ${agent}`;
      expect(await byToken.admit({ url, method: 'GET' })).toEqual({
        allow: false,
        reason: ADMISSION_REFUSALS.requester,
      });
      // The refused request used none of the budget.
      expect(byToken.used()).toBe(1);
      // The person is still an administrator; only the token was revoked.
      expect(await byPerson.admit({ url, method: 'GET' })).toMatchObject({ allow: true });
      await owner`update accounts set role = 'member' where id = ${admin}`;
      expect(await byPerson.admit({ url, method: 'GET' })).toEqual({
        allow: false,
        reason: ADMISSION_REFUSALS.requester,
      });
      // Consent is judged before the requester, and an unknown requester is never allowed.
      const stranger = gateFor(scanner, workflow, { account_id: randomUUID() });
      expect(await stranger.admit({ url, method: 'GET' })).toEqual({
        allow: false,
        reason: ADMISSION_REFUSALS.requester,
      });
      await owner`update redteam_workflows set write_acknowledged = false where id = ${workflow.id}`;
      expect(await stranger.admit({ url, method: 'GET' })).toEqual({
        allow: false,
        reason: ADMISSION_REFUSALS.consent,
      });
    }));

  it('does not admit a request whose query or body names a method override', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflow = await seed(owner);
      const gate = gateFor(scanner, workflow, { account_id: await account(owner) });
      const url = new URL(`${ORIGIN}/ledger`);
      for (const body of ['_method=DELETE', 'note=a&.method=PUT', '{"X-HTTP-Method":"DELETE"}'])
        expect(await gate.admit({ url, method: 'POST', body }), body).toEqual({
          allow: false,
          reason: ADMISSION_REFUSALS.override,
        });
      for (const query of ['?_method=DELETE', '?a=1&%2Emethod=PUT', '?x-method-override=PUT'])
        expect(
          await gate.admit({ url: new URL(`${ORIGIN}/ledger${query}`), method: 'GET' }),
          query
        ).toEqual({ allow: false, reason: ADMISSION_REFUSALS.override });
      expect(gate.used()).toBe(0);
      // A query parameter that is simply called "method" tunnels the method in some
      // frameworks. On a read it is ordinary; on a write it is not sent.
      const tunnelled = new URL(`${ORIGIN}/ledger?a=1&Method=DELETE`);
      for (const method of ['POST', 'PUT', 'PATCH'])
        expect(await gate.admit({ url: tunnelled, method }), method).toEqual({
          allow: false,
          reason: ADMISSION_REFUSALS.override,
        });
      expect(await gate.admit({ url: tunnelled, method: 'GET' })).toMatchObject({ allow: true });
      expect(
        await gate.admit({
          url: new URL(`${ORIGIN}/ledger?x-tunneled-method=DELETE`),
          method: 'GET',
        })
      ).toEqual({ allow: false, reason: ADMISSION_REFUSALS.override });
      expect(gate.used()).toBe(1);
      for (const body of ['payment_method=card', '{"jsonrpc":"2.0","method":"ledger.list"}'])
        expect(await gate.admit({ url, method: 'POST', body }), body).toMatchObject({
          allow: true,
        });
      expect(gate.used()).toBe(3);
    }));

  it('does not let a request outrun a rule that changes while it waits', () =>
    withScannerTestDb(async (scanner, owner) => {
      // A host name, so that the gate looks it up. The lookup runs between the first reading
      // of the rules and the last one: a change made there is made while the request waited.
      const named = 'http://app.example.test';
      const url = new URL(`${named}/ledger?q=1`);
      const gateThat = (
        workflow: Awaited<ReturnType<typeof seed>>,
        requester: RedteamRequester,
        during: () => Promise<unknown>
      ) =>
        createAdmissionGate({
          db: scanner,
          workflow,
          origins: new Set([named]),
          principal: null,
          requester,
          includeMutating: true,
          maxRequests: 100,
          signal: new AbortController().signal,
          resolve: async () => {
            await during();
            return [{ address: '93.184.216.34', family: 4 }];
          },
          now: () => new Date(),
          sleep: () => Promise.resolve(),
        });
      const requester = { account_id: await account(owner) };
      // A class forbidden during the wait is refused, although the first reading allowed it.
      const first = await seed(owner, named);
      const classGate = gateThat(
        first,
        requester,
        () => owner`update redteam_workflows set forbidden_classes = array['sqli']
          where id = ${first.id}`
      );
      expect(await classGate.admit({ url, method: 'GET', checkClass: 'sqli' })).toEqual({
        allow: false,
        reason: ADMISSION_REFUSALS.forbiddenClass,
      });
      expect(classGate.used()).toBe(0);
      // A list of the same length that forbids something new: the stored list named PUT twice
      // and now names PUT and POST. The POST that was allowed before the wait is not sent.
      const second = await seed(owner, named);
      await owner`update redteam_workflows set forbidden_methods = array['PUT', 'PUT']
        where id = ${second.id}`;
      const [raw] = await owner`select * from redteam_workflows where id = ${second.id}`;
      const methodGate = gateThat(
        redteamRecords.redteam_workflows.row.parse(raw),
        requester,
        () => owner`update redteam_workflows set forbidden_methods = array['PUT', 'POST']
          where id = ${second.id}`
      );
      expect(await methodGate.admit({ url, method: 'POST' })).toEqual({
        allow: false,
        reason: ADMISSION_REFUSALS.policy,
      });
      expect(methodGate.used()).toBe(0);
    }));

  it('judges each request by the rules as they are now, also for its check class', () =>
    withScannerTestDb(async (scanner, owner) => {
      const workflow = await seed(owner);
      const gate = gateFor(scanner, workflow, { account_id: await account(owner) });
      const url = new URL(`${ORIGIN}/ledger?q=1`);
      expect(await gate.admit({ url, method: 'GET', checkClass: 'sqli' })).toMatchObject({
        allow: true,
      });
      // The class is forbidden while its check runs: its next request is refused, and a
      // request of another class, or of none, still passes.
      await owner`update redteam_workflows set forbidden_classes = array['sqli']
        where id = ${workflow.id}`;
      expect(await gate.admit({ url, method: 'GET', checkClass: 'sqli' })).toEqual({
        allow: false,
        reason: ADMISSION_REFUSALS.forbiddenClass,
      });
      expect(await gate.admit({ url, method: 'GET', checkClass: 'xss' })).toMatchObject({
        allow: true,
      });
      expect(await gate.admit({ url, method: 'GET' })).toMatchObject({ allow: true });
      // A method that is forbidden now is refused, also when the stored list names it twice.
      await owner`update redteam_workflows set forbidden_methods = array['PUT', 'PUT']
        where id = ${workflow.id}`;
      expect(await gate.admit({ url, method: 'PUT' })).toEqual({
        allow: false,
        reason: ADMISSION_REFUSALS.forbidden,
      });
      expect(await gate.admit({ url, method: 'POST' })).toMatchObject({ allow: true });
      expect(gate.used()).toBe(4);
    }));
});
