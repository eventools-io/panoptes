import { createHash, randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { redteamRecords, type RedteamRequester } from '@panoptes/core';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import { ADMISSION_REFUSALS, createAdmissionGate, requesterActive } from './admission.js';

const ORIGIN = 'http://127.0.0.1:9';

async function seed(owner: Sql) {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic admission', 'Example', 'gray_box', 'Northwind Ledger range') returning id`;
  const [raw] = await owner`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, rate_limit, write_acknowledged,
       execution_mode, auto_advance)
    values
      (${engagement!.id}, 'Admission workflow', 'internal', 'local', ${ORIGIN}, 100, true,
       'offensive', false) returning *`;
  const workflow = redteamRecords.redteam_workflows.row.parse(raw);
  for (const pattern of [`${ORIGIN}/*`, ORIGIN])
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
});
