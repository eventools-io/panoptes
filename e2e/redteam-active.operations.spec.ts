// Active testing on an authorized red-team workflow: the three queue dialogs, the review of
// candidates and the newest run summaries, at the desktop, tablet and phone sizes of the
// operations config. No scanner runs here: a queued job is read from `scan_jobs`, and candidates,
// discovered surfaces and run summaries are seeded as the scanner would store them.

import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import type { Locator, Page, Route } from '@playwright/test';
import type { Sql } from '@panoptes/db';
import { expect, test } from './desk.js';

test.use({ actionTimeout: 15_000 });

// A principal authorization is sealed with the host key, which the API reads from this file.
const keyDirectory = mkdtempSync(path.join(tmpdir(), 'panoptes-redteam-active-ui-'));
const keyFile = path.join(keyDirectory, 'host.key');
writeFileSync(keyFile, randomBytes(32), { mode: 0o400 });
const previousKey = process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE;
process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE = keyFile;
test.afterAll(() => {
  if (previousKey === undefined) delete process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE;
  else process.env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE = previousKey;
  rmSync(keyDirectory, { recursive: true, force: true });
});

const ACTIVE_LAUNCH = 'Run active checks';
const CRAWL_LAUNCH = 'Crawl for endpoints';
const TEMPLATES_LAUNCH = 'Run template checks';
const UNACKNOWLEDGED = 'Acknowledge this run before you queue it.';

const button = (root: Page | Locator, name: string) =>
  root.getByRole('button', { name, exact: true });
const capability = (name: string) => '**/api/v1/capabilities/' + name;
const unavailable = (route: Route) =>
  route.fulfill({
    status: 503,
    contentType: 'application/json',
    body: JSON.stringify({ error: { code: 'internal', message: 'Synthetic unavailable' } }),
  });
const activePanel = (page: Page) =>
  page.getByRole('region', { name: 'Active testing', exact: true });

async function operation(page: Page, origin: string, name: string, data: object) {
  const response = await page.request.post(origin + '/api/v1/capabilities/' + name, {
    headers: { origin },
    data,
  });
  expect(response.status(), name).toBe(200);
  return (await response.json()) as { result: { id: string } };
}

interface Seeded {
  workflowId: string;
  surfaceId: string;
  principalId: string;
  checks: { id: string; check_class: string }[];
}

async function seedWorkflow(
  page: Page,
  desk: { owner: Sql; origin: string },
  options: { name: string; execution_mode: string; write_acknowledged: boolean }
): Promise<Seeded> {
  const [engagement] = await desk.owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Northwind Ledger API review', 'Acme Cloud', 'gray_box', 'example.test API')
    returning id`;
  const created = await operation(page, desk.origin, 'redteam.workflow_create', {
    engagement_id: engagement!.id,
    name: options.name,
    base_url: 'https://example.test',
    scopes: [{ pattern: 'example.test' }],
    principals: [
      {
        name: 'user-a',
        role: 'user',
        tenant: 'tenant-a',
        authorization: 'Bearer synthetic-principal-a',
      },
      { name: 'user-b', role: 'user', tenant: 'tenant-b' },
    ],
    execution_mode: options.execution_mode,
    write_acknowledged: options.write_acknowledged,
  });
  const workflowId = created.result.id;
  await operation(page, desk.origin, 'redteam.surface_create', {
    workflow_id: workflowId,
    surface: {
      kind: 'route',
      location: '/api/ledger',
      method: 'GET',
      reach: 'user',
      params: [{ name: 'account', in: 'query' }],
    },
  });
  const [surface] = await desk.owner<{ id: string }[]>`
    select id from redteam_surfaces where workflow_id = ${workflowId}`;
  const [principal] = await desk.owner<{ id: string }[]>`
    select id from redteam_principals where workflow_id = ${workflowId} and name = 'user-a'`;
  const checks = await desk.owner<{ id: string; check_class: string }[]>`
    select id, check_class from redteam_checks where workflow_id = ${workflowId}
    order by risk_score desc, id`;
  expect(checks.length).toBeGreaterThanOrEqual(2);
  return { workflowId, surfaceId: surface!.id, principalId: principal!.id, checks: [...checks] };
}

/** Stores a candidate as a run does: pending, unfiled, and holding its check for review. */
async function seedCandidate(
  owner: Sql,
  seeded: Seeded,
  candidate: { title: string; check: string | null; reproduction?: string }
): Promise<string> {
  const check =
    candidate.check === null
      ? null
      : seeded.checks.find((item) => item.check_class === candidate.check)!;
  if (candidate.check !== null) expect(check, candidate.check).toBeDefined();
  const [row] = await owner<{ id: string }[]>`
    insert into redteam_findings
      (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
       remediation, review_status)
    values
      (${seeded.workflowId}, ${check?.id ?? null}, ${check === null ? null : seeded.surfaceId},
       ${candidate.title}, 'high', ${check === null ? 'likely' : 'confirmed'},
       ${candidate.reproduction ?? 'Request /api/ledger with the synthetic account parameter.'},
       'A synthetic tenant can read another synthetic ledger.',
       'Bind the synthetic account parameter before the query.', 'pending')
    returning id`;
  if (check !== null)
    await owner`
      update redteam_checks set review_status = 'pending',
        note = ${'Active check candidate pending human review: ' + candidate.title + '.'}
      where id = ${check.id}`;
  return row!.id;
}

async function openPanel(page: Page, origin: string): Promise<void> {
  await page.goto(origin + '/pentests');
  await button(page, 'Red team').click();
  await expect(page.getByRole('heading', { level: 1, name: 'Internal red team' })).toBeVisible();
  await expect(activePanel(page)).toBeVisible();
}

/** Checks the state on screen against WCAG 2.2 AA and the page width, then records it. */
async function accessible(page: Page, state: string): Promise<void> {
  await page.evaluate(async () => {
    await document.fonts.ready;
    await Promise.all(
      document.getAnimations().map((animation) => animation.finished.catch(() => {}))
    );
  });
  expect(
    (
      await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
        .analyze()
    ).violations
  ).toEqual([]);
  await expect
    .poll(() => page.evaluate(() => document.documentElement.scrollWidth - innerWidth))
    .toBeLessThanOrEqual(1);
  // An open dialog sits in the viewport, so the whole page is recorded only without one.
  await page.screenshot({
    path: test.info().outputPath(state + '.png'),
    fullPage: (await page.locator('dialog[open]').count()) === 0,
  });
}

async function jobs(owner: Sql, kind: string) {
  const rows = await owner<{ state: string; payload: unknown }[]>`
    select state, payload from scan_jobs where kind = ${kind} order by created_at, id`;
  return [...rows];
}

async function candidateState(owner: Sql, id: string) {
  const [row] = await owner<{ review_status: string; finding_id: string | null }[]>`
    select review_status, finding_id from redteam_findings where id = ${id}`;
  return { ...row };
}

/** Findings that a red-team acceptance filed into the pentest lifecycle. */
async function filedFindings(owner: Sql): Promise<number> {
  const [row] = await owner<{ count: number }[]>`
    select count(*)::int as count from findings where source = 'pentest'`;
  return row!.count;
}

/** Opens a launch dialog from the keyboard alone. */
async function openByKeyboard(page: Page, launch: string): Promise<Locator> {
  const trigger = button(activePanel(page), launch);
  await trigger.focus();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog', { name: launch });
  await expect(dialog).toBeVisible();
  return dialog;
}

/** Tab reaches every control of an open dialog. */
async function reachesEveryControl(page: Page, dialog: Locator): Promise<void> {
  const controls = dialog.locator('input,select,textarea,button');
  const count = await controls.count();
  const reached = new Set<number>();
  for (let step = 0; step < count + 1; step++) {
    reached.add(
      await controls.evaluateAll((elements) =>
        elements.indexOf(document.activeElement as HTMLElement)
      )
    );
    await page.keyboard.press('Tab');
  }
  expect([...reached].filter((index) => index >= 0)).toHaveLength(count);
}

/** Escape and Cancel both close a dialog, queue nothing, and return focus to its launch button. */
async function dismisses(page: Page, launch: string): Promise<void> {
  const trigger = button(activePanel(page), launch);
  let dialog = await openByKeyboard(page, launch);
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();
  dialog = await openByKeyboard(page, launch);
  await button(dialog, 'Cancel').press('Enter');
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();
}

async function submitWhileBusy(
  page: Page,
  name: string,
  dialog: Locator,
  submit: string
): Promise<void> {
  const release = Promise.withResolvers<void>();
  let waiting = false;
  await page.route(
    capability(name),
    async (route) => {
      waiting = true;
      await release.promise;
      await route.continue();
    },
    { times: 1 }
  );
  try {
    await button(dialog, submit).press('Enter');
    await expect.poll(() => waiting).toBe(true);
    await expect(button(dialog, 'Cancel')).toBeDisabled();
    for (const control of await dialog.locator('input,select,textarea').all())
      await expect(control).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeVisible();
  } finally {
    release.resolve();
  }
  await expect(dialog).toBeHidden();
}

test('active testing is explained and unavailable until a workflow is offensive and acknowledged', async ({
  page,
  desk,
}) => {
  test.setTimeout(120_000);
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  const seeded = await seedWorkflow(page, desk, {
    name: 'Northwind Ledger hybrid review',
    execution_mode: 'hybrid',
    write_acknowledged: false,
  });
  await openPanel(page, desk.origin);
  const panel = activePanel(page);
  await expect(
    panel.getByText('cannot be queued on this workflow yet', { exact: false })
  ).toBeVisible();
  await expect(
    panel.getByText('This workflow uses the hybrid execution mode.', { exact: false })
  ).toBeVisible();
  await expect(
    panel.getByText('Active testing is not acknowledged on this workflow.', { exact: false })
  ).toBeVisible();
  for (const launch of [ACTIVE_LAUNCH, CRAWL_LAUNCH, TEMPLATES_LAUNCH])
    await expect(button(page, launch)).toHaveCount(0);
  // A read that succeeded and found nothing says so. It does not say that a run passed.
  await expect(panel.getByText('No candidate waits for review.', { exact: true })).toBeVisible();
  await expect(panel.getByText('No run summary recorded.', { exact: true })).toHaveCount(3);
  await accessible(page, 'unavailable');

  // Recording the acknowledgement leaves exactly the one precondition that is still missing.
  await button(page, 'Acknowledge active testing').click();
  await expect(
    panel.getByText('Active testing is not acknowledged on this workflow.', { exact: false })
  ).toHaveCount(0);
  await expect(
    panel.getByText('This workflow uses the hybrid execution mode.', { exact: false })
  ).toBeVisible();
  await expect(button(page, ACTIVE_LAUNCH)).toHaveCount(0);

  // The server refuses the same run, so the explanation is not the only guard.
  const refused = await page.request.post(
    desk.origin + '/api/v1/capabilities/redteam.active_queue',
    {
      headers: { origin: desk.origin },
      data: { workflow_id: seeded.workflowId, acknowledged: true },
    }
  );
  expect(refused.status()).toBe(400);
  expect(await jobs(desk.owner, 'redteam.active')).toEqual([]);

  // With every precondition met the three runs are offered after a fresh read.
  await desk.owner`update redteam_workflows set execution_mode = 'offensive' where id = ${seeded.workflowId}`;
  await button(page, 'Refresh').click();
  for (const launch of [ACTIVE_LAUNCH, CRAWL_LAUNCH, TEMPLATES_LAUNCH])
    await expect(button(panel, launch)).toBeVisible();
  await expect(
    panel.getByText('cannot be queued on this workflow yet', { exact: false })
  ).toHaveCount(0);
  await accessible(page, 'available');
  expect(errors).toEqual([]);
});

test('an administrator validates and queues active checks, a crawl and template checks by keyboard', async ({
  page,
  desk,
}) => {
  test.setTimeout(300_000);
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  const seeded = await seedWorkflow(page, desk, {
    name: 'Northwind Ledger offensive review',
    execution_mode: 'offensive',
    write_acknowledged: true,
  });
  await openPanel(page, desk.origin);
  const panel = activePanel(page);
  for (const launch of [ACTIVE_LAUNCH, CRAWL_LAUNCH, TEMPLATES_LAUNCH])
    await expect(button(panel, launch)).toBeVisible();
  await accessible(page, 'launch');

  // Native active checks.
  await dismisses(page, ACTIVE_LAUNCH);
  let dialog = await openByKeyboard(page, ACTIVE_LAUNCH);
  await reachesEveryControl(page, dialog);
  const activeAcknowledge = dialog.getByLabel(
    'I authorize these active checks within the workflow scope.'
  );
  await expect(activeAcknowledge).not.toBeChecked();
  await expect(dialog.getByText('DELETE is never sent.', { exact: true })).toBeVisible();
  await expect(
    dialog.getByText('Write methods (POST, PUT, PATCH) are off for this run.', { exact: false })
  ).toBeVisible();
  await expect(dialog.getByText('Results wait for review', { exact: false })).toBeVisible();
  await expect(
    dialog.getByText('Request budget: at most 400 requests (10 to 2000 allowed).', {
      exact: false,
    })
  ).toBeVisible();
  // Only a principal with a sealed authorization can be selected, and only over HTTPS.
  const activePrincipal = dialog.getByLabel('Principal (optional)');
  await expect(activePrincipal.getByRole('option')).toHaveText([
    'No principal: requests carry no authorization',
    'user-a - user / tenant-a',
  ]);
  await expect(
    dialog.getByText('Principals are used only over HTTPS', { exact: false })
  ).toBeVisible();

  await button(dialog, 'Queue active checks').press('Enter');
  await expect(dialog.getByText(UNACKNOWLEDGED, { exact: true })).toBeVisible();
  await expect(activeAcknowledge).toBeFocused();
  await expect(activeAcknowledge).toHaveAttribute('aria-invalid', 'true');
  const activeBudget = dialog.getByLabel('Request budget (10-2000)');
  for (const outside of ['9', '2001', '2.5', '']) {
    await activeBudget.fill(outside);
    await activeBudget.press('Enter');
    await expect(
      dialog.getByText('Enter a whole number from 10 to 2000.', { exact: true })
    ).toBeVisible();
    await expect(activeBudget).toBeFocused();
    await expect(activeBudget).toHaveAttribute('aria-invalid', 'true');
  }
  const classes = dialog.getByRole('group', { name: 'Check classes' });
  for (const box of await classes.getByRole('checkbox').all()) await box.uncheck();
  await activeBudget.press('Enter');
  await expect(dialog.getByText('Select at least one check class.', { exact: true })).toBeVisible();
  await accessible(page, 'active-checks-dialog');
  expect(await jobs(desk.owner, 'redteam.active')).toEqual([]);

  await classes.getByLabel('SQL injection (sqli)').check();
  await classes.getByLabel('Reflected cross-site scripting (xss)').check();
  await dialog
    .getByRole('group', { name: 'Surfaces (optional)' })
    .getByLabel('GET /api/ledger')
    .check();
  await expect(dialog.getByText('Selected: 1 of 1 listed.', { exact: true })).toBeVisible();
  await dialog.getByLabel('Coverage', { exact: true }).selectOption('ledger');
  await dialog.getByLabel('Send write methods (POST, PUT, PATCH)').check();
  await dialog.getByLabel('Recheck decided checks').check();
  await dialog.getByLabel('Store discovered endpoints').uncheck();
  await activeBudget.fill('25');
  await activePrincipal.selectOption({ label: 'user-a - user / tenant-a' });
  await expect(
    dialog.getByText('Write methods (POST, PUT, PATCH) are on for this run.', { exact: true })
  ).toBeVisible();
  await expect(
    dialog.getByText('Request budget: at most 25 requests (10 to 2000 allowed).', { exact: false })
  ).toBeVisible();
  await activeAcknowledge.focus();
  await page.keyboard.press('Space');
  await expect(activeAcknowledge).toBeChecked();
  await button(dialog, 'Queue active checks').press('Enter');
  await expect(dialog).toBeHidden();
  const activeQueued = panel
    .getByRole('status')
    .filter({ hasText: 'Active checks: the run is queued.' });
  await expect(activeQueued).toContainText(
    'A queued job is not executed work and has no results yet.'
  );
  await expect(button(panel, ACTIVE_LAUNCH)).toBeFocused();
  expect(await jobs(desk.owner, 'redteam.active')).toEqual([
    {
      state: 'queued',
      payload: {
        workflow_id: seeded.workflowId,
        acknowledged: true,
        surface_ids: [seeded.surfaceId],
        check_classes: ['sqli', 'xss'],
        principal_id: seeded.principalId,
        coverage: 'ledger',
        include_mutating: true,
        recheck: true,
        discover: false,
        max_requests: 25,
      },
    },
  ]);
  // Nothing ran: the queue answer is not a run summary and not a candidate.
  await expect(panel.getByText('No run summary recorded.', { exact: true })).toHaveCount(3);
  await expect(panel.getByText('No candidate waits for review.', { exact: true })).toBeVisible();

  // A second request while one waits queues nothing and says so. Each opening starts clear.
  dialog = await openByKeyboard(page, ACTIVE_LAUNCH);
  await expect(activeAcknowledge).not.toBeChecked();
  await expect(activeBudget).toHaveValue('400');
  await activeAcknowledge.check();
  await button(dialog, 'Queue active checks').press('Enter');
  await expect(dialog).toBeHidden();
  await expect(
    panel.getByRole('status').filter({
      hasText: 'Active checks: a run is already queued or in progress for this workflow.',
    })
  ).toContainText('No second run was queued.');
  expect(await jobs(desk.owner, 'redteam.active')).toHaveLength(1);

  // Crawl with the bundled katana crawler.
  await dismisses(page, CRAWL_LAUNCH);
  dialog = await openByKeyboard(page, CRAWL_LAUNCH);
  await reachesEveryControl(page, dialog);
  await expect(
    dialog.getByText('The crawler reads pages. It does not submit forms.', { exact: true })
  ).toBeVisible();
  await expect(
    dialog.getByText('DELETE is never sent. A crawl sends no write method (POST, PUT, PATCH).', {
      exact: true,
    })
  ).toBeVisible();
  await expect(dialog.getByText('Results wait for review', { exact: false })).toBeVisible();
  await expect(dialog.getByLabel('Principal (optional)').getByRole('option')).toHaveCount(2);
  const crawlAcknowledge = dialog.getByLabel('I authorize this crawl within the workflow scope.');
  await button(dialog, 'Queue crawl').press('Enter');
  await expect(dialog.getByText(UNACKNOWLEDGED, { exact: true })).toBeVisible();
  await expect(crawlAcknowledge).toBeFocused();
  const depth = dialog.getByLabel('Crawl depth (1-5)');
  const crawlBudget = dialog.getByLabel('Request budget (10-5000)');
  await expect(depth).toHaveValue('3');
  await expect(crawlBudget).toHaveValue('1000');
  await depth.fill('6');
  await crawlBudget.fill('5001');
  await crawlBudget.press('Enter');
  await expect(
    dialog.getByText('Enter a whole number from 1 to 5.', { exact: true })
  ).toBeVisible();
  await expect(
    dialog.getByText('Enter a whole number from 10 to 5000.', { exact: true })
  ).toBeVisible();
  await expect(depth).toBeFocused();
  await depth.fill('0');
  await depth.press('Enter');
  await expect(depth).toHaveAttribute('aria-invalid', 'true');
  await accessible(page, 'crawl-dialog');
  expect(await jobs(desk.owner, 'redteam.crawl')).toEqual([]);
  await depth.fill('2');
  await crawlBudget.fill('50');
  await crawlAcknowledge.focus();
  await page.keyboard.press('Space');
  await submitWhileBusy(page, 'redteam.crawl_queue', dialog, 'Queue crawl');
  await expect(
    panel.getByRole('status').filter({ hasText: 'Crawl: the run is queued.' })
  ).toBeVisible();
  await expect(button(panel, CRAWL_LAUNCH)).toBeFocused();
  expect(await jobs(desk.owner, 'redteam.crawl')).toEqual([
    {
      state: 'queued',
      payload: { workflow_id: seeded.workflowId, acknowledged: true, depth: 2, max_requests: 50 },
    },
  ]);

  // Template checks with bundled nuclei templates.
  await dismisses(page, TEMPLATES_LAUNCH);
  dialog = await openByKeyboard(page, TEMPLATES_LAUNCH);
  await reachesEveryControl(page, dialog);
  const profiles = dialog.getByRole('group', { name: 'Template profiles' });
  await expect(profiles.getByRole('checkbox')).toHaveCount(8);
  await expect(profiles.getByRole('checkbox', { checked: true })).toHaveCount(2);
  await expect(dialog.getByText('DELETE is never sent.', { exact: true })).toBeVisible();
  await expect(dialog.getByText('Results wait for review', { exact: false })).toBeVisible();
  const templatesAcknowledge = dialog.getByLabel(
    'I authorize these template checks within the workflow scope.'
  );
  const templatesBudget = dialog.getByLabel('Request budget (10-20000)');
  await expect(templatesBudget).toHaveValue('3000');
  await button(dialog, 'Queue template checks').press('Enter');
  await expect(dialog.getByText(UNACKNOWLEDGED, { exact: true })).toBeVisible();
  await expect(templatesAcknowledge).toBeFocused();
  await templatesAcknowledge.check();
  const defaultLogins = profiles.getByLabel('Default logins', { exact: false });
  await defaultLogins.check();
  await templatesBudget.fill('20001');
  await templatesBudget.press('Enter');
  await expect(
    dialog.getByText(
      'Default logins sends sign-in requests. Tick Send write methods, or clear Default logins.',
      { exact: true }
    )
  ).toBeVisible();
  await expect(
    dialog.getByText('Enter a whole number from 10 to 20000.', { exact: true })
  ).toBeVisible();
  await expect(profiles.getByRole('checkbox').first()).toBeFocused();
  await accessible(page, 'templates-dialog');
  for (const box of await profiles.getByRole('checkbox').all()) await box.uncheck();
  await templatesBudget.fill('100');
  await templatesBudget.press('Enter');
  await expect(
    dialog.getByText('Select at least one template profile.', { exact: true })
  ).toBeVisible();
  expect(await jobs(desk.owner, 'redteam.templates')).toEqual([]);
  await profiles.getByLabel('Exposures', { exact: false }).check();
  await defaultLogins.check();
  await dialog.getByLabel('Send write methods (POST, PUT, PATCH)').check();
  // A failed request is shown in the dialog and keeps every value for the next attempt.
  await page.route(capability('redteam.templates_queue'), unavailable, { times: 1 });
  await button(dialog, 'Queue template checks').press('Enter');
  await expect(
    dialog.getByRole('alert').filter({ hasText: 'The request did not complete' })
  ).toContainText('the run may or may not be queued');
  await expect(templatesBudget).toHaveValue('100');
  await expect(templatesAcknowledge).toBeChecked();
  await expect(defaultLogins).toBeChecked();
  expect(await jobs(desk.owner, 'redteam.templates')).toEqual([]);
  await button(dialog, 'Queue template checks').press('Enter');
  await expect(dialog).toBeHidden();
  await expect(
    panel.getByRole('status').filter({ hasText: 'Template checks: the run is queued.' })
  ).toBeVisible();
  await expect(button(panel, TEMPLATES_LAUNCH)).toBeFocused();
  expect(await jobs(desk.owner, 'redteam.templates')).toEqual([
    {
      state: 'queued',
      payload: {
        workflow_id: seeded.workflowId,
        acknowledged: true,
        profiles: ['exposures', 'default-logins'],
        include_mutating: true,
        max_requests: 100,
      },
    },
  ]);
  await accessible(page, 'queued');

  // The narrowest supported width, forced colors and reduced motion keep the panel and a dialog
  // inside the page and operable.
  await page.setViewportSize({ width: 320, height: 844 });
  await page.emulateMedia({ forcedColors: 'active', reducedMotion: 'reduce' });
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  await expect.poll(overflow).toBeLessThanOrEqual(1);
  for (const launch of [ACTIVE_LAUNCH, CRAWL_LAUNCH, TEMPLATES_LAUNCH])
    await expect(button(panel, launch)).toBeVisible();
  dialog = await openByKeyboard(page, ACTIVE_LAUNCH);
  await expect.poll(overflow).toBeLessThanOrEqual(1);
  await expect
    .poll(() => dialog.evaluate((element) => element.scrollWidth - element.clientWidth))
    .toBeLessThanOrEqual(1);
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(button(panel, ACTIVE_LAUNCH)).toBeFocused();
  expect(errors).toEqual([]);
});

test('a reviewer accepts one candidate, rejects another, and sees a decision made elsewhere', async ({
  page,
  desk,
}) => {
  test.setTimeout(240_000);
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  const seeded = await seedWorkflow(page, desk, {
    name: 'Northwind Ledger candidate review',
    execution_mode: 'offensive',
    write_acknowledged: true,
  });
  const markup = 'Step one <img src=x onerror="document.title=1"> then <b>step two</b>.';
  const acceptedId = await seedCandidate(desk.owner, seeded, {
    title: 'Synthetic SQL injection in account',
    check: 'sqli',
    reproduction: markup,
  });
  const rejectedId = await seedCandidate(desk.owner, seeded, {
    title: 'Synthetic template match at example.test',
    check: null,
  });
  const contestedId = await seedCandidate(desk.owner, seeded, {
    title: 'Synthetic reflected script in account',
    check: 'xss',
  });
  await desk.owner`
    insert into redteam_surfaces
      (workflow_id, dedupe_key, kind, location, method, reach, source, origin, review_status)
    values (${seeded.workflowId}, 'synthetic-crawled', 'route', '/api/crawled', 'GET', 'unknown',
      'katana', 'deterministic', 'pending')`;
  await desk.owner`
    insert into redteam_evidence (workflow_id, check_id, kind, summary, digest_sha256, created_at)
    values
      (${seeded.workflowId}, null, 'probe',
       'Active checks run: 12 requests; 1 vulnerable, 3 resisted, 0 inconclusive, 0 blocked, 0 not run, 0 skipped; 0 surfaces found for review.',
       ${'c'.repeat(64)}, now() - interval '2 hours'),
      (${seeded.workflowId}, null, 'probe',
       'Active checks run: 40 requests; 2 vulnerable, 9 resisted, 0 inconclusive, 0 blocked, 0 not run, 0 skipped; 1 surfaces found for review.',
       ${'d'.repeat(64)}, now() - interval '1 hour'),
      (${seeded.workflowId}, null, 'probe',
       'Crawl with katana: 30 requests, 9 endpoints seen, 1 new surfaces stored for review.',
       ${'e'.repeat(64)}, now() - interval '30 minutes'),
      (${seeded.workflowId}, ${seeded.checks[0]!.id}, 'probe',
       'Active checks run: evidence of one check, not a run summary.',
       ${'f'.repeat(64)}, now())`;
  await openPanel(page, desk.origin);
  const panel = activePanel(page);
  const queue = panel.getByRole('list', { name: 'Candidates awaiting review' });
  const row = (title: string) => queue.getByRole('listitem').filter({ hasText: title });
  await expect(queue.getByRole('listitem')).toHaveCount(3);

  // Latest runs: the newest workflow-level summary of each kind, as plain text with its time.
  const runs = panel.locator('dl').filter({ hasText: 'Template checks' });
  await expect(runs.getByText('Active checks run: 40 requests', { exact: false })).toBeVisible();
  await expect(runs.getByText('Active checks run: 12 requests', { exact: false })).toHaveCount(0);
  await expect(runs.getByText('evidence of one check', { exact: false })).toHaveCount(0);
  await expect(runs.getByText('Crawl with katana: 30 requests', { exact: false })).toBeVisible();
  await expect(runs.getByText('No run summary recorded.', { exact: true })).toHaveCount(1);
  await expect(runs.locator('time')).toHaveCount(2);

  // A discovered surface waits beside agent suggestions and names where it came from.
  const pending = page
    .getByRole('heading', { name: 'Discovered and agent-suggested surfaces' })
    .locator('..');
  await expect(pending.locator(':scope > div').filter({ hasText: '/api/crawled' })).toContainText(
    'Source: katana'
  );

  // The candidate shows what a reviewer needs, and its reproduction stays text.
  const accepted = row('Synthetic SQL injection in account');
  await expect(accepted.getByText('High', { exact: true })).toBeVisible();
  await expect(accepted.getByText('Confidence: confirmed', { exact: true })).toBeVisible();
  await expect(accepted.getByText('Awaiting review', { exact: true })).toBeVisible();
  await expect(accepted.getByText('GET /api/ledger', { exact: true })).toBeVisible();
  await expect(accepted.getByText('sqli', { exact: true })).toBeVisible();
  const reproduction = accepted.getByText('Reproduction: ' + markup, { exact: true });
  await expect(reproduction).toBeHidden();
  await accepted.getByText('Reproduction, impact and remediation', { exact: true }).click();
  await expect(reproduction).toBeVisible();
  await expect(accepted.locator('img, b')).toHaveCount(0);
  expect(await page.title()).not.toBe('1');
  const template = row('Synthetic template match at example.test');
  await expect(template.getByText('Confidence: likely', { exact: true })).toBeVisible();
  await expect(template.getByText('None linked', { exact: true })).toHaveCount(2);
  await expect(
    template.getByText('This candidate has no linked check', { exact: false })
  ).toBeVisible();
  await expect(template.getByLabel('Review note (optional)')).toHaveCount(0);
  // Pending, accepted and rejected read differently in the findings list, in words.
  const findings = page.getByRole('heading', { name: 'Findings and artifacts' }).locator('..');
  await expect(findings.getByText('Review: pending', { exact: true })).toHaveCount(3);
  await expect(
    findings.getByText('Candidate awaiting review. It is not filed as a finding.', { exact: true })
  ).toHaveCount(3);
  await accessible(page, 'candidates');

  // Accept: a confirmation names the consequence, and only the confirmed request files it.
  await accepted
    .getByLabel('Review note (optional)')
    .fill('Confirmed against the synthetic tenant.');
  const accept = button(accepted, 'Accept candidate');
  await accept.focus();
  await page.keyboard.press('Enter');
  const confirm = page.getByRole('dialog', { name: 'Accept this candidate?' });
  await expect(
    confirm.getByText('Synthetic SQL injection in account', { exact: true })
  ).toBeVisible();
  await expect(confirm).toContainText(
    'Accepting files this candidate into the pentest finding lifecycle of the linked engagement'
  );
  await expect(confirm).toContainText('Review note: Confirmed against the synthetic tenant.');
  await reachesEveryControl(page, confirm);
  await accessible(page, 'accept-dialog');
  await page.keyboard.press('Escape');
  await expect(confirm).toBeHidden();
  await expect(accept).toBeFocused();
  expect(await filedFindings(desk.owner)).toBe(0);
  await page.keyboard.press('Enter');
  await button(confirm, 'Cancel').press('Enter');
  await expect(confirm).toBeHidden();
  await expect(accept).toBeFocused();
  await page.keyboard.press('Enter');
  await page.route(capability('redteam.finding_review'), unavailable, { times: 1 });
  await button(confirm, 'Accept candidate').press('Enter');
  await expect(confirm.getByRole('alert')).toContainText('may or may not be saved');
  await submitWhileBusy(page, 'redteam.finding_review', confirm, 'Accept candidate');
  await expect(
    panel.getByRole('status').filter({ hasText: 'Accepted the candidate.' })
  ).toContainText('filed in the pentest finding lifecycle of the linked engagement');
  await expect(panel.getByRole('heading', { name: 'Candidates awaiting review' })).toBeFocused();
  await expect(row('Synthetic SQL injection in account')).toHaveCount(0);
  const [filed] = await desk.owner<
    {
      review_status: string;
      finding_id: string | null;
      source: string | null;
      check_status: string;
      check_note: string | null;
    }[]
  >`
    select rf.review_status, rf.finding_id, f.source, c.status as check_status, c.note as check_note
    from redteam_findings rf
      left join findings f on f.id = rf.finding_id
      join redteam_checks c on c.id = rf.check_id
    where rf.id = ${acceptedId}`;
  expect(filed?.review_status).toBe('accepted');
  expect(filed?.finding_id).toBeTruthy();
  expect(filed?.source).toBe('pentest');
  expect(filed?.check_status).toBe('finding');
  expect(filed?.check_note).toBe('Confirmed against the synthetic tenant.');
  expect(await filedFindings(desk.owner)).toBe(1);

  // Reject: no finding is filed.
  await button(row('Synthetic template match at example.test'), 'Reject candidate').press('Enter');
  await expect(
    panel.getByRole('status').filter({ hasText: 'Rejected the candidate. No finding was filed.' })
  ).toBeVisible();
  await expect(row('Synthetic template match at example.test')).toHaveCount(0);
  await expect(panel.getByRole('heading', { name: 'Candidates awaiting review' })).toBeFocused();
  expect(await candidateState(desk.owner, rejectedId)).toEqual({
    review_status: 'rejected',
    finding_id: null,
  });
  expect(await filedFindings(desk.owner)).toBe(1);

  // Another reviewer rejects the last candidate after this reviewer read it and before the
  // confirmed request arrives. Accepting it then saves nothing.
  await button(row('Synthetic reflected script in account'), 'Accept candidate').click();
  await page.route(
    capability('redteam.finding_review'),
    async (route) => {
      await desk.owner`update redteam_findings set review_status = 'rejected' where id = ${contestedId}`;
      await route.continue();
    },
    { times: 1 }
  );
  await button(confirm, 'Accept candidate').click();
  await expect(confirm).toBeHidden();
  await expect(
    panel.getByRole('alert').filter({ hasText: 'Another reviewer already decided this candidate.' })
  ).toContainText('The list was refreshed.');
  await expect(row('Synthetic reflected script in account')).toHaveCount(0);
  expect(await candidateState(desk.owner, contestedId)).toEqual({
    review_status: 'rejected',
    finding_id: null,
  });
  expect(await filedFindings(desk.owner)).toBe(1);
  await expect(panel.getByText('No candidate waits for review.', { exact: true })).toBeVisible();
  await expect(findings.getByText('Review: accepted', { exact: true })).toHaveCount(1);
  await expect(findings.getByText('Review: rejected', { exact: true })).toHaveCount(2);
  await expect(findings.getByText('Review: pending', { exact: true })).toHaveCount(0);
  await accessible(page, 'reviewed');
  expect(errors).toEqual([]);
});

test('candidates and run summaries past the first ledger page are listed, and a bounded read says so', async ({
  page,
  desk,
}) => {
  test.setTimeout(180_000);
  const seeded = await seedWorkflow(page, desk, {
    name: 'Northwind Ledger long ledger',
    execution_mode: 'offensive',
    write_acknowledged: true,
  });
  // The detail answers oldest first. Put the candidate and the run summary after 205 older rows,
  // past both the page the screen shows (50) and the widest page the API serves (200).
  await desk.owner`
    insert into redteam_findings
      (workflow_id, title, severity, confidence, reproduction, impact, remediation, review_status,
       created_at)
    select ${seeded.workflowId}, 'Synthetic filed finding ' || n, 'info', 'likely', 'Step one',
      'Synthetic impact', 'Review scope', 'not_required', now() - (5000 - n) * interval '1 minute'
    from generate_series(1, 205) n`;
  await desk.owner`
    insert into redteam_evidence (workflow_id, kind, summary, digest_sha256, created_at)
    select ${seeded.workflowId}, 'manual', 'Synthetic older evidence ' || n, ${'b'.repeat(64)},
      now() - (5000 - n) * interval '1 minute'
    from generate_series(1, 205) n`;
  await desk.owner`
    insert into redteam_evidence (workflow_id, check_id, kind, summary, digest_sha256)
    values (${seeded.workflowId}, null, 'probe',
      'Template run with nuclei (exposures): 90 requests, 2 matches, 1 new candidates for review.',
      ${'c'.repeat(64)})`;
  await seedCandidate(desk.owner, seeded, {
    title: 'Synthetic newest candidate',
    check: 'sqli',
  });
  await openPanel(page, desk.origin);
  const panel = activePanel(page);
  const queue = panel.getByRole('list', { name: 'Candidates awaiting review' });
  await expect(queue.getByRole('listitem')).toHaveCount(1);
  await expect(queue.getByText('Synthetic newest candidate', { exact: true })).toBeVisible();
  await expect(queue.getByText('sqli', { exact: true })).toBeVisible();
  await expect(
    panel.getByText('Template run with nuclei (exposures): 90 requests', { exact: false })
  ).toBeVisible();
  await expect(panel.getByText('No run summary recorded.', { exact: true })).toHaveCount(2);
  // The page of findings on screen holds only the oldest 50, so the candidate is not on it.
  const findings = page.getByRole('heading', { name: 'Findings and artifacts' }).locator('..');
  await expect(findings.getByText('Review: not required', { exact: true })).toHaveCount(50);
  await expect(findings.getByText('Review: pending', { exact: true })).toHaveCount(0);
  await accessible(page, 'long-ledger');

  // Past the bound of the read the list says what it did not read. It does not claim an empty queue.
  await desk.owner`
    insert into redteam_findings
      (workflow_id, title, severity, confidence, reproduction, impact, remediation, review_status,
       created_at)
    select ${seeded.workflowId}, 'Synthetic bulk finding ' || n, 'info', 'likely', 'Step one',
      'Synthetic impact', 'Review scope', 'not_required', now() - (9000 - n) * interval '1 minute'
    from generate_series(1, 1800) n`;
  await button(page, 'Refresh').click();
  await expect(
    panel.getByRole('status').filter({ hasText: 'This workflow holds more than 2000 findings.' })
  ).toContainText('Use the Findings pages below to reach them.');
  await expect(
    panel.getByText('No candidate waits for review among the findings this list read.', {
      exact: true,
    })
  ).toBeVisible();
  await expect(panel.getByText('No candidate waits for review.', { exact: true })).toHaveCount(0);
  await expect(queue).toHaveCount(0);
  await expect(page.getByRole('group', { name: 'Findings pages', exact: true })).toBeVisible();
});

test('a member cannot queue a run and keeps candidate review', async ({ page, desk }) => {
  test.setTimeout(120_000);
  const seeded = await seedWorkflow(page, desk, {
    name: 'Northwind Ledger member review',
    execution_mode: 'offensive',
    write_acknowledged: true,
  });
  const candidateId = await seedCandidate(desk.owner, seeded, {
    title: 'Synthetic SQL injection in ledger',
    check: 'sqli',
  });
  await desk.owner`update accounts set role = 'member' where id = ${desk.accountId}`;
  await openPanel(page, desk.origin);
  const panel = activePanel(page);
  await expect(
    panel.getByText('Only an active administrator can queue active checks', { exact: false })
  ).toBeVisible();
  await expect(panel.getByText('You can still review the candidates below.')).toBeVisible();
  for (const launch of [ACTIVE_LAUNCH, CRAWL_LAUNCH, TEMPLATES_LAUNCH])
    await expect(button(page, launch)).toHaveCount(0);
  await accessible(page, 'member');
  // The server refuses a member as well, for each of the three runs.
  for (const [name, kind] of [
    ['redteam.active_queue', 'redteam.active'],
    ['redteam.crawl_queue', 'redteam.crawl'],
    ['redteam.templates_queue', 'redteam.templates'],
  ] as const) {
    const refused = await page.request.post(desk.origin + '/api/v1/capabilities/' + name, {
      headers: { origin: desk.origin },
      data: { workflow_id: seeded.workflowId, acknowledged: true },
    });
    expect(refused.status(), name).toBe(403);
    expect(await jobs(desk.owner, kind)).toEqual([]);
  }
  // Review needs the triage scope, which a member holds.
  const queue = panel.getByRole('list', { name: 'Candidates awaiting review' });
  await button(queue, 'Reject candidate').press('Enter');
  await expect(
    panel.getByRole('status').filter({ hasText: 'Rejected the candidate. No finding was filed.' })
  ).toBeVisible();
  expect(await candidateState(desk.owner, candidateId)).toEqual({
    review_status: 'rejected',
    finding_id: null,
  });
  expect(await filedFindings(desk.owner)).toBe(0);
});
