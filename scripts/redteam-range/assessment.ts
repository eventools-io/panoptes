// Measures a whole assessment against the Northwind Ledger range.
//
// The workflow starts with a base URL, scope rules and no mapped surface. One call to
// `redteam.assessment_queue` queues the chain; this drains the jobs the way the scanner would,
// with the real handlers, a real database and the real range over loopback. The score therefore
// counts discovery and proof together: a planted weakness that the chain never found is a miss.
//
// Without the bundled binaries a small stand-in crawler follows links and reads forms through
// the run's proxy, and the template stage runs no template. With `katanaBin`, `nucleiBin` and
// `templatesRoot` the real tools run.

import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { invoke } from '@panoptes/capabilities';
import type { Job } from '@panoptes/core';
import { withScannerTestDb } from '@panoptes/db';
import { redteamActive } from '../../apps/scanner/src/redteam/active.js';
import {
  redteamCrawl,
  redteamTemplates,
  type ToolExit,
  type ToolRun,
} from '../../apps/scanner/src/redteam/tools.js';
import {
  RANGE_TEST_TIMING,
  candidateIsAt,
  startRange,
  type RangeCase,
  type RangeMode,
} from './range.js';

export interface AssessmentTools {
  readonly katanaBin?: string | undefined;
  readonly nucleiBin?: string | undefined;
  readonly templatesRoot?: string | undefined;
}

export interface AssessmentCase {
  readonly id: string;
  readonly kind: RangeCase['kind'];
  readonly check_class: string;
  readonly expected: 'vulnerable' | 'resisted';
  /** False when no stage found the endpoint, so nothing could be tested. */
  readonly discovered: boolean;
  readonly verdict: string;
  readonly outcome: 'tp' | 'fp' | 'fn' | 'tn' | 'undecided';
}

export interface AssessmentScore {
  readonly mode: RangeMode;
  readonly crawler: 'katana' | 'stand-in';
  readonly stages: readonly string[];
  /** The job kinds in the order they ran. */
  readonly ran: readonly string[];
  readonly cases: readonly AssessmentCase[];
  readonly tp: number;
  readonly fp: number;
  readonly fn: number;
  readonly undiscovered: readonly string[];
  readonly precision: number | null;
  readonly recall: number | null;
  readonly surfaces_accepted: number;
  readonly candidates: number;
  /** The candidates that came from a template match and not from a proof of the catalog. */
  readonly template_candidates: readonly string[];
  /** Template candidates at a place where the ground truth plants no weakness. */
  readonly unexpected_template_candidates: readonly string[];
  /** Candidates for something the ground truth does not list at all. */
  readonly unexpected_candidates: readonly string[];
  /**
   * What the template stage counted. It shows that silence from that stage is earned: which
   * profiles ran, how many matches the tool reported, and how many were left out because a
   * native proof covers them or because the page shows the signal without any payload.
   */
  readonly templates: {
    readonly profiles: readonly string[];
    readonly matches: number;
    readonly corroborated_matches: number;
    readonly baseline_signal_matches: number;
    readonly candidates_created: number;
    readonly stopped: string | null;
  } | null;
  readonly notes: readonly string[];
  readonly requests: number;
  readonly canary_hits: number;
}

const MAX_PAGES = 200;
const MAX_DEPTH = 3;

function viaProxy(proxyUrl: string, target: string): Promise<{ status: number; body: string }> {
  const proxy = new URL(proxyUrl);
  const url = new URL(target);
  const credential = Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64');
  return new Promise((resolve, reject) => {
    const request = http.request(
      {
        host: proxy.hostname,
        port: Number(proxy.port),
        method: 'GET',
        path: target,
        agent: false,
        headers: { host: url.host, 'proxy-authorization': `Basic ${credential}` },
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => chunks.push(chunk));
        response.on('end', () =>
          resolve({
            status: response.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
      }
    );
    request.on('error', reject);
    request.end();
  });
}

function attribute(tag: string, name: string): string | null {
  const match = new RegExp(`\\s${name}="([^"]*)"`, 'i').exec(tag);
  return match?.[1] === undefined
    ? null
    : match[1].replaceAll('&amp;', '&').replaceAll('&quot;', '"');
}

/**
 * Stands in for the crawler binary: follows same-origin links breadth first and reads forms
 * without submitting them, all through the run's proxy, and prints what the real tool prints.
 */
export function standInCrawler(): (run: ToolRun) => Promise<ToolExit> {
  return async (run) => {
    const configFile = run.args[run.args.indexOf('-config') + 1] ?? '';
    const listFile = run.args[run.args.indexOf('-list') + 1] ?? '';
    const config = (await readFile(configFile, 'utf8')).trim();
    const proxyUrl = JSON.parse(config.slice('proxy: '.length)) as string;
    const seeds = (await readFile(listFile, 'utf8')).split('\n').filter((line) => line !== '');
    const queue: { url: string; depth: number }[] = seeds.map((url) => ({ url, depth: 0 }));
    const seen = new Set<string>(seeds);
    const lines: string[] = [];
    let pages = 0;
    while (queue.length > 0 && pages < MAX_PAGES && !run.signal.aborted) {
      const next = queue.shift()!;
      pages += 1;
      let reply: { status: number; body: string };
      try {
        reply = await viaProxy(proxyUrl, next.url);
      } catch {
        continue;
      }
      const forms: { action: string; method: string; parameters: string[] }[] = [];
      for (const form of reply.body.matchAll(/<form\b[^>]*>[\s\S]*?<\/form>/gi)) {
        const open = /<form\b[^>]*>/i.exec(form[0])?.[0] ?? '';
        const action = attribute(open, 'action');
        if (action === null) continue;
        const parameters: string[] = [];
        for (const field of form[0].matchAll(/<(?:input|textarea|select)\b[^>]*>/gi)) {
          const name = attribute(field[0], 'name');
          if (name !== null) parameters.push(name);
        }
        forms.push({
          action: new URL(action, next.url).toString(),
          method: (attribute(open, 'method') ?? 'get').toUpperCase(),
          parameters,
        });
      }
      lines.push(
        JSON.stringify({
          request: { method: 'GET', endpoint: next.url },
          response: { status_code: reply.status, forms },
        })
      );
      if (reply.status !== 200 || next.depth >= MAX_DEPTH) continue;
      for (const link of reply.body.matchAll(/<a\b[^>]*>/gi)) {
        const href = attribute(link[0], 'href');
        if (href === null) continue;
        let target: URL;
        try {
          target = new URL(href, next.url);
        } catch {
          continue;
        }
        target.hash = '';
        if (target.origin !== new URL(next.url).origin || seen.has(target.toString())) continue;
        seen.add(target.toString());
        queue.push({ url: target.toString(), depth: next.depth + 1 });
      }
    }
    return { kind: 'exited', code: 0, stdout: `${lines.join('\n')}\n` };
  };
}

/** Whether a stored surface location is the endpoint of a range case. */
function sameEndpoint(entry: RangeCase, location: string, method: string | null): boolean {
  if ((method ?? 'GET') !== entry.method) return false;
  if (location === entry.path) return true;
  const pattern = entry.path
    .split('/')
    .map((part) => (/^\{.+\}$/.test(part) ? '[^/]+' : part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
    .join('/');
  return new RegExp(`^${pattern}$`).test(location);
}

/** Runs one assessment over the anonymous part of the range and scores what it proved. */
export async function runRangeAssessment(
  mode: RangeMode,
  tools: AssessmentTools = {}
): Promise<AssessmentScore> {
  const directory = await mkdtemp(join(tmpdir(), 'redteam-range-assessment-'));
  const range = await startRange({ mode, holdMs: RANGE_TEST_TIMING.holdMs });
  const real = tools.katanaBin !== undefined;
  const templatesReal = tools.nucleiBin !== undefined && tools.templatesRoot !== undefined;
  try {
    const snapshot = join(directory, 'templates');
    await mkdir(join(snapshot, 'http', 'exposures'), { recursive: true });
    const toolConfig = {
      scratchDir: join(directory, 'scratch'),
      katanaBin: tools.katanaBin ?? '/opt/stand-in/katana',
      nucleiBin: templatesReal ? tools.nucleiBin : '/opt/stand-in/nuclei',
      templatesRoot: templatesReal ? tools.templatesRoot : snapshot,
    };
    return await withScannerTestDb(async (scanner, owner) => {
      const [engagement] = await owner<{ id: string }[]>`
        insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
        values ('Northwind Ledger assessment', 'Example', 'gray_box', 'Synthetic loopback range')
        returning id`;
      const [workflow] = await owner<{ id: string }[]>`
        insert into redteam_workflows
          (engagement_id, name, mode, environment, base_url, rate_limit, write_acknowledged,
           execution_mode, auto_advance)
        values
          (${engagement!.id}, 'Range assessment', 'internal', 'local', ${range.origin}, 100, true,
           'offensive', false)
        returning id`;
      const workflowId = workflow!.id;
      for (const scope of [
        { pattern: `${range.origin}/*`, exclude: false },
        { pattern: range.origin, exclude: false },
        { pattern: `${range.origin}/admin/*`, exclude: true },
      ])
        await owner`insert into redteam_scope_rules (workflow_id, pattern, exclude)
          values (${workflowId}, ${scope.pattern}, ${scope.exclude})`;
      const [account] = await owner<{ id: string }[]>`
        insert into accounts (email, display_name, role)
        values (${`${randomUUID()}@example.com`}, 'Synthetic operator', 'admin') returning id`;
      // The one request a person or an agent makes. Everything after it is the platform's.
      const queued = (await invoke(
        {
          db: owner,
          actor: { kind: 'account', id: account!.id, scopes: ['read', 'triage', 'run', 'admin'] },
          now: () => new Date(),
        },
        'redteam.assessment_queue',
        {
          workflow_id: workflowId,
          acknowledged: true,
          accept_discovered: true,
          include_mutating: true,
          // With the real binaries the template stage runs the profiles that the operation
          // and the console choose by default, fuzzing included. The stand-in snapshot holds
          // one profile directory.
          ...(templatesReal
            ? { templates_max_requests: 20_000 }
            : { profiles: ['exposures'], templates_max_requests: 5000 }),
          crawl_max_requests: 1000,
          active_max_requests: 2000,
        }
      )) as { stages: string[] };
      const context = {
        db: scanner,
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
      };
      const handlers = {
        'redteam.crawl': redteamCrawl({
          ...toolConfig,
          ...(real ? {} : { run: standInCrawler() }),
        }),
        'redteam.active': redteamActive({ timingDelays: RANGE_TEST_TIMING.delays }),
        'redteam.templates': redteamTemplates({
          ...toolConfig,
          ...(templatesReal
            ? {}
            : {
                run: (): Promise<ToolExit> =>
                  Promise.resolve({ kind: 'exited', code: 0, stdout: '' }),
              }),
        }),
      };
      const ran: string[] = [];
      const results: { surface_id: string; check_class: string; verdict: string }[] = [];
      let templates: AssessmentScore['templates'] = null;
      let requests = 0;
      // Drain the queue in order, as the scanner's loop would. Each stage queues the next.
      for (let turn = 0; turn < 6; turn += 1) {
        const [next] = await owner<{ id: string; kind: keyof typeof handlers; payload: unknown }[]>`
          select id, kind, payload from scan_jobs
          where kind like 'redteam.%' and state = 'queued' order by created_at, id limit 1`;
        if (next === undefined) break;
        await owner`update scan_jobs set state = 'claimed', claimed_at = now() where id = ${next.id}`;
        const summary = (await handlers[next.kind](
          // The job's own id, so that a stage proves it still holds its claimed job before
          // it accepts anything or queues the next stage, as under the scanner's loop.
          { id: next.id, payload: { text: JSON.stringify(next.payload) } } as unknown as Job,
          context
        )) as {
          requests?: number;
          results?: { surface_id: string; check_class: string; verdict: string }[];
          profiles?: string[];
          matches?: number;
          corroborated_matches?: number;
          baseline_signal_matches?: number;
          candidates_created?: number;
          stopped?: string | null;
        };
        await owner`update scan_jobs set state = 'done', finished_at = now() where id = ${next.id}`;
        if (next.kind === 'redteam.templates')
          templates = {
            profiles: summary.profiles ?? [],
            matches: summary.matches ?? 0,
            corroborated_matches: summary.corroborated_matches ?? 0,
            baseline_signal_matches: summary.baseline_signal_matches ?? 0,
            candidates_created: summary.candidates_created ?? 0,
            stopped: summary.stopped ?? null,
          };
        ran.push(next.kind);
        requests += summary.requests ?? 0;
        results.push(...(summary.results ?? []));
      }
      const surfaces = await owner<
        { id: string; location: string; method: string | null; review_status: string }[]
      >`select id, location, method, review_status from redteam_surfaces
        where workflow_id = ${workflowId}`;
      const open = range.cases.filter((entry) => entry.reach === 'anyone');
      const claimed = new Set<string>();
      const cases: AssessmentCase[] = open.map((entry) => {
        const matching = surfaces.filter(
          (surface) =>
            surface.review_status !== 'pending' &&
            sameEndpoint(entry, surface.location, surface.method)
        );
        const verdicts = results.filter(
          (result) =>
            result.check_class === entry.check_class &&
            matching.some((surface) => surface.id === result.surface_id)
        );
        for (const result of verdicts) claimed.add(`${result.surface_id} ${result.check_class}`);
        const verdict = verdicts.some((result) => result.verdict === 'vulnerable')
          ? 'vulnerable'
          : verdicts.some((result) => result.verdict === 'resisted')
            ? 'resisted'
            : (verdicts[0]?.verdict ?? 'not_run');
        const expected = range.expected(entry.id);
        const outcome: AssessmentCase['outcome'] =
          verdict === 'vulnerable'
            ? expected === 'vulnerable'
              ? 'tp'
              : 'fp'
            : expected === 'vulnerable'
              ? 'fn'
              : verdict === 'resisted'
                ? 'tn'
                : 'undecided';
        return {
          id: entry.id,
          kind: entry.kind,
          check_class: entry.check_class,
          expected,
          discovered: matching.length > 0,
          verdict,
          outcome,
        };
      });
      const unexpected = results
        .filter(
          (result) =>
            result.verdict === 'vulnerable' &&
            !claimed.has(`${result.surface_id} ${result.check_class}`)
        )
        .map((result) => {
          const surface = surfaces.find((candidate) => candidate.id === result.surface_id);
          return `${surface?.method ?? 'GET'} ${surface?.location ?? result.surface_id} ${result.check_class}`;
        });
      const [candidates] = await owner<{ count: number }[]>`
        select count(*)::int as count from redteam_findings
        where workflow_id = ${workflowId} and review_status = 'pending'`;
      const templated = await owner<{ title: string }[]>`
        select title from redteam_findings
        where workflow_id = ${workflowId} and review_status = 'pending'
          and reproduction like 'Nuclei template %' order by title`;
      const notes = await owner<{ summary: string }[]>`
        select summary from redteam_evidence
        where workflow_id = ${workflowId} and request_meta ->> 'assessment' = 'true'
        order by created_at, id`;
      const count = (outcome: AssessmentCase['outcome']): number =>
        cases.filter((entry) => entry.outcome === outcome).length;
      const tp = count('tp');
      const fp = count('fp');
      const fn = count('fn');
      return {
        mode,
        crawler: real ? 'katana' : 'stand-in',
        stages: queued.stages,
        ran,
        cases,
        tp,
        fp,
        fn,
        undiscovered: cases.filter((entry) => !entry.discovered).map((entry) => entry.id),
        precision: tp + fp === 0 ? null : tp / (tp + fp),
        recall: tp + fn === 0 ? null : tp / (tp + fn),
        surfaces_accepted: surfaces.filter((surface) => surface.review_status === 'accepted')
          .length,
        candidates: candidates?.count ?? 0,
        templates,
        template_candidates: templated.map((row) => row.title),
        // A template candidate is expected only at the path of a planted weakness that is
        // vulnerable in this mode. Anything else is a false positive of the template lane.
        unexpected_template_candidates: templated
          .map((row) => row.title)
          .filter(
            (title) =>
              !open.some(
                (entry) =>
                  range.expected(entry.id) === 'vulnerable' &&
                  !entry.path.includes('{') &&
                  candidateIsAt(title, range.origin, entry.path)
              )
          ),
        unexpected_candidates: unexpected,
        notes: notes.map((row) => row.summary),
        requests,
        canary_hits: range.canaryHits(),
      };
    });
  } finally {
    await range.close();
    await rm(directory, { recursive: true, force: true });
  }
}
