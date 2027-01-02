// Discovery-driven active checks for authorized red-team workflows.
//
// This module is deterministic and side-effect free. It defines the catalog of non-destructive
// payloads, the proof predicates that turn observed responses into verdicts, the planner that
// picks ledger checks to run, and the text of candidate findings. The scanner owns every network
// request; no function here opens a socket, reads a file or uses a Node built-in.
//
// Safety properties of the catalog:
// - SQL payloads only narrow a predicate (`AND`); none widens one, stacks a statement, reads
//   another table or delays the database.
// - Command and template payloads evaluate integer arithmetic and nothing else.
// - File payloads name one world-readable system file and only its signature is compared.
// - Redirect and cross-origin payloads use names under the reserved `.invalid` domain.

import { z } from 'zod';
import {
  REDTEAM_CHECK_CLASS_WEIGHTS,
  redteamOffensiveInputSchema,
  redteamSurfaceInputSchema,
  type RedteamCheckClass,
  type RedteamFindingInput,
  type RedteamHttpMethod,
  type RedteamSurfaceInput,
  type RedteamSurfaceParam,
} from './redteam.js';

export const REDTEAM_ACTIVE_CATALOG_VERSION = 'panoptes-active-v1' as const;

/** Ledger check classes this catalog can settle with deterministic proof. */
export const REDTEAM_ACTIVE_CLASSES = [
  'sqli',
  'xss',
  'ssti',
  'path-traversal',
  'open-redirect',
  'cmdi',
  'ssrf',
  'exposure',
] as const;
export type RedteamActiveClass = (typeof REDTEAM_ACTIVE_CLASSES)[number];

export const REDTEAM_ACTIVE_TECHNIQUES = [
  'sqli-error',
  'sqli-boolean',
  'sqli-time',
  'xss-reflected',
  'ssti-arithmetic',
  'traversal-file',
  'redirect-external',
  'cmdi-arithmetic',
  'cmdi-time',
  'ssrf-response',
  'cors-credentialed',
  'exposure-file',
] as const;
export type RedteamActiveTechnique = (typeof REDTEAM_ACTIVE_TECHNIQUES)[number];

export const REDTEAM_ACTIVE_VERDICTS = [
  'vulnerable',
  'resisted',
  'inconclusive',
  'blocked',
  'not_run',
] as const;
export type RedteamActiveVerdict = (typeof REDTEAM_ACTIVE_VERDICTS)[number];

export const REDTEAM_ACTIVE_COVERAGE = ['full', 'ledger'] as const;
export type RedteamActiveCoverage = (typeof REDTEAM_ACTIVE_COVERAGE)[number];

export const REDTEAM_ACTIVE_LOCATIONS = ['path', 'query', 'json', 'form'] as const;
export type RedteamActiveLocation = (typeof REDTEAM_ACTIVE_LOCATIONS)[number];

export const REDTEAM_ACTIVE_LIMITS = {
  defaultRequests: 400,
  maxRequests: 2000,
  minRequests: 10,
  maxSurfaces: 50,
  /** Injection points tried for one ledger check. */
  maxPointsPerCheck: 6,
  /** Response characters an oracle reads; the transport truncates beyond this. */
  maxBodyChars: 262_144,
  /** Links and forms kept from one discovery page. */
  maxDiscoveredPerPage: 200,
  /** Surfaces one run may add for review. */
  maxDiscoveredSurfaces: 200,
} as const;

export const redteamActiveInputSchema = z
  .strictObject({
    workflow_id: z.guid(),
    acknowledged: z.literal(true),
    surface_ids: z.array(z.guid()).min(1).max(REDTEAM_ACTIVE_LIMITS.maxSurfaces).optional(),
    check_classes: z
      .array(z.enum(REDTEAM_ACTIVE_CLASSES))
      .min(1)
      .max(REDTEAM_ACTIVE_CLASSES.length)
      .optional(),
    principal_id: z.guid().optional(),
    /**
     * `full` tests every class of the catalog on every parameter. `ledger` tests only the checks
     * that the planner derived from parameter names.
     */
    coverage: z.enum(REDTEAM_ACTIVE_COVERAGE).default('full'),
    include_mutating: z.boolean().default(false),
    /**
     * Whether the run may ask a database or a shell to wait a few seconds, which is the only
     * proof for an injection that shows nothing in the answer. Off, no delay payload is sent.
     */
    include_timing: z.boolean().default(true),
    recheck: z.boolean().default(false),
    discover: z.boolean().default(true),
    max_requests: z
      .int()
      .min(REDTEAM_ACTIVE_LIMITS.minRequests)
      .max(REDTEAM_ACTIVE_LIMITS.maxRequests)
      .default(REDTEAM_ACTIVE_LIMITS.defaultRequests),
  })
  .superRefine((input, context) => {
    if (
      input.surface_ids !== undefined &&
      new Set(input.surface_ids).size !== input.surface_ids.length
    )
      context.addIssue({ code: 'custom', message: 'A surface may be selected only once.' });
    if (
      input.check_classes !== undefined &&
      new Set(input.check_classes).size !== input.check_classes.length
    )
      context.addIssue({ code: 'custom', message: 'A check class may be selected only once.' });
  });
export type RedteamActiveInput = z.output<typeof redteamActiveInputSchema>;

/** Groups of bundled nuclei templates a template run can select. */
export const REDTEAM_TEMPLATE_PROFILES = [
  'exposures',
  'misconfiguration',
  'exposed-panels',
  'technologies',
  'cves',
  'vulnerabilities',
  'default-logins',
  'dast',
] as const;
export type RedteamTemplateProfile = (typeof REDTEAM_TEMPLATE_PROFILES)[number];

/**
 * The ledger class a template profile tests as a whole. A workflow that forbids the class
 * forbids the profile. Fuzzing spans several classes and is narrowed by tags instead.
 */
export const REDTEAM_TEMPLATE_PROFILE_CLASSES: Readonly<
  Record<RedteamTemplateProfile, RedteamCheckClass | null>
> = {
  exposures: 'exposure',
  misconfiguration: 'exposure',
  'exposed-panels': 'exposure',
  technologies: 'exposure',
  cves: 'known-vulns',
  vulnerabilities: 'known-vulns',
  'default-logins': 'authn',
  dast: null,
};

/**
 * Template tags that belong to each ledger class. The record is total on purpose: a class added
 * to the ledger does not compile until someone decides here how a template run honours it. An
 * empty list states that no bundled HTTP template tests the class.
 */
export const REDTEAM_TEMPLATE_CLASS_TAGS: Readonly<Record<RedteamCheckClass, readonly string[]>> = {
  authn: ['default-login', 'auth-bypass', 'unauth', 'login'],
  'authz-function': ['auth-bypass', 'unauth', 'idor'],
  'authz-object': ['idor'],
  'mass-assignment': [],
  sqli: ['sqli', 'nosqli'],
  xss: ['xss'],
  cmdi: ['rce', 'cmdi', 'oast'],
  ssti: ['ssti'],
  'path-traversal': ['lfi', 'traversal', 'fileread'],
  ssrf: ['ssrf'],
  'open-redirect': ['redirect'],
  xxe: ['xxe'],
  upload: ['fileupload', 'upload'],
  'auth-flow': ['default-login', 'auth-bypass', 'login'],
  session: ['session'],
  'rate-limit': ['dos', 'bruteforce'],
  'webhook-auth': [],
  'business-logic': [],
  graphql: ['graphql'],
  llm: ['llm', 'ai'],
  exposure: ['exposure', 'exposures', 'config', 'misconfig', 'panel', 'tech', 'debug', 'backup'],
  transport: ['ssl', 'tls'],
  'known-vulns': ['cve', 'cnvd', 'kev'],
  'service-auth': ['default-login', 'unauth'],
  'ipc-authz': [],
  parser: ['deserialization', 'injection'],
  'deep-link': [],
  'update-integrity': [],
  'webview-config': [],
  privilege: ['privesc'],
  availability: ['dos'],
  'secrets-at-rest': ['token', 'keys'],
  'datastore-policy': [],
  'job-trust': [],
  'supply-chain': ['takeover'],
};

/** The template tags a run must exclude so that no forbidden class is tested. */
export function redteamForbiddenTemplateTags(forbiddenClasses: readonly string[]): string[] {
  const tags = new Set<string>();
  for (const [checkClass, classTags] of Object.entries(REDTEAM_TEMPLATE_CLASS_TAGS))
    if (forbiddenClasses.includes(checkClass)) for (const tag of classTags) tags.add(tag);
  // A class this release does not know cannot be mapped to tags. The caller refuses such a run.
  return [...tags].sort();
}

/** Forbidden classes that no rule here can translate for a template run. */
export function redteamUnenforceableTemplateClasses(forbiddenClasses: readonly string[]): string[] {
  return forbiddenClasses.filter(
    (checkClass) => !Object.prototype.hasOwnProperty.call(REDTEAM_TEMPLATE_CLASS_TAGS, checkClass)
  );
}

/** The selected profiles that the engagement rules forbid as a whole. */
export function redteamForbiddenTemplateProfiles(
  profiles: readonly RedteamTemplateProfile[],
  forbiddenClasses: readonly string[]
): RedteamTemplateProfile[] {
  return profiles.filter((profile) => {
    const checkClass = REDTEAM_TEMPLATE_PROFILE_CLASSES[profile];
    return checkClass !== null && forbiddenClasses.includes(checkClass);
  });
}

export const REDTEAM_TOOL_LIMITS = {
  crawlDefaultRequests: 1000,
  crawlMaxRequests: 5000,
  crawlDefaultDepth: 3,
  crawlMaxDepth: 5,
  templatesDefaultRequests: 3000,
  templatesMaxRequests: 20_000,
} as const;

/** A crawl with the bundled katana binary. It reads pages; it never submits a form. */
export const redteamCrawlInputSchema = z.strictObject({
  workflow_id: z.guid(),
  acknowledged: z.literal(true),
  principal_id: z.guid().optional(),
  depth: z
    .int()
    .min(1)
    .max(REDTEAM_TOOL_LIMITS.crawlMaxDepth)
    .default(REDTEAM_TOOL_LIMITS.crawlDefaultDepth),
  max_requests: z
    .int()
    .min(REDTEAM_ACTIVE_LIMITS.minRequests)
    .max(REDTEAM_TOOL_LIMITS.crawlMaxRequests)
    .default(REDTEAM_TOOL_LIMITS.crawlDefaultRequests),
});
export type RedteamCrawlInput = z.output<typeof redteamCrawlInputSchema>;

/** A run of bundled nuclei templates. Default-login templates send credentials, so they need the opt-in. */
export const redteamTemplatesInputSchema = z
  .strictObject({
    workflow_id: z.guid(),
    acknowledged: z.literal(true),
    principal_id: z.guid().optional(),
    profiles: z
      .array(z.enum(REDTEAM_TEMPLATE_PROFILES))
      .min(1)
      .max(REDTEAM_TEMPLATE_PROFILES.length)
      .default(['exposures', 'misconfiguration']),
    include_mutating: z.boolean().default(false),
    max_requests: z
      .int()
      .min(REDTEAM_ACTIVE_LIMITS.minRequests)
      .max(REDTEAM_TOOL_LIMITS.templatesMaxRequests)
      .default(REDTEAM_TOOL_LIMITS.templatesDefaultRequests),
  })
  .superRefine((input, context) => {
    if (new Set(input.profiles).size !== input.profiles.length)
      context.addIssue({ code: 'custom', message: 'A profile may be selected only once.' });
    if (input.profiles.includes('default-logins') && !input.include_mutating)
      context.addIssue({
        code: 'custom',
        message: 'The default-logins profile sends sign-in requests and needs include_mutating.',
      });
  });
export type RedteamTemplatesInput = z.output<typeof redteamTemplatesInputSchema>;

/**
 * The longest review note of a candidate. The note is kept as one evidence summary behind a
 * short fixed prefix, so it is a little shorter than a summary may be and is never cut.
 */
export const REDTEAM_REVIEW_NOTE_MAX = 9_900;

export const REDTEAM_ASSESSMENT_STAGES = ['crawl', 'active', 'templates'] as const;
/**
 * How often the active stage of an assessment may run again. Active checks discover surfaces
 * too (links and forms in the responses they read). With accept_discovered those are accepted
 * when the stage ends, and the stage runs again so that they are tested in the same assessment.
 * Each round has the stage's own request budget.
 */
export const REDTEAM_ASSESSMENT_ACTIVE_ROUNDS = 2;
export type RedteamAssessmentStage = (typeof REDTEAM_ASSESSMENT_STAGES)[number];

/**
 * One acknowledged request for the whole chain: crawl, then active checks, then template checks.
 * Each stage is a job of its own with its own budget, and each passes the admission gate for
 * every request. With `accept_discovered`, in-scope endpoints a stage finds are accepted as
 * surfaces at once, so the following stages test them; without it they wait for review.
 */
export const redteamAssessmentInputSchema = z
  .strictObject({
    workflow_id: z.guid(),
    acknowledged: z.literal(true),
    principal_id: z.guid().optional(),
    stages: z
      .array(z.enum(REDTEAM_ASSESSMENT_STAGES))
      .min(1)
      .max(REDTEAM_ASSESSMENT_STAGES.length)
      .default([...REDTEAM_ASSESSMENT_STAGES]),
    accept_discovered: z.boolean().default(false),
    include_mutating: z.boolean().default(false),
    /** Whether the active stage may send delay payloads. See the active input. */
    include_timing: z.boolean().default(true),
    coverage: z.enum(REDTEAM_ACTIVE_COVERAGE).default('full'),
    depth: z
      .int()
      .min(1)
      .max(REDTEAM_TOOL_LIMITS.crawlMaxDepth)
      .default(REDTEAM_TOOL_LIMITS.crawlDefaultDepth),
    profiles: z
      .array(z.enum(REDTEAM_TEMPLATE_PROFILES))
      .min(1)
      .max(REDTEAM_TEMPLATE_PROFILES.length)
      .default(['exposures', 'misconfiguration', 'dast']),
    crawl_max_requests: z
      .int()
      .min(REDTEAM_ACTIVE_LIMITS.minRequests)
      .max(REDTEAM_TOOL_LIMITS.crawlMaxRequests)
      .default(REDTEAM_TOOL_LIMITS.crawlDefaultRequests),
    active_max_requests: z
      .int()
      .min(REDTEAM_ACTIVE_LIMITS.minRequests)
      .max(REDTEAM_ACTIVE_LIMITS.maxRequests)
      .default(REDTEAM_ACTIVE_LIMITS.maxRequests),
    templates_max_requests: z
      .int()
      .min(REDTEAM_ACTIVE_LIMITS.minRequests)
      .max(REDTEAM_TOOL_LIMITS.templatesMaxRequests)
      .default(REDTEAM_TOOL_LIMITS.templatesDefaultRequests),
  })
  .superRefine((input, context) => {
    if (new Set(input.stages).size !== input.stages.length)
      context.addIssue({ code: 'custom', message: 'A stage may be selected only once.' });
    if (new Set(input.profiles).size !== input.profiles.length)
      context.addIssue({ code: 'custom', message: 'A profile may be selected only once.' });
    if (
      input.stages.includes('templates') &&
      input.profiles.includes('default-logins') &&
      !input.include_mutating
    )
      context.addIssue({
        code: 'custom',
        message: 'The default-logins profile sends sign-in requests and needs include_mutating.',
      });
  });
export type RedteamAssessmentInput = z.output<typeof redteamAssessmentInputSchema>;

const pipelineStepSchema = z.discriminatedUnion('stage', [
  z.strictObject({
    stage: z.literal('active'),
    coverage: z.enum(REDTEAM_ACTIVE_COVERAGE),
    include_mutating: z.boolean(),
    include_timing: z.boolean().default(true),
    max_requests: z.int().min(1).max(REDTEAM_ACTIVE_LIMITS.maxRequests),
  }),
  z.strictObject({
    stage: z.literal('templates'),
    profiles: z.array(z.enum(REDTEAM_TEMPLATE_PROFILES)).min(1),
    include_mutating: z.boolean(),
    max_requests: z.int().min(1).max(REDTEAM_TOOL_LIMITS.templatesMaxRequests),
  }),
]);

/** What a stage of an assessment carries so that the scanner can queue the stage after it. */
export const redteamPipelineSchema = z.strictObject({
  accept_discovered: z.boolean(),
  steps: z.array(pipelineStepSchema).max(REDTEAM_ASSESSMENT_STAGES.length),
  /** How many times the active stage has already run again for surfaces it accepted itself. */
  active_rounds: z.int().min(0).max(REDTEAM_ASSESSMENT_ACTIVE_ROUNDS).optional(),
  /**
   * The scan job of the stage that queued this one. A stage runs only when that job finished:
   * a stage that was interrupted in the moment of its handoff leaves no running successor.
   */
  parent_job: z.guid().optional(),
});
export type RedteamPipeline = z.output<typeof redteamPipelineSchema>;

/**
 * The stages of an assessment in their fixed order, as the first job to queue and the pipeline
 * that job carries. The order is not the caller's to change: discovery comes before testing.
 */
export function redteamAssessmentPlan(input: RedteamAssessmentInput): {
  first: { stage: RedteamAssessmentStage; payload: Record<string, unknown> };
  stages: RedteamAssessmentStage[];
} {
  const stages = REDTEAM_ASSESSMENT_STAGES.filter((stage) => input.stages.includes(stage));
  const shared = {
    workflow_id: input.workflow_id,
    acknowledged: true as const,
    ...(input.principal_id === undefined ? {} : { principal_id: input.principal_id }),
  };
  const steps: RedteamPipeline['steps'] = [];
  for (const stage of stages.slice(1)) {
    if (stage === 'active')
      steps.push({
        stage,
        coverage: input.coverage,
        include_mutating: input.include_mutating,
        include_timing: input.include_timing,
        max_requests: input.active_max_requests,
      });
    else if (stage === 'templates')
      steps.push({
        stage,
        profiles: input.profiles,
        include_mutating: input.include_mutating,
        max_requests: input.templates_max_requests,
      });
  }
  const pipeline: RedteamPipeline = { accept_discovered: input.accept_discovered, steps };
  const head = stages[0] ?? 'active';
  const payload =
    head === 'crawl'
      ? { ...shared, depth: input.depth, max_requests: input.crawl_max_requests, pipeline }
      : head === 'active'
        ? {
            ...shared,
            coverage: input.coverage,
            include_mutating: input.include_mutating,
            include_timing: input.include_timing,
            max_requests: input.active_max_requests,
            pipeline,
          }
        : {
            ...shared,
            profiles: input.profiles,
            include_mutating: input.include_mutating,
            max_requests: input.templates_max_requests,
            pipeline,
          };
  return { first: { stage: head, payload }, stages };
}

/**
 * Who asked for a run: the administrator, and the API token when one was used. The scanner
 * checks for every request that this requester may still run active tests.
 */
export const redteamRequesterSchema = z.strictObject({
  account_id: z.guid(),
  token_id: z.guid().optional(),
});
export type RedteamRequester = z.output<typeof redteamRequesterSchema>;

const jobExtras = {
  pipeline: redteamPipelineSchema.optional(),
  requested_by: redteamRequesterSchema,
};

/**
 * The job payloads of the three lanes: the public input, plus the requester and the pipeline
 * the job continues. The public inputs are strict, so a caller cannot supply either. A job
 * without a requester is not a valid job: nobody would answer for its traffic.
 */
export const redteamActiveJobSchema = redteamActiveInputSchema.safeExtend(jobExtras);
export const redteamCrawlJobSchema = redteamCrawlInputSchema.safeExtend(jobExtras);
export const redteamTemplatesJobSchema = redteamTemplatesInputSchema.safeExtend(jobExtras);

/**
 * The job payload of an offensive action: the public input plus the administrator who queued
 * it. The scanner asks before every request and every build step whether that administrator
 * is still one, so disabling or demoting the account stops a queued or running action.
 */
export const redteamOffensiveJobSchema = redteamOffensiveInputSchema.safeExtend({
  requested_by: redteamRequesterSchema,
});

export interface ActiveSurface {
  readonly id: string;
  readonly kind: string;
  readonly location: string;
  readonly method: RedteamHttpMethod | null;
  readonly params: readonly RedteamSurfaceParam[];
  readonly review_status: string;
}

export interface ActiveCheck {
  readonly id: string;
  readonly surface_id: string;
  readonly check_class: string;
  readonly status: string;
  readonly review_status: string;
  readonly risk_score: number;
}

export interface ActivePoint {
  readonly name: string;
  readonly in: RedteamActiveLocation;
}

export interface ActiveTask {
  readonly check_id: string;
  readonly surface_id: string;
  readonly check_class: RedteamActiveClass;
  readonly risk_score: number;
  readonly points: readonly ActivePoint[];
}

export interface ActiveSkip {
  readonly check_id: string;
  readonly surface_id: string;
  readonly check_class: string;
  readonly reason: string;
}

export interface ActivePlan {
  readonly tasks: readonly ActiveTask[];
  readonly skipped: readonly ActiveSkip[];
}

export interface ActivePlanOptions {
  readonly surfaces: readonly ActiveSurface[];
  readonly checks: readonly ActiveCheck[];
  readonly classes?: readonly RedteamActiveClass[];
  readonly surfaceIds?: readonly string[];
  readonly includeMutating: boolean;
  readonly recheck: boolean;
  readonly forbiddenClasses: readonly string[];
  readonly forbiddenMethods: readonly string[];
}

const ACTIVE_CLASS_SET: ReadonlySet<string> = new Set(REDTEAM_ACTIVE_CLASSES);
const ACTIVE_LOCATION_SET: ReadonlySet<string> = new Set(REDTEAM_ACTIVE_LOCATIONS);
const FILE_NAME = /file|path|doc|page|template|include|folder|dir|download|name|attachment|report/i;
const URL_NAME =
  /url|uri|redirect|redir|next|return|continue|dest|goto|back|target|callback|forward|link|site|host|domain/i;
const COMMAND_NAME = /cmd|command|exec|shell|arg|host|ip|addr|domain|ping|lookup|query|name/i;
const TEXT_NAME =
  /text|query|search|message|body|note|comment|title|name|greeting|template|render|subject|q$/i;
const NUMERIC_NAME =
  /(?:^|[_-])(?:id|count|page|limit|offset|size|num|number|year|amount|qty|quantity|index)$/i;
const NUMERIC_TAGS: ReadonlySet<string> = new Set([
  'integer',
  'int',
  'int32',
  'int64',
  'number',
  'float',
  'double',
]);

// A "_method" parameter, with everything a target's parser may read as its underscore: PHP
// turns ".", " ", "+" and an unmatched "[" in a name into "_". The name must start at a
// boundary, so "payment_method" is not one. The other two alternatives cover the header-style
// names that some frameworks also read from a form or a query ("X-HTTP-Method-Override",
// "X-HTTP-Method", "X-Method-Override", "X-Tunneled-Method", "_httpMethod").
//
// Nothing here repeats without a bound. One separator before "method" is enough: a separator
// is itself a boundary, so a longer run adds nothing, and a run that the pattern had to walk
// would make the search quadratic on a body made of separators.
const METHOD_OVERRIDE_TEXT =
  /(?:^|[^a-z0-9])[_.\s+[]method(?:[^a-z0-9_]|$)|(?:http|tunneled)[-_.\s+]{0,8}method|method[-_.\s+]{0,8}override/;

const fromHex = (_match: string, hex: string): string => String.fromCharCode(parseInt(hex, 16));

/** NUL bytes, compatibility forms (full-width characters) and case never separate two names. */
function fold(text: string): string {
  return text.replaceAll('\0', '').normalize('NFKC').toLowerCase();
}

type Decoder = (text: string) => string;

/** The escapes a target may undo before it reads a parameter name, one kind per step. */
const ESCAPES: readonly Decoder[] = [
  (text) => text.replace(/%u([0-9a-f]{4})/g, fromHex),
  (text) => text.replace(/%([0-9a-f]{2})/g, fromHex),
  (text) => text.replace(/\\u([0-9a-f]{4})/g, fromHex),
  (text) => text.replace(/\\x([0-9a-f]{2})/g, fromHex),
  // An overlong two-byte UTF-8 sequence that a lenient decoder reads as an ASCII character.
  // The lead byte is matched in both cases, because the text is lowercased between steps.
  (text) =>
    text.replace(/[\u00c0\u00c1\u00e0\u00e1][\u0080-\u00bf]/g, (pair) =>
      String.fromCharCode(((pair.charCodeAt(0) & 0x01) << 6) | (pair.charCodeAt(1) & 0x3f))
    ),
];
const HTML_ENTITIES: Decoder = (text) =>
  text
    .replace(/&#x([0-9a-f]{1,6});?/g, fromHex)
    .replace(/&#([0-9]{1,7});?/g, (_match, digits: string) =>
      String.fromCharCode(parseInt(digits, 10))
    );
const QUOTED_PRINTABLE: Decoder = (text) => text.replace(/=([0-9a-f]{2})/g, fromHex);

/**
 * Whether any form of the text names an override: the text as it is, and the text after each
 * single decoding step, for a few rounds. Every intermediate form is tested, because a step
 * can hide a name as well as reveal one ("&#97;_method" reads as "a_method" once the entity is
 * undone, while a parser that splits on ";" reads "_method"). Returns the last form when no
 * form names one.
 */
function namedAfter(text: string, steps: readonly Decoder[]): string | true {
  let form = fold(text);
  if (METHOD_OVERRIDE_TEXT.test(form)) return true;
  for (let round = 0; round < 3; round += 1) {
    const before = form;
    for (const step of steps) {
      const decoded = step(form);
      if (decoded === form) continue;
      form = fold(decoded);
      if (METHOD_OVERRIDE_TEXT.test(form)) return true;
    }
    if (form === before) break;
  }
  return form;
}

/**
 * Whether a query string or a request body names a parameter that frameworks read as the
 * request method. The text is normalised first (percent, JSON, HTML and quoted-printable
 * escapes, overlong and full-width characters, NUL bytes and case, repeatedly), because the
 * target's parser, not this one, decides what the name is. The answer errs towards yes: a
 * request it flags is not sent, it is never rewritten.
 */
export function namesMethodOverride(text: string): boolean {
  const plain = namedAfter(text, ESCAPES);
  if (plain === true) return true;
  // HTML entities and quoted-printable are read as separate variants of what is left: undoing
  // them everywhere could hide a name that the plain reading shows.
  const entities = plain.includes('&#');
  const printable = /=[0-9a-f]{2}/.test(plain);
  if (entities && namedAfter(plain, [...ESCAPES, HTML_ENTITIES]) === true) return true;
  if (printable && namedAfter(plain, [...ESCAPES, QUOTED_PRINTABLE]) === true) return true;
  return (
    entities &&
    printable &&
    namedAfter(plain, [...ESCAPES, HTML_ENTITIES, QUOTED_PRINTABLE]) === true
  );
}

/** Whether a parameter name is one that frameworks read as a request-method override. */
export function isMethodOverrideName(name: string): boolean {
  return namesMethodOverride(`&${name.trim()}=`);
}

function isActiveClass(value: string): value is RedteamActiveClass {
  return ACTIVE_CLASS_SET.has(value);
}

/** The injectable parameters of a surface, in declared order, without duplicates. */
export function activePoints(surface: Pick<ActiveSurface, 'params' | 'method'>): ActivePoint[] {
  const method = surface.method ?? 'GET';
  const bodyless = method === 'GET' || method === 'HEAD';
  const seen = new Set<string>();
  const points: ActivePoint[] = [];
  const hasJson = surface.params.some((param) => param.in === 'json');
  for (const param of surface.params) {
    if (!ACTIVE_LOCATION_SET.has(param.in)) continue;
    // Never sent: a framework may read this parameter as the request method.
    if (isMethodOverrideName(param.name)) continue;
    const location = param.in as RedteamActiveLocation;
    if (bodyless && (location === 'json' || location === 'form')) continue;
    // One request carries one body encoding. JSON wins when a surface declares both.
    if (location === 'form' && hasJson) continue;
    const key = `${location}:${param.name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    points.push({ name: param.name, in: location });
  }
  return points;
}

function relevance(checkClass: RedteamActiveClass, point: ActivePoint): number {
  if (checkClass === 'path-traversal')
    return point.in === 'path' ? 2 : FILE_NAME.test(point.name) ? 1 : 0;
  if (checkClass === 'open-redirect' || checkClass === 'ssrf')
    return URL_NAME.test(point.name) ? 1 : 0;
  if (checkClass === 'cmdi') return COMMAND_NAME.test(point.name) ? 1 : 0;
  if (checkClass === 'ssti' || checkClass === 'xss') return TEXT_NAME.test(point.name) ? 1 : 0;
  return 0;
}

function pointsFor(checkClass: RedteamActiveClass, surface: ActiveSurface): ActivePoint[] {
  if (checkClass === 'exposure') return [];
  return activePoints(surface)
    .map((point, index) => ({ point, index, score: relevance(checkClass, point) }))
    .sort((left, right) => right.score - left.score || left.index - right.index)
    .slice(0, REDTEAM_ACTIVE_LIMITS.maxPointsPerCheck)
    .map((entry) => entry.point);
}

/**
 * The classes this catalog can test on a surface whatever its parameter names suggest. The
 * ledger planner adds an injection class only when a name hints at it; a command or a template
 * can just as well sit behind a parameter called `q`.
 */
export function activeCoverageClasses(
  surface: Pick<ActiveSurface, 'kind' | 'method' | 'params'>
): RedteamActiveClass[] {
  if (surface.kind !== 'route') return [];
  const method = surface.method ?? 'GET';
  if (method === 'HEAD' || method === 'DELETE') return [];
  return activePoints(surface).length === 0 ? ['exposure'] : [...REDTEAM_ACTIVE_CLASSES];
}

/** The ledger risk of a check this catalog adds, on the same scale the planner uses. */
export function activeCheckRisk(
  checkClass: RedteamActiveClass,
  surface: { readonly reach: string; readonly method: RedteamHttpMethod | null }
): { readonly risk_score: number; readonly priority: 'critical' | 'high' | 'medium' | 'low' } {
  const reach =
    surface.reach === 'anyone'
      ? 16
      : surface.reach === 'user'
        ? 10
        : surface.reach === 'admin'
          ? 6
          : 0;
  const method = surface.method ?? 'GET';
  const mutating = method === 'POST' || method === 'PUT' || method === 'PATCH' ? 4 : 0;
  const score = Math.min(100, REDTEAM_CHECK_CLASS_WEIGHTS[checkClass] + reach + mutating);
  return {
    risk_score: score,
    priority: score >= 80 ? 'critical' : score >= 60 ? 'high' : score >= 35 ? 'medium' : 'low',
  };
}

/**
 * Picks the ledger checks this run can test and explains every check it leaves out. A check that
 * is skipped here is never reported as resisted.
 */
export function planActiveChecks(options: ActivePlanOptions): ActivePlan {
  const surfaces = new Map(options.surfaces.map((surface) => [surface.id, surface] as const));
  const classes = new Set<string>(options.classes ?? REDTEAM_ACTIVE_CLASSES);
  const selected =
    options.surfaceIds === undefined ? null : new Set<string>(options.surfaceIds.slice());
  const forbiddenClasses = new Set(options.forbiddenClasses);
  const forbiddenMethods = new Set(options.forbiddenMethods.map((method) => method.toUpperCase()));
  const tasks: ActiveTask[] = [];
  const skipped: ActiveSkip[] = [];
  const ordered = [...options.checks].sort(
    (left, right) =>
      right.risk_score - left.risk_score ||
      left.surface_id.localeCompare(right.surface_id) ||
      left.check_class.localeCompare(right.check_class)
  );
  for (const check of ordered) {
    if (!isActiveClass(check.check_class) || !classes.has(check.check_class)) continue;
    if (selected !== null && !selected.has(check.surface_id)) continue;
    const skip = (reason: string): void => {
      skipped.push({
        check_id: check.id,
        surface_id: check.surface_id,
        check_class: check.check_class,
        reason,
      });
    };
    const eligible =
      check.status === 'todo' ||
      check.status === 'blocked' ||
      (options.recheck && (check.status === 'pass' || check.status === 'finding'));
    if (!eligible) {
      if (selected !== null) skip(`The check is ${check.status}; select recheck to test it again.`);
      continue;
    }
    if (check.review_status === 'pending') {
      skip('A review of this check is pending.');
      continue;
    }
    const surface = surfaces.get(check.surface_id);
    if (surface === undefined) {
      skip('The surface is missing, pending review or rejected.');
      continue;
    }
    if (surface.review_status === 'pending' || surface.review_status === 'rejected') {
      skip('The surface is pending review or rejected.');
      continue;
    }
    if (
      surface.kind !== 'route' &&
      !(surface.kind === 'service' && check.check_class === 'exposure')
    ) {
      skip('Active checks test HTTP route surfaces.');
      continue;
    }
    const method = surface.method ?? 'GET';
    if (forbiddenClasses.has(check.check_class) || forbiddenMethods.has(method)) {
      skip('Excluded by the engagement rules.');
      continue;
    }
    if (method === 'HEAD') {
      skip('A HEAD surface returns no body to evaluate.');
      continue;
    }
    if (method === 'DELETE') {
      skip('DELETE surfaces are never tested automatically.');
      continue;
    }
    if (method !== 'GET' && !options.includeMutating) {
      skip('A write-method surface needs the include_mutating option.');
      continue;
    }
    const points = pointsFor(check.check_class, surface);
    if (check.check_class !== 'exposure' && points.length === 0) {
      skip('The surface declares no path, query, JSON or form parameter to test.');
      continue;
    }
    tasks.push({
      check_id: check.id,
      surface_id: check.surface_id,
      check_class: check.check_class,
      risk_score: check.risk_score,
      points,
    });
  }
  return { tasks, skipped };
}

/** A benign value for a parameter: an `example:` tag, then its declared type, then its name. */
export function activeBaseValue(param: Pick<RedteamSurfaceParam, 'name' | 'tags'>): string {
  for (const tag of param.tags) {
    if (tag.startsWith('example:') || tag.startsWith('example=')) {
      const value = tag.slice('example:'.length);
      if (value.length > 0) return value;
    }
  }
  const tags = new Set(param.tags.map((tag) => tag.toLowerCase()));
  if (tags.has('boolean')) return 'true';
  if (tags.has('uuid')) return '00000000-0000-4000-8000-000000000001';
  for (const tag of tags) if (NUMERIC_TAGS.has(tag)) return '1';
  if (NUMERIC_NAME.test(param.name)) return '1';
  return 'panoptes';
}

export interface ActiveRequestSpec {
  readonly method: RedteamHttpMethod;
  /** The surface location with path parameters filled in and the query string appended. */
  readonly location: string;
  readonly body?: string;
  readonly content_type?: 'application/json' | 'application/x-www-form-urlencoded';
  readonly headers?: Readonly<Record<string, string>>;
}

export interface ActiveOverride {
  readonly point: ActivePoint;
  readonly value: string;
}

const PATH_PLACEHOLDER = /\{([A-Za-z0-9_.-]{1,200})\}/g;

function isNumericText(value: string): boolean {
  return /^-?[0-9]{1,15}$/.test(value);
}

/**
 * Builds one request for a surface. Every declared parameter gets its benign base value; the
 * override replaces the value of exactly one injection point. Values are percent-encoded, so a
 * payload can never change the path structure or add a parameter.
 */
export function buildActiveRequest(
  surface: Pick<ActiveSurface, 'location' | 'method' | 'params'>,
  bases: ReadonlyMap<string, string>,
  override: ActiveOverride | null = null,
  headers?: Readonly<Record<string, string>>
): ActiveRequestSpec {
  const method = surface.method ?? 'GET';
  const valueOf = (location: RedteamActiveLocation, name: string): string => {
    if (override !== null && override.point.in === location && override.point.name === name)
      return override.value;
    return bases.get(`${location}:${name}`) ?? 'redteam-probe';
  };
  const queryStart = surface.location.indexOf('?');
  const hashStart = surface.location.indexOf('#');
  const cut = [queryStart, hashStart].filter((index) => index >= 0);
  const bare = cut.length === 0 ? surface.location : surface.location.slice(0, Math.min(...cut));
  const path = bare.replace(PATH_PLACEHOLDER, (_match, name: string) =>
    encodeURIComponent(valueOf('path', name))
  );
  const points = activePoints(surface);
  const query = points
    .filter((point) => point.in === 'query')
    .map(
      (point) =>
        `${encodeURIComponent(point.name)}=${encodeURIComponent(valueOf('query', point.name))}`
    );
  const location = query.length === 0 ? path : `${path}?${query.join('&')}`;
  const extra = headers === undefined ? {} : { headers };
  const json = points.filter((point) => point.in === 'json');
  if (json.length > 0) {
    const body: Record<string, string | number> = {};
    for (const point of json) {
      const value = valueOf('json', point.name);
      const injected = override !== null && override.point.in === 'json';
      const numeric = isNumericText(value) && !(injected && override.point.name === point.name);
      Object.defineProperty(body, point.name, {
        value: numeric ? Number(value) : value,
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return {
      method,
      location,
      body: JSON.stringify(body),
      content_type: 'application/json',
      ...extra,
    };
  }
  const form = points.filter((point) => point.in === 'form');
  if (form.length > 0) {
    return {
      method,
      location,
      body: form
        .map(
          (point) =>
            `${encodeURIComponent(point.name)}=${encodeURIComponent(valueOf('form', point.name))}`
        )
        .join('&'),
      content_type: 'application/x-www-form-urlencoded',
      ...extra,
    };
  }
  return { method, location, ...extra };
}

export interface ActiveObservation {
  readonly status: number;
  /** Lower-case header names. */
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  readonly truncated: boolean;
  /** True when the body arrived in a content encoding that the transport did not decode. */
  readonly undecoded?: boolean;
  /** Milliseconds from sending the request to the end of the answer, when it was measured. */
  readonly elapsed_ms?: number;
}

export interface ActiveProbe {
  readonly id: string;
  /** The complete value sent in the injection point. */
  readonly value?: string;
  readonly headers?: Readonly<Record<string, string>>;
}

export type ActiveOracle =
  | { readonly kind: 'sql-error' }
  | { readonly kind: 'sql-boolean' }
  | { readonly kind: 'html-tag'; readonly markers: readonly [string, string] }
  | {
      readonly kind: 'html-attribute';
      readonly markers: readonly [string, string];
      readonly quote: '"' | "'";
    }
  | { readonly kind: 'arithmetic'; readonly products: readonly [string, string] }
  | { readonly kind: 'file-signature'; readonly file: 'passwd' | 'win-ini' }
  | { readonly kind: 'redirect'; readonly hosts: readonly [string, string] }
  | { readonly kind: 'cors'; readonly origins: readonly [string, string] }
  | { readonly kind: 'exposed-file'; readonly file: string }
  /** The delays that the first probe and the confirmation probe ask for. */
  | { readonly kind: 'timing'; readonly delays_ms: readonly [number, number] }
  /** The answer shows a page of the target that the target fetched for the payload. */
  | { readonly kind: 'fetched-page' };

export interface ActiveCase {
  readonly id: string;
  readonly check_class: RedteamActiveClass;
  readonly technique: RedteamActiveTechnique;
  readonly variant: string;
  readonly point: ActivePoint | null;
  readonly base: string;
  /** Sent first. A case that these do not make a candidate costs no further request. */
  readonly primary: readonly ActiveProbe[];
  /** Sent only for a candidate, to reproduce the signal with fresh values. */
  readonly confirm: readonly ActiveProbe[];
  readonly oracle: ActiveOracle;
}

/** Randomness comes from the caller so this module stays deterministic under test. */
export interface ActiveRandom {
  /** Eight lower-case letters or digits, starting with a letter. */
  token(): string;
  /** An integer between the bounds, inclusive. */
  int(min: number, max: number): number;
}

function caseId(technique: string, variant: string, point: ActivePoint | null): string {
  return point === null
    ? `${technique}:${variant}`
    : `${technique}:${variant}:${point.in}:${point.name}`;
}

function factors(random: ActiveRandom): { left: number; right: number; product: string } {
  const left = random.int(1103, 9973);
  const right = random.int(1103, 9973);
  return { left, right, product: String(left * right) };
}

/** The seconds that a delay payload asks for: first the probe, then its confirmation. */
export const REDTEAM_ACTIVE_TIMING_SECONDS = [3, 5] as const;

export interface ActiveCaseOptions {
  /** Whether delay payloads are part of the cases. Without it none is built. */
  readonly timing?: boolean;
  /** Other delays than the default, in seconds, the first shorter than the second. */
  readonly delays?: readonly [number, number];
  /**
   * The origin of the surface, for the class that asks the target to fetch one of its own
   * pages. Without it that class has no case.
   */
  readonly origin?: string;
}

/**
 * The delay cases for one point. Each asks for a wait and proves nothing by the answer's text,
 * so it is the proof for an injection that stays silent. A case sends one request; only a slow
 * answer is followed by the same payload with no delay and by a longer delay.
 *
 * The SQL forms put the sleep where a database evaluates it once for the statement: in a
 * derived table that the outer query reads (MySQL, MariaDB) or in a scalar subquery that
 * names no column of the row (PostgreSQL). A bare sleep call in a condition runs for every row the statement reads and
 * can hold a database for minutes, so none is built. Every form only narrows the statement
 * with AND and leaves its end as it was: no OR, no second statement and no comment.
 */
function timingCases(
  checkClass: 'sqli' | 'cmdi',
  point: ActivePoint,
  base: string,
  random: ActiveRandom,
  delays: readonly [number, number]
): ActiveCase[] {
  const technique = checkClass === 'sqli' ? 'sqli-time' : 'cmdi-time';
  type Shape = { variant: string; render: (seconds: number) => string };
  const shapes: Shape[] = [];
  if (checkClass === 'sqli') {
    // The outer query reads the column of the derived table, so an engine cannot leave the
    // sleep out as unused. The value is zero, so the condition is false: a statement that
    // writes matches no row while it waits.
    const mysql = (seconds: number): string =>
      `(SELECT * FROM (SELECT(SLEEP(${seconds})))${random.token()})`;
    const postgres = (seconds: number): string => {
      const number = random.int(1103, 9973);
      return `${number}=(SELECT ${number} FROM PG_SLEEP(${seconds}))`;
    };
    const closed = (condition: string): string => {
      const number = random.int(1103, 9973);
      return `${base}' AND ${condition} AND '${number}'='${number}`;
    };
    shapes.push(
      { variant: 'mysql-string', render: (seconds) => closed(mysql(seconds)) },
      { variant: 'postgres-string', render: (seconds) => closed(postgres(seconds)) }
    );
    if (isNumericText(base))
      shapes.push(
        { variant: 'mysql-numeric', render: (seconds) => `${base} AND ${mysql(seconds)}` },
        { variant: 'postgres-numeric', render: (seconds) => `${base} AND ${postgres(seconds)}` }
      );
  } else {
    const shell = (before: string, after = ''): Shape['render'] => {
      return (seconds) => `${base}${before}sleep ${seconds}${after}`;
    };
    shapes.push(
      { variant: 'semicolon', render: shell(';') },
      { variant: 'pipe', render: shell('|') },
      { variant: 'newline', render: shell('\n') },
      { variant: 'substitution', render: shell('$(', ')') },
      { variant: 'backtick', render: shell('`', '`') },
      { variant: 'single-quote', render: shell("';", ";'") }
    );
  }
  return shapes.map((shape) => ({
    id: caseId(technique, shape.variant, point),
    check_class: checkClass,
    technique,
    variant: shape.variant,
    point,
    base,
    primary: [{ id: 'delay', value: shape.render(delays[0]) }],
    confirm: [
      { id: 'zero', value: shape.render(0) },
      { id: 'delay-again', value: shape.render(delays[1]) },
      { id: 'zero-again', value: shape.render(0) },
    ],
    oracle: { kind: 'timing', delays_ms: [delays[0] * 1000, delays[1] * 1000] },
  }));
}

function arithmeticCases(
  checkClass: 'ssti' | 'cmdi',
  point: ActivePoint,
  base: string,
  random: ActiveRandom
): ActiveCase[] {
  const shapes: readonly { variant: string; render: (left: number, right: number) => string }[] =
    checkClass === 'ssti'
      ? [
          { variant: 'double-brace', render: (left, right) => `{{${left}*${right}}}` },
          { variant: 'dollar-brace', render: (left, right) => `\${${left}*${right}}` },
          { variant: 'erb', render: (left, right) => `<%= ${left}*${right} %>` },
          { variant: 'hash-brace', render: (left, right) => `#{${left}*${right}}` },
        ]
      : [
          { variant: 'semicolon', render: (left, right) => `;echo $((${left}*${right}))` },
          { variant: 'pipe', render: (left, right) => `|echo $((${left}*${right}))` },
          { variant: 'and', render: (left, right) => `&&echo $((${left}*${right}))` },
          { variant: 'newline', render: (left, right) => `\necho $((${left}*${right}))` },
          { variant: 'windows', render: (left, right) => `&set /a ${left}*${right}` },
        ];
  const technique = checkClass === 'ssti' ? 'ssti-arithmetic' : 'cmdi-arithmetic';
  return shapes.map((shape) => {
    const first = factors(random);
    const second = factors(random);
    return {
      id: caseId(technique, shape.variant, point),
      check_class: checkClass,
      technique,
      variant: shape.variant,
      point,
      base,
      primary: [{ id: 'first', value: `${base}${shape.render(first.left, first.right)}` }],
      confirm: [{ id: 'second', value: `${base}${shape.render(second.left, second.right)}` }],
      oracle: { kind: 'arithmetic', products: [first.product, second.product] },
    };
  });
}

export interface ActiveExposedFile {
  readonly id: string;
  /** The exact path, from the origin root. */
  readonly path: string;
  readonly name: string;
  readonly severity: RedteamFindingInput['severity'];
  /** Whether the file is normally served as an HTML page. */
  readonly html: boolean;
  /** Every group must have one of its strings in the lower-cased body. */
  readonly signature: readonly (readonly string[])[];
}

/**
 * Files that must never be served. Each is recognised by content that only the real file has, so
 * an application that answers every path with the same page is never reported.
 */
export const ACTIVE_EXPOSED_FILES: readonly ActiveExposedFile[] = [
  {
    id: 'git-config',
    path: '/.git/config',
    name: 'Git repository configuration',
    severity: 'medium',
    html: false,
    signature: [['[core]'], ['repositoryformatversion', '[remote ', 'bare =']],
  },
  {
    id: 'env-file',
    path: '/.env',
    name: 'Environment file',
    severity: 'high',
    html: false,
    signature: [['=']],
  },
  {
    id: 'svn-database',
    path: '/.svn/wc.db',
    name: 'Subversion working copy database',
    severity: 'medium',
    html: false,
    signature: [['sqlite format 3']],
  },
  {
    id: 'htpasswd',
    path: '/.htpasswd',
    name: 'Password file',
    severity: 'high',
    html: false,
    signature: [[':$apr1$', ':{sha}', ':$2y$', ':$2a$', ':$6$']],
  },
  {
    id: 'aws-credentials',
    path: '/.aws/credentials',
    name: 'Cloud credentials file',
    severity: 'critical',
    html: false,
    signature: [['aws_access_key_id'], ['aws_secret_access_key']],
  },
  {
    id: 'private-key',
    path: '/id_rsa',
    name: 'Private key',
    severity: 'critical',
    html: false,
    signature: [['-----begin'], ['private key-----']],
  },
  {
    id: 'npmrc',
    path: '/.npmrc',
    name: 'Package registry credentials',
    severity: 'high',
    html: false,
    signature: [['_authtoken=', '_auth=', '_password=']],
  },
  {
    id: 'docker-config',
    path: '/.docker/config.json',
    name: 'Container registry credentials',
    severity: 'high',
    html: false,
    signature: [['"auths"'], ['"auth"']],
  },
  {
    id: 'git-credentials',
    path: '/.git-credentials',
    name: 'Git credential store',
    severity: 'critical',
    html: false,
    signature: [['https://', 'http://'], ['@']],
  },
  {
    id: 'database-dump',
    path: '/backup.sql',
    name: 'Database dump',
    severity: 'high',
    html: false,
    signature: [['create table'], ['insert into']],
  },
  {
    id: 'database-dump-2',
    path: '/dump.sql',
    name: 'Database dump',
    severity: 'high',
    html: false,
    signature: [['create table'], ['insert into']],
  },
  {
    id: 'wordpress-config-backup',
    path: '/wp-config.php.bak',
    name: 'Application configuration backup',
    severity: 'high',
    html: false,
    signature: [['db_password'], ['db_name']],
  },
  {
    id: 'rails-database-config',
    path: '/config/database.yml',
    name: 'Database configuration',
    severity: 'high',
    html: false,
    signature: [['adapter:'], ['password:']],
  },
  {
    id: 'web-config',
    path: '/web.config',
    name: 'Server configuration file',
    severity: 'medium',
    html: false,
    signature: [['<configuration'], ['<system.web', '<connectionstrings', '<appsettings']],
  },
  {
    id: 'spring-env',
    path: '/actuator/env',
    name: 'Application environment endpoint',
    severity: 'high',
    html: false,
    signature: [['"propertysources"']],
  },
  {
    id: 'php-info',
    path: '/phpinfo.php',
    name: 'PHP configuration page',
    severity: 'medium',
    html: true,
    signature: [['phpinfo()'], ['php version']],
  },
  {
    id: 'apache-status',
    path: '/server-status',
    name: 'Web server status page',
    severity: 'low',
    html: true,
    signature: [['apache server status'], ['server uptime', 'total accesses']],
  },
  {
    id: 'go-profiler',
    path: '/debug/pprof/',
    name: 'Runtime profiler',
    severity: 'medium',
    html: true,
    signature: [['types of profiles available'], ['goroutine']],
  },
  {
    id: 'elmah',
    path: '/elmah.axd',
    name: 'Application error log',
    severity: 'medium',
    html: true,
    signature: [['error log for'], ['elmah']],
  },
  {
    id: 'ds-store',
    path: '/.DS_Store',
    name: 'Directory metadata file',
    severity: 'low',
    html: false,
    signature: [['bud1']],
  },
];

const ENV_LINE = /^[A-Za-z][A-Za-z0-9_]{1,60}=[^\n]{0,2000}$/;
const CREDENTIAL_URL_LINE = /^https?:\/\/[^\s:@/]{1,200}:[^\s@/]{1,500}@[^\s/]{1,300}/;

/** Whether a response is the named file and not an error page or a catch-all answer. */
export function exposedFileMatches(
  file: ActiveExposedFile,
  observation: ActiveObservation
): boolean {
  if (observation.status !== 200 || observation.body.length === 0) return false;
  // A configuration file served as an HTML page is a page about it, not the file.
  const servedAsHtml = (observation.headers['content-type'] ?? '').toLowerCase().includes('html');
  if (servedAsHtml !== file.html) return false;
  const lower = observation.body.toLowerCase();
  // An HTML document is a page, whatever content type it was sent with.
  const start = lower.trimStart();
  if (!file.html && (start.startsWith('<!doctype html') || start.startsWith('<html'))) return false;
  if (!file.signature.every((group) => group.some((needle) => lower.includes(needle))))
    return false;
  if (file.id !== 'env-file' && file.id !== 'git-credentials') return true;
  const lines = observation.body
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));
  if (lines.length === 0 || lines.length > 2000) return false;
  if (file.id === 'git-credentials') return lines.every((line) => CREDENTIAL_URL_LINE.test(line));
  // An environment file is assignments and comments, nothing else.
  return (
    lines.length >= 2 &&
    lines.every((line) => ENV_LINE.test(line.startsWith('export ') ? line.slice(7) : line))
  );
}

/** The sensitive file a surface location names, if it names one exactly. */
export function exposedFileAt(location: string): ActiveExposedFile | undefined {
  let path = location;
  if (/^https?:\/\//i.test(location)) {
    try {
      path = new URL(location).pathname;
    } catch {
      return undefined;
    }
  }
  const cut = path.search(/[?#]/);
  const bare = cut === -1 ? path : path.slice(0, cut);
  return ACTIVE_EXPOSED_FILES.find((file) => file.path === bare);
}

function exposedFileCase(file: ActiveExposedFile): ActiveCase {
  return {
    id: caseId('exposure-file', file.id, null),
    check_class: 'exposure',
    technique: 'exposure-file',
    variant: file.id,
    point: null,
    base: '',
    primary: [{ id: 'first' }],
    confirm: [{ id: 'second' }],
    oracle: { kind: 'exposed-file', file: file.id },
  };
}

/** The case that tests one sensitive path of an origin. The caller sends the request there. */
export function activeExposedFileCase(file: ActiveExposedFile): ActiveCase {
  return exposedFileCase(file);
}

/**
 * The test cases for one injection point of one check class. `point` is null for a check that
 * tests the surface as a whole.
 */
export function activeCases(
  checkClass: RedteamActiveClass,
  point: ActivePoint | null,
  base: string,
  random: ActiveRandom,
  location?: string,
  options: ActiveCaseOptions = {}
): ActiveCase[] {
  const delays = options.delays ?? REDTEAM_ACTIVE_TIMING_SECONDS;
  if (checkClass === 'exposure') {
    const file = location === undefined ? undefined : exposedFileAt(location);
    // A surface that names a sensitive file asks one question: is the file served? A
    // cross-origin test of a path that should answer 404 would say nothing.
    if (file !== undefined) return [exposedFileCase(file)];
    const origins: [string, string] = [
      `https://${random.token()}.cors-check.invalid`,
      `https://${random.token()}.cors-check.invalid`,
    ];
    return [
      {
        id: caseId('cors-credentialed', 'reflected-origin', null),
        check_class: 'exposure',
        technique: 'cors-credentialed',
        variant: 'reflected-origin',
        point: null,
        base: '',
        primary: [{ id: 'first', headers: { origin: origins[0] } }],
        confirm: [{ id: 'second', headers: { origin: origins[1] } }],
        oracle: { kind: 'cors', origins },
      },
      {
        id: caseId('cors-credentialed', 'null-origin', null),
        check_class: 'exposure',
        technique: 'cors-credentialed',
        variant: 'null-origin',
        point: null,
        base: '',
        primary: [{ id: 'first', headers: { origin: 'null' } }],
        confirm: [{ id: 'second', headers: { origin: 'null' } }],
        oracle: { kind: 'cors', origins: ['null', 'null'] },
      },
    ];
  }
  if (point === null) return [];
  if (checkClass === 'sqli') {
    const cases: ActiveCase[] = [];
    for (const quote of [
      { variant: 'single-quote', mark: "'" },
      { variant: 'double-quote', mark: '"' },
    ]) {
      cases.push({
        id: caseId('sqli-error', quote.variant, point),
        check_class: 'sqli',
        technique: 'sqli-error',
        variant: quote.variant,
        point,
        base,
        primary: [
          { id: 'break', value: `${base}${quote.mark}` },
          { id: 'balanced', value: `${base}${quote.mark}${quote.mark}` },
        ],
        confirm: [{ id: 'break-again', value: `${base}${quote.mark}` }],
        oracle: { kind: 'sql-error' },
      });
    }
    const first = random.int(2, 8);
    const second = first + random.int(11, 80);
    cases.push({
      id: caseId('sqli-boolean', 'string', point),
      check_class: 'sqli',
      technique: 'sqli-boolean',
      variant: 'string',
      point,
      base,
      primary: [
        { id: 'true', value: `${base}' AND '${first}'='${first}` },
        { id: 'false', value: `${base}' AND '${first}'='${first + 1}` },
      ],
      confirm: [
        { id: 'true-again', value: `${base}' AND '${second}'='${second}` },
        { id: 'false-again', value: `${base}' AND '${second}'='${second + 1}` },
        { id: 'base-again', value: base },
      ],
      oracle: { kind: 'sql-boolean' },
    });
    if (isNumericText(base)) {
      cases.push({
        id: caseId('sqli-boolean', 'numeric', point),
        check_class: 'sqli',
        technique: 'sqli-boolean',
        variant: 'numeric',
        point,
        base,
        primary: [
          { id: 'true', value: `${base} AND ${first}=${first}` },
          { id: 'false', value: `${base} AND ${first}=${first + 1}` },
        ],
        confirm: [
          { id: 'true-again', value: `${base} AND ${second}=${second}` },
          { id: 'false-again', value: `${base} AND ${second}=${second + 1}` },
          { id: 'base-again', value: base },
        ],
        oracle: { kind: 'sql-boolean' },
      });
    }
    // Last, so that a parameter which an answer already proved is never asked to wait.
    if (options.timing === true) cases.push(...timingCases('sqli', point, base, random, delays));
    return cases;
  }
  if (checkClass === 'xss') {
    const tag: [string, string] = [`pnx${random.token()}`, `pnx${random.token()}`];
    const double: [string, string] = [`pnx${random.token()}`, `pnx${random.token()}`];
    const single: [string, string] = [`pnx${random.token()}`, `pnx${random.token()}`];
    return [
      {
        id: caseId('xss-reflected', 'tag', point),
        check_class: 'xss',
        technique: 'xss-reflected',
        variant: 'tag',
        point,
        base,
        primary: [{ id: 'first', value: `${base}<${tag[0]}>` }],
        confirm: [{ id: 'second', value: `${base}<${tag[1]}>` }],
        oracle: { kind: 'html-tag', markers: tag },
      },
      {
        id: caseId('xss-reflected', 'double-quoted-attribute', point),
        check_class: 'xss',
        technique: 'xss-reflected',
        variant: 'double-quoted-attribute',
        point,
        base,
        primary: [{ id: 'first', value: `${base}" ${double[0]}="1` }],
        confirm: [{ id: 'second', value: `${base}" ${double[1]}="1` }],
        oracle: { kind: 'html-attribute', markers: double, quote: '"' },
      },
      {
        id: caseId('xss-reflected', 'single-quoted-attribute', point),
        check_class: 'xss',
        technique: 'xss-reflected',
        variant: 'single-quoted-attribute',
        point,
        base,
        primary: [{ id: 'first', value: `${base}' ${single[0]}='1` }],
        confirm: [{ id: 'second', value: `${base}' ${single[1]}='1` }],
        oracle: { kind: 'html-attribute', markers: single, quote: "'" },
      },
    ];
  }
  if (checkClass === 'ssti') return arithmeticCases(checkClass, point, base, random);
  if (checkClass === 'cmdi')
    return [
      ...arithmeticCases(checkClass, point, base, random),
      ...(options.timing === true ? timingCases('cmdi', point, base, random, delays) : []),
    ];
  if (checkClass === 'path-traversal') {
    const up = '../'.repeat(8);
    const files: readonly { variant: string; value: string; file: 'passwd' | 'win-ini' }[] = [
      { variant: 'parent-directories', value: `${up}etc/passwd`, file: 'passwd' },
      { variant: 'absolute', value: '/etc/passwd', file: 'passwd' },
      { variant: 'nested-dots', value: `${'....//'.repeat(8)}etc/passwd`, file: 'passwd' },
      { variant: 'encoded', value: `${'..%2f'.repeat(8)}etc%2fpasswd`, file: 'passwd' },
      { variant: 'windows', value: `${'..\\'.repeat(8)}windows\\win.ini`, file: 'win-ini' },
    ];
    // The control names a file that cannot exist, in the same place. A page that shows the
    // file's content for that name too is showing text about the file, not reading it.
    const missing = random.token();
    return files.map((entry) => ({
      id: caseId('traversal-file', entry.variant, point),
      check_class: 'path-traversal',
      technique: 'traversal-file',
      variant: entry.variant,
      point,
      base,
      primary: [{ id: 'first', value: entry.value }],
      confirm: [
        { id: 'second', value: entry.value },
        {
          id: 'control',
          value:
            entry.file === 'passwd'
              ? entry.value.replace(/passwd$/, `passwd-${missing}`)
              : entry.value.replace(/win\.ini$/, `win-${missing}.ini`),
        },
      ],
      oracle: { kind: 'file-signature', file: entry.file },
    }));
  }
  if (checkClass === 'ssrf') {
    // The payload is an address of the target itself, so nothing leaves the scope: a target
    // that fetches it shows one of its own pages. The control is a path that cannot exist,
    // and the second probe carries a query that no cache has an answer for.
    const origin = options.origin;
    if (origin === undefined) return [];
    return [
      {
        id: caseId('ssrf-response', 'own-origin', point),
        check_class: 'ssrf',
        technique: 'ssrf-response',
        variant: 'own-origin',
        point,
        base,
        primary: [{ id: 'first', value: `${origin}/` }],
        confirm: [
          {
            id: 'control',
            value: `${origin}/.panoptes-control-${random.token()}${random.token()}`,
          },
          { id: 'second', value: `${origin}/?${random.token()}` },
        ],
        oracle: { kind: 'fetched-page' },
      },
    ];
  }
  const shapes: readonly { variant: string; render: (host: string) => string }[] = [
    { variant: 'absolute', render: (host) => `https://${host}/` },
    { variant: 'scheme-relative', render: (host) => `//${host}/` },
    { variant: 'backslash', render: (host) => `/\\${host}/` },
  ];
  return shapes.map((shape) => {
    const hosts: [string, string] = [
      `${random.token()}.redirect-check.invalid`,
      `${random.token()}.redirect-check.invalid`,
    ];
    return {
      id: caseId('redirect-external', shape.variant, point),
      check_class: 'open-redirect',
      technique: 'redirect-external',
      variant: shape.variant,
      point,
      base,
      primary: [{ id: 'first', value: shape.render(hosts[0]) }],
      confirm: [{ id: 'second', value: shape.render(hosts[1]) }],
      oracle: { kind: 'redirect', hosts },
    };
  });
}

/** The requests one case can cost, used to keep a run inside its request budget. */
export function activeCaseCost(testCase: ActiveCase): number {
  return testCase.primary.length + testCase.confirm.length;
}

// Each pattern is text that a database driver writes and that a template, a JSON parser or a
// search page does not: "syntax error" alone is not one of them.
const SQL_ERROR_SIGNATURES: readonly { engine: string; patterns: readonly RegExp[] }[] = [
  {
    engine: 'SQLite',
    patterns: [
      /sqlite_error/,
      /sqlite3\.operationalerror/,
      /sqlite3::sqlexception/,
      /unrecognized token: "/,
      /near "[^"\n]{0,120}": syntax error/,
    ],
  },
  {
    engine: 'PostgreSQL',
    patterns: [
      /syntax error at or near "/,
      /unterminated quoted string at or near/,
      /pg::syntaxerror/,
      /org\.postgresql\.util\.psqlexception/,
    ],
  },
  {
    engine: 'MySQL',
    patterns: [
      /you have an error in your sql syntax/,
      /check the manual that corresponds to your (?:mysql|mariadb)/,
      /mysqlsyntaxerrorexception/,
    ],
  },
  {
    engine: 'SQL Server',
    patterns: [
      /unclosed quotation mark after the character string/,
      /incorrect syntax near '[^'\n]{0,120}'/,
      /microsoft ole db provider for sql server/,
    ],
  },
  {
    engine: 'Oracle',
    patterns: [/ora-00933/, /ora-01756/, /ora-00921/, /quoted string not properly terminated/],
  },
];

/** The database engine whose error text a body shows, or null. */
export function sqlErrorEngine(body: string): string | null {
  const lower = body.toLowerCase();
  for (const signature of SQL_ERROR_SIGNATURES)
    if (signature.patterns.some((pattern) => pattern.test(lower))) return signature.engine;
  return null;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const UUID_TOKEN = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const TIME_TOKEN =
  /[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2})?(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:?[0-9]{2})?/g;
const HEX_TOKEN = /\b[0-9a-f]{16,}\b/gi;
const NUMBER_TOKEN = /\b[0-9]{6,}\b/g;

/**
 * A comparable form of a response: its status and body with the sent values (and their common
 * encodings) removed and volatile tokens masked. Two responses that differ only by an echoed
 * payload, an identifier or a timestamp compare equal.
 */
export function activeFingerprint(
  observation: ActiveObservation,
  sent: string | readonly string[]
): string {
  let body = observation.body;
  const forms = new Set<string>();
  for (const value of typeof sent === 'string' ? [sent] : sent) {
    if (value.length === 0) continue;
    forms.add(value);
    // Percent-encoding as JavaScript writes it and as stricter encoders do (PHP and Java also
    // escape the apostrophe and the brackets), with "+" for a space, in either case of the hex.
    const loose = encodeURIComponent(value);
    const strict = loose.replace(
      /[!'()*]/g,
      (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`
    );
    for (const encoded of [loose, strict])
      for (const spaced of [encoded, encoded.replaceAll('%20', '+')]) {
        forms.add(spaced);
        forms.add(spaced.replace(/%[0-9A-F]{2}/g, (escape) => escape.toLowerCase()));
      }
    const html = escapeHtml(value);
    forms.add(html);
    // The apostrophe has three more spellings: PHP writes &#039;, Python &#x27;, XML &apos;.
    for (const apostrophe of ['&#039;', '&#x27;', '&apos;'])
      forms.add(html.replaceAll('&#39;', apostrophe));
    forms.add(JSON.stringify(value).slice(1, -1));
  }
  for (const form of [...forms].sort((left, right) => right.length - left.length))
    body = body.replaceAll(form, '');
  body = body
    .replace(UUID_TOKEN, '#u')
    .replace(TIME_TOKEN, '#t')
    .replace(HEX_TOKEN, '#h')
    .replace(NUMBER_TOKEN, '#n');
  return `${observation.status}\n${body}`;
}

function isHtml(observation: ActiveObservation): boolean {
  const type = (observation.headers['content-type'] ?? '').toLowerCase();
  return type.includes('text/html') || type.includes('application/xhtml');
}

const RAW_TEXT_ELEMENTS: ReadonlySet<string> = new Set([
  'script',
  'style',
  'textarea',
  'title',
  'xmp',
  'noembed',
  'noframes',
  // With scripting on, as in an ordinary browser, the content of noscript is text.
  'noscript',
  'iframe',
  'plaintext',
]);

type Span = readonly [number, number];

interface MarkupContexts {
  /** Where a "<" does not start an element: comments, raw-text content, quoted attribute values. */
  readonly inert: readonly Span[];
  /** Start tags, from their "<" to just after their ">". */
  readonly tags: readonly Span[];
  /** The offsets at which a start tag begins, and where a quoted attribute value ends. */
  readonly tagStarts: ReadonlySet<number>;
  readonly valueEnds: ReadonlySet<number>;
}

function tagNameCharacter(code: number): boolean {
  return (code >= 97 && code <= 122) || (code >= 48 && code <= 57) || code === 45 || code === 58;
}

let lastBody: string | null = null;
let lastContexts: MarkupContexts | null = null;

/**
 * Reads an HTML body the way a browser's tokenizer does, far enough to say where reflected text
 * is markup: which "<" start a tag, which text is a comment or the content of a raw-text
 * element, and which text is a quoted attribute value. One pass; every search moves forward.
 * It is not a browser. Where it cannot tell, the callers treat a reflection as undecided.
 */
function markupContexts(body: string): MarkupContexts {
  if (lastBody === body && lastContexts !== null) return lastContexts;
  // Only ASCII letters are lowered. Full lowercasing can change the length of a string, and
  // every offset here must be an offset into the body itself.
  const lower = body.replace(/[A-Z]+/g, (letters) => letters.toLowerCase());
  const length = lower.length;
  const inert: [number, number][] = [];
  const tags: [number, number][] = [];
  const tagStarts = new Set<number>();
  const valueEnds = new Set<number>();
  // A comment ends at "-->" or "--!>". One forward search finds the first of the two.
  const commentEnd = /--!?>/g;
  let at = 0;
  while (at < length) {
    const open = lower.indexOf('<', at);
    if (open === -1) break;
    if (lower.startsWith('<!--', open)) {
      let close: number;
      // "<!-->" and "<!--->" are empty comments.
      if (lower.startsWith('>', open + 4)) close = open + 5;
      else if (lower.startsWith('->', open + 4)) close = open + 6;
      else {
        commentEnd.lastIndex = open + 4;
        const match = commentEnd.exec(lower);
        close = match === null ? length : match.index + match[0].length;
      }
      inert.push([open, close]);
      at = close;
      continue;
    }
    const first = lower.charCodeAt(open + 1);
    // "<!" that opens no comment (a doctype, a CDATA marker in HTML content) and "<?" are
    // bogus comments: everything up to the next ">" is comment text.
    if (first === 33 || first === 63) {
      const end = lower.indexOf('>', open + 2);
      const close = end === -1 ? length : end + 1;
      inert.push([open, close]);
      at = close;
      continue;
    }
    let endTag = false;
    if (first === 47) {
      const second = lower.charCodeAt(open + 2);
      if (!(second >= 97 && second <= 122)) {
        // "</" before anything but a letter is a bogus comment as well.
        const end = lower.indexOf('>', open + 2);
        const close = end === -1 ? length : end + 1;
        inert.push([open, close]);
        at = close;
        continue;
      }
      endTag = true;
    } else if (!(first >= 97 && first <= 122)) {
      // A "<" that is text.
      at = open + 1;
      continue;
    }
    let index = open + (endTag ? 2 : 1);
    const nameStart = index;
    while (index < length && tagNameCharacter(lower.charCodeAt(index))) index += 1;
    const name = lower.slice(nameStart, index);
    // The rest of the tag. A quote opens a value only right after "=", as in a browser; a
    // value without a closing quote takes the rest of the document with it. An end tag is
    // read the same way, and nothing inside it is markup.
    const values: [number, number][] = [];
    const ends: number[] = [];
    let afterEquals = false;
    let close = -1;
    while (index < length) {
      const character = lower[index]!;
      if (character === '>') {
        close = index + 1;
        break;
      }
      if ((character === '"' || character === "'") && afterEquals) {
        const end = lower.indexOf(character, index + 1);
        if (end === -1) {
          values.push([index + 1, length]);
          break;
        }
        values.push([index + 1, end]);
        ends.push(end);
        index = end + 1;
        afterEquals = false;
        continue;
      }
      if (character === '=') afterEquals = true;
      else if (!isSpace(character)) afterEquals = false;
      index += 1;
    }
    if (endTag) {
      const stop = close === -1 ? length : close;
      inert.push([open, stop]);
      at = stop;
      continue;
    }
    tagStarts.add(open);
    inert.push(...values);
    for (const end of ends) valueEnds.add(end);
    if (close === -1) {
      tags.push([open, length]);
      break;
    }
    tags.push([open, close]);
    if (!RAW_TEXT_ELEMENTS.has(name)) {
      at = close;
      continue;
    }
    const rawEnd = name === 'plaintext' ? -1 : lower.indexOf(`</${name}`, close);
    const stop = rawEnd === -1 ? length : rawEnd;
    inert.push([close, stop]);
    at = stop;
  }
  lastBody = body;
  lastContexts = { inert, tags, tagStarts, valueEnds };
  return lastContexts;
}

function within(spans: readonly Span[], index: number): boolean {
  // Spans are in document order and do not overlap, so a binary search finds the candidate.
  let low = 0;
  let high = spans.length - 1;
  while (low <= high) {
    const middle = (low + high) >> 1;
    const span = spans[middle]!;
    if (index < span[0]) high = middle - 1;
    else if (index >= span[1]) low = middle + 1;
    else return true;
  }
  return false;
}

/** Whether the tag, for example "<pnxabc>", was read as a start tag somewhere in the body. */
function parsedAsMarkup(body: string, tag: string): boolean {
  const contexts = markupContexts(body);
  for (let found = body.indexOf(tag); found >= 0; found = body.indexOf(tag, found + 1))
    if (contexts.tagStarts.has(found) && !within(contexts.inert, found)) return true;
  return false;
}

/** Whether the needle occurs where this reading of the page says markup is not parsed. */
function reflectedInert(body: string, needle: string): boolean {
  const contexts = markupContexts(body);
  for (let found = body.indexOf(needle); found >= 0; found = body.indexOf(needle, found + 1))
    if (
      within(contexts.inert, found) ||
      (within(contexts.tags, found) && !contexts.tagStarts.has(found))
    )
      return true;
  return false;
}

/**
 * Whether the marker broke out of a quoted attribute value: the reflected quote is the one that
 * closed a value inside a start tag, so the marker after it became an attribute of that tag.
 * The same characters in text content, or in a value that did not end there, prove nothing.
 */
function attributeBreakout(body: string, marker: string, quote: '"' | "'"): boolean {
  const needle = `${quote} ${marker}=${quote}1`;
  const contexts = markupContexts(body);
  for (let found = body.indexOf(needle); found >= 0; found = body.indexOf(needle, found + 1))
    if (contexts.valueEnds.has(found) && within(contexts.tags, found)) return true;
  return false;
}

const PASSWD_SIGNATURE = /root:[^:\n]{0,64}:0:0:/;

function hasFileSignature(body: string, file: 'passwd' | 'win-ini'): boolean {
  if (file === 'passwd') return PASSWD_SIGNATURE.test(body);
  const lower = body.toLowerCase();
  return lower.includes('[fonts]') && lower.includes('[extensions]');
}

function redirectHost(observation: ActiveObservation): string | null {
  if (observation.status < 300 || observation.status > 399) return null;
  const location = observation.headers.location;
  if (location === undefined || location.length === 0) return null;
  try {
    return new URL(location, 'https://redirect-base.invalid').hostname.toLowerCase();
  } catch {
    return null;
  }
}

export type ActiveFacts = Readonly<Record<string, string | number | boolean>>;

export interface ActiveScreening {
  readonly outcome: 'candidate' | 'resisted' | 'inconclusive';
  readonly reason: string;
  readonly facts: ActiveFacts;
}

export interface ActiveEvaluation {
  readonly verdict: 'vulnerable' | 'resisted' | 'inconclusive';
  readonly reason: string;
  readonly facts: ActiveFacts;
}

export type ActiveObservations = Readonly<Record<string, ActiveObservation | undefined>>;

const MISSING = 'A probe request did not complete.';
const TRUNCATED = 'A response was truncated before the signal could be ruled out.';

function resisted(reason: string, facts: ActiveFacts = {}): ActiveScreening {
  return { outcome: 'resisted', reason, facts };
}
/**
 * The reasons that say a page shows the signal of a class without any payload. They are about
 * the page and not about one case, so they also speak about a template match on that page: a
 * template reads no baseline and cannot tell such a page from a weakness.
 */
export const ACTIVE_BASELINE_SIGNAL_REASONS = [
  'The baseline response already shows database error text.',
  'The baseline response already contains the file signature.',
] as const;

/**
 * What the note of a check says when one of those reasons left it open. The note is written
 * anew each time a run settles the check, so it speaks for the run that produced the check's
 * current state and for no earlier one.
 */
export const ACTIVE_BASELINE_SIGNAL_NOTE =
  'The benign answer shows the signal of this class without any payload.';

function inconclusive(reason: string, facts: ActiveFacts = {}): ActiveScreening {
  return { outcome: 'inconclusive', reason, facts };
}
function candidate(reason: string, facts: ActiveFacts): ActiveScreening {
  return { outcome: 'candidate', reason, facts };
}

function stableBaseline(baselines: readonly ActiveObservation[], base: string): string | null {
  if (baselines.length < 2) return null;
  const first = activeFingerprint(baselines[0]!, base);
  return baselines.every((entry) => activeFingerprint(entry, base) === first) ? first : null;
}

function probeValue(testCase: ActiveCase, id: string): string {
  const probe = [...testCase.primary, ...testCase.confirm].find((entry) => entry.id === id);
  return probe?.value ?? '';
}

/** A status with which a target turns a request away before the application judges its input. */
function turnedAway(status: number): boolean {
  return status === 401 || status === 403 || status === 407 || status === 429 || status === 503;
}

/**
 * Why a response cannot carry negative evidence, or null when it can. "The control does not
 * show the signal" counts only for a complete, decoded answer that the application gave
 * itself. A cut body may hide the signal behind the cut, an undecoded body was not read, and
 * a throttle or a refusal is the answer of a filter, whatever the benign request got: a
 * handler that sometimes refuses the benign request is no better a witness.
 */
export function activeControlUnusable(control: ActiveObservation): string | null {
  if (control.undecoded === true) return 'arrived in a content encoding that was not decoded';
  if (control.truncated) return 'was cut at the size limit';
  if (turnedAway(control.status)) return `was turned away with HTTP ${control.status}`;
  return null;
}

/**
 * The same for the benign answers that a proof compares with: every one must have been read
 * whole and decoded, and none may be a throttle or a refusal.
 */
function unreadBaseline(baselines: readonly ActiveObservation[]): boolean {
  return baselines.some(
    (entry) => entry.truncated || entry.undecoded === true || turnedAway(entry.status)
  );
}

/**
 * Why response times on this surface cannot carry a delay proof, or null when they can. The
 * benign answers must have been timed and must be quick: next to an answer that takes half the
 * delay by itself, a wait of that length shows nothing.
 */
export function activeTimingUnusable(
  baselines: readonly ActiveObservation[],
  delayMs: number
): string | null {
  if (baselines.length === 0) return 'No baseline response was recorded.';
  if (baselines.some((entry) => entry.elapsed_ms === undefined))
    return 'The response time of the benign request was not measured.';
  const slowest = Math.max(...baselines.map((entry) => entry.elapsed_ms ?? 0));
  if (slowest > delayMs / 2)
    return `The benign request takes ${Math.round(slowest)} ms without any payload, which is too long for a delay of ${delayMs} ms to show.`;
  return null;
}

/** The share of a requested delay that an answer must take to count as delayed. */
const DELAY_REACHED = 0.95;

/**
 * What the controls of a delay case say so far: the same payload with a delay of zero, before
 * and after the longer delay. A control that is slow, or that a filter answered, decides the
 * case against a finding whatever the other probes show.
 */
function delayControls(
  delayMs: number,
  observations: ActiveObservations
): { readonly failure: { reason: string; facts: ActiveFacts } | null; readonly slowest: number } {
  let slowest = 0;
  for (const control of [observations.zero, observations['zero-again']]) {
    if (control === undefined) continue;
    const unusable = activeControlUnusable(control);
    if (unusable !== null)
      return {
        failure: {
          reason: `The same payload without a delay ${unusable}, so it does not show that the time comes from the delay.`,
          facts: { control_status: control.status },
        },
        slowest,
      };
    slowest = Math.max(slowest, control.elapsed_ms ?? 0);
  }
  if (slowest > delayMs / 2)
    return {
      failure: {
        reason:
          'The same payload without a delay is slow as well, so the time does not come from the delay.',
        facts: { control_ms: Math.round(slowest) },
      },
      slowest,
    };
  return { failure: null, slowest };
}

/**
 * Whether the controls that came back so far already decide a delay case against a finding.
 * A caller asks this before it sends the longer delay, so that a target which is slow for
 * another reason is not asked to wait again.
 */
export function activeDelayRefuted(
  testCase: ActiveCase,
  observations: ActiveObservations
): boolean {
  const oracle = testCase.oracle;
  return (
    oracle.kind === 'timing' && delayControls(oracle.delays_ms[0], observations).failure !== null
  );
}

/** A piece of a page that is long enough to be told from other text. */
const MARKER_MIN = 24;
const MARKER_MAX = 160;
/** The pieces of a start page that are compared with the benign answers, longest first. */
const MARKER_CANDIDATES = 200;

const JSON_ESCAPES: Readonly<Record<string, string>> = {
  '"': '"',
  '\\': '\\',
  '/': '/',
  b: '\b',
  f: '\f',
  n: '\n',
  r: '\r',
  t: '\t',
};

/**
 * The forms in which an application may show a page that it fetched: as it is, with its markup
 * escaped for HTML, or as a JSON string. A copy that was encoded on the way is still a copy.
 */
function shownForms(body: string): string[] {
  const forms = [body];
  if (body.includes('&'))
    forms.push(
      body
        .replace(/&#(x[0-9a-f]{1,6}|[0-9]{1,7});/gi, (whole, code: string) => {
          const point =
            code[0] === 'x' || code[0] === 'X' ? parseInt(code.slice(1), 16) : Number(code);
          return point > 0 && point <= 0x10ffff ? String.fromCodePoint(point) : whole;
        })
        .replaceAll('&lt;', '<')
        .replaceAll('&gt;', '>')
        .replaceAll('&quot;', '"')
        .replaceAll('&apos;', "'")
        .replaceAll('&amp;', '&')
    );
  if (body.includes('\\'))
    forms.push(
      body.replace(
        /\\u([0-9a-fA-F]{4})|\\(["\\/bfnrt])/g,
        (_whole, hex: string | undefined, simple: string | undefined) =>
          hex === undefined
            ? (JSON_ESCAPES[simple ?? ''] ?? '')
            : String.fromCharCode(parseInt(hex, 16))
      )
    );
  return forms;
}

/** How many of the markers an answer shows, in the form that shows the most of them. */
function markersShown(body: string, markers: readonly string[]): number {
  let most = 0;
  for (const form of shownForms(body))
    most = Math.max(most, markers.filter((marker) => form.includes(marker)).length);
  return most;
}

function pagePieces(body: string): string[] {
  const pieces: string[] = [];
  // A line break or the start of a tag ends a piece, so a page on one line has pieces too.
  for (const raw of body.split(/[\r\n<]+/)) {
    const piece = raw.trim();
    if (piece.length >= MARKER_MIN) pieces.push(piece.slice(0, MARKER_MAX));
  }
  return pieces;
}

/**
 * The text by which a copy of the target's start page is recognized in an answer, or the
 * reason why there is none. The start page is read twice by the run itself. A piece counts
 * only when both readings show it, so that a nonce or a clock on the page is left out, and
 * only when the benign answer of the tested page does not show it already.
 */
function referenceMarkers(
  observations: ActiveObservations,
  baselines: readonly ActiveObservation[]
): readonly string[] | string {
  const readings = [observations.reference, observations['reference-again']];
  for (const reading of readings) {
    if (reading === undefined)
      return 'The start page of the target was not read, so a copy of it would not be recognized.';
    if (
      reading.status < 200 ||
      reading.status >= 300 ||
      reading.truncated ||
      reading.undecoded === true
    )
      return `The start page of the target could not be read whole (HTTP ${reading.status}), so a copy of it would not be recognized.`;
  }
  const again = new Set(pagePieces(readings[1]?.body ?? ''));
  // The start page is the target's text and can be long. Only a bounded number of its pieces,
  // the longest, is compared with the benign answers, so that the comparison stays cheap.
  const candidates = [...new Set(pagePieces(readings[0]?.body ?? ''))]
    .filter((piece) => again.has(piece))
    .sort((left, right) => right.length - left.length || (left < right ? -1 : 1))
    .slice(0, MARKER_CANDIDATES);
  const pieces: string[] = [];
  for (const piece of candidates) {
    if (baselines.some((entry) => entry.body.includes(piece))) continue;
    pieces.push(piece);
    if (pieces.length === 3) break;
  }
  if (pieces.length === 0)
    return 'The start page of the target has no text that the tested page does not show for a benign value, so a copy of it would not be recognized.';
  return pieces;
}

/**
 * Why the two readings of the start page cannot serve as the reference, or null when they
 * can. A caller asks this before it sends the probe: without a reference the answer could
 * decide nothing, and an application that follows a redirect of its start page would be sent
 * to wherever that redirect leads.
 */
export function activeReferenceUnusable(
  observations: ActiveObservations,
  baselines: readonly ActiveObservation[]
): string | null {
  const markers = referenceMarkers(observations, baselines);
  return typeof markers === 'string' ? markers : null;
}

const UNREAD_BASELINE =
  'A benign response was cut at the size limit, not decoded, throttled or refused, so it does not show that the page is free of the signal.';

/**
 * Why "resisted" would say nothing about the application: the benign request never reached a
 * working handler, the target throttled or refused a probe, or a body could not be read. A
 * check that such a case decided would be a pass for a payload that nothing evaluated.
 */
function notEvaluated(
  testCase: ActiveCase,
  baselines: readonly ActiveObservation[],
  observations: ActiveObservations
): ActiveScreening | null {
  const oracle = testCase.oracle;
  // The sweep of sensitive paths has no benign request: each path is its own question.
  if (oracle.kind === 'exposed-file') return null;
  const probes = Object.values(observations).filter(
    (entry): entry is ActiveObservation => entry !== undefined
  );
  if ([...baselines, ...probes].some((entry) => entry.undecoded === true))
    return inconclusive('A response arrived in a content encoding that was not decoded.');
  // A redirecting endpoint answers a benign value with a redirect; every other handler with 2xx.
  const ceiling = oracle.kind === 'redirect' ? 400 : 300;
  const served = baselines.find((entry) => entry.status >= 200 && entry.status < ceiling);
  if (served === undefined)
    return inconclusive(
      `The benign request was answered with HTTP ${baselines[0]?.status ?? 0}, so the check did not reach a working handler.`,
      { baseline_status: baselines[0]?.status ?? 0 }
    );
  for (const probe of probes) {
    if (!turnedAway(probe.status) || baselines.some((entry) => entry.status === probe.status))
      continue;
    return inconclusive(
      probe.status === 429 || probe.status === 503
        ? `The target throttled a probe or was unavailable (HTTP ${probe.status}), so the payload was not evaluated.`
        : `The target refused a probe (HTTP ${probe.status}) that it answers for a benign value, so the application did not evaluate the payload.`,
      { probe_status: probe.status }
    );
  }
  return null;
}

/**
 * Judges the primary probes of a case. Only a candidate is worth the confirmation requests; a
 * status code, a changed length or a reflected value alone never makes one. "Resisted" means
 * that the application evaluated the payloads and showed no signal, and nothing less.
 */
export function screenActiveCase(
  testCase: ActiveCase,
  baselines: readonly ActiveObservation[],
  observations: ActiveObservations
): ActiveScreening {
  const screening = screenProbes(testCase, baselines, observations);
  if (screening.outcome !== 'resisted') return screening;
  return notEvaluated(testCase, baselines, observations) ?? screening;
}

function screenProbes(
  testCase: ActiveCase,
  baselines: readonly ActiveObservation[],
  observations: ActiveObservations
): ActiveScreening {
  const oracle = testCase.oracle;
  if (baselines.length === 0) return inconclusive('No baseline response was recorded.');
  if (oracle.kind === 'timing') {
    const delayMs = oracle.delays_ms[0];
    const unusable = activeTimingUnusable(baselines, delayMs);
    if (unusable !== null) return inconclusive(unusable);
    const delayed = observations.delay;
    if (delayed === undefined) return inconclusive(MISSING);
    if (delayed.elapsed_ms === undefined)
      return inconclusive('The response time of the probe was not measured.');
    const elapsed = Math.round(delayed.elapsed_ms);
    if (delayed.elapsed_ms < delayMs * DELAY_REACHED)
      return resisted('The response did not take the delay that the payload asked for.', {
        status: delayed.status,
        elapsed_ms: elapsed,
      });
    // A filter that holds a request before it refuses it did not run the payload.
    const unevaluated = notEvaluated(testCase, baselines, observations);
    if (unevaluated !== null) return unevaluated;
    return candidate('The response took as long as the delay that the payload asked for.', {
      status: delayed.status,
      delay_ms: delayMs,
      elapsed_ms: elapsed,
    });
  }
  if (oracle.kind === 'fetched-page') {
    const markers = referenceMarkers(observations, baselines);
    if (typeof markers === 'string') return inconclusive(markers);
    const fetched = observations.first;
    if (fetched === undefined) return inconclusive(MISSING);
    const shown = markersShown(fetched.body, markers);
    if (shown < markers.length) {
      if (fetched.truncated) return inconclusive(TRUNCATED);
      // Some of the text came back and some did not: not the copy that a fetch would show,
      // and not an answer that shows nothing of it either.
      if (shown > 0)
        return inconclusive(
          'The response shows part of the text of the start page of the target, which is not the whole copy that a fetch would show.',
          { status: fetched.status, lines_matched: shown }
        );
      // An application that fails only for the address of the target may have tried to fetch
      // it. This class sees a fetch only when its answer is shown.
      if (fetched.status >= 500 && !baselines.some((entry) => entry.status >= 500))
        return inconclusive(
          'The address of the target itself caused a server error that a benign value does not cause, so the application may have tried to fetch it without showing the answer.',
          { status: fetched.status }
        );
      return resisted('The response does not show the text of the start page of the target.', {
        status: fetched.status,
      });
    }
    if (unreadBaseline(baselines)) return inconclusive(UNREAD_BASELINE);
    const unevaluated = notEvaluated(testCase, baselines, observations);
    if (unevaluated !== null) return unevaluated;
    return candidate(
      'The response shows the text of the start page of the target, which the tested page does not show for a benign value.',
      { status: fetched.status, lines_matched: markers.length }
    );
  }
  if (oracle.kind === 'sql-error') {
    const broken = observations.break;
    const balanced = observations.balanced;
    if (broken === undefined || balanced === undefined) return inconclusive(MISSING);
    if (baselines.some((entry) => sqlErrorEngine(entry.body) !== null))
      return inconclusive(ACTIVE_BASELINE_SIGNAL_REASONS[0]);
    const engine = sqlErrorEngine(broken.body);
    if (engine === null) {
      const baselineFailed = baselines.some((entry) => entry.status >= 500);
      if (broken.status >= 500 && balanced.status < 500 && !baselineFailed)
        return inconclusive(
          'An unbalanced quote caused a server error and a balanced quote did not, without database error text.',
          { broken_status: broken.status, balanced_status: balanced.status }
        );
      if (broken.truncated) return inconclusive(TRUNCATED);
      return resisted('A quote did not produce database error text.', {
        broken_status: broken.status,
      });
    }
    // A balanced pair of quotes is a valid string. If it fails the same way, the error is not
    // about the quote that this check added.
    if (sqlErrorEngine(balanced.body) !== null)
      return inconclusive('An unbalanced and a balanced quote both produced database error text.', {
        engine,
        broken_status: broken.status,
        balanced_status: balanced.status,
      });
    // That the balanced pair and the benign answers are silent is half of this proof. It
    // counts only for answers that were read whole and that the application gave itself.
    const unusable = activeControlUnusable(balanced);
    if (unusable !== null)
      return inconclusive(
        `The answer to the balanced quotes ${unusable}, so it does not show that the error comes from the added quote.`,
        { engine, broken_status: broken.status, balanced_status: balanced.status }
      );
    if (unreadBaseline(baselines)) return inconclusive(UNREAD_BASELINE);
    return candidate(
      'An unbalanced quote produced database error text; a balanced quote and the baseline do not show it.',
      { engine, broken_status: broken.status, balanced_status: balanced.status }
    );
  }
  if (oracle.kind === 'sql-boolean') {
    const truthy = observations.true;
    const falsy = observations.false;
    if (truthy === undefined || falsy === undefined) return inconclusive(MISSING);
    const baseline = stableBaseline(baselines, testCase.base);
    if (baseline === null)
      return inconclusive('The baseline response is not stable between two requests.');
    if (truthy.truncated || falsy.truncated || baselines.some((entry) => entry.truncated))
      return inconclusive(TRUNCATED);
    const trueSame =
      activeFingerprint(truthy, [probeValue(testCase, 'true'), testCase.base]) === baseline;
    const falseSame =
      activeFingerprint(falsy, [probeValue(testCase, 'false'), testCase.base]) === baseline;
    if (!trueSame || falseSame)
      return resisted('A true and a false condition did not change the response differently.', {
        true_matches_baseline: trueSame,
        false_matches_baseline: falseSame,
      });
    // A throttle, a filter or a server error also changes the response. That is a difference
    // in who answered, not in what the query returned.
    if (
      (turnedAway(falsy.status) || falsy.status >= 500) &&
      !baselines.some((entry) => entry.status === falsy.status)
    )
      return inconclusive(
        `The false condition was answered with HTTP ${falsy.status}, which is not a difference in query results.`,
        { true_status: truthy.status, false_status: falsy.status }
      );
    return candidate(
      'A true condition kept the baseline response and a false condition changed it.',
      { true_status: truthy.status, false_status: falsy.status }
    );
  }
  const first = observations.first;
  if (first === undefined) return inconclusive(MISSING);
  if (oracle.kind === 'arithmetic') {
    const product = oracle.products[0];
    if (baselines.some((entry) => entry.body.includes(product)))
      return inconclusive('The baseline response already contains the expected number.');
    if (!first.body.includes(product)) {
      if (first.truncated) return inconclusive(TRUNCATED);
      return resisted('The arithmetic expression was not evaluated.', { status: first.status });
    }
    return candidate('The response contains the product of two random numbers.', {
      status: first.status,
      product,
    });
  }
  if (oracle.kind === 'html-tag' || oracle.kind === 'html-attribute') {
    const marker = oracle.markers[0];
    const found =
      oracle.kind === 'html-tag'
        ? parsedAsMarkup(first.body, `<${marker}>`)
        : attributeBreakout(first.body, marker, oracle.quote);
    if (!found) {
      if (first.truncated) return inconclusive(TRUNCATED);
      // The markup came back unencoded, but only where this reading of the page says it is
      // not parsed as markup. That reading is not a browser's, and text in a script can often
      // be broken out of, so this is for a person to look at, not a pass.
      const raw =
        oracle.kind === 'html-tag' ? `<${marker}>` : `${oracle.quote} ${marker}=${oracle.quote}1`;
      if (reflectedInert(first.body, raw))
        return inconclusive(
          'The markup is reflected unencoded inside a script, a comment or another place that was not read as markup here.',
          { status: first.status, reflected: true }
        );
      return resisted('The markup characters were encoded, removed or not reflected.', {
        status: first.status,
        reflected: first.body.includes(marker),
      });
    }
    if (!isHtml(first))
      return resisted('The value is reflected unencoded, but not in an HTML response.', {
        status: first.status,
        content_type: first.headers['content-type'] ?? '',
      });
    return candidate('Markup characters are reflected unencoded in an HTML response.', {
      status: first.status,
      content_security_policy: first.headers['content-security-policy'] !== undefined,
    });
  }
  if (oracle.kind === 'file-signature') {
    if (baselines.some((entry) => hasFileSignature(entry.body, oracle.file)))
      return inconclusive(ACTIVE_BASELINE_SIGNAL_REASONS[1]);
    if (!hasFileSignature(first.body, oracle.file)) {
      if (first.truncated) return inconclusive(TRUNCATED);
      return resisted('The response does not contain the system file signature.', {
        status: first.status,
      });
    }
    if (unreadBaseline(baselines)) return inconclusive(UNREAD_BASELINE);
    return candidate('The response contains the signature of a system file.', {
      status: first.status,
      file: oracle.file,
    });
  }
  if (oracle.kind === 'redirect') {
    const host = redirectHost(first);
    if (host !== oracle.hosts[0])
      return resisted('The response did not redirect to the supplied external host.', {
        status: first.status,
      });
    return candidate('The response redirects to the supplied external host.', {
      status: first.status,
    });
  }
  if (oracle.kind === 'exposed-file') {
    const file = ACTIVE_EXPOSED_FILES.find((entry) => entry.id === oracle.file);
    if (file === undefined || !exposedFileMatches(file, first)) {
      if (first.truncated && first.status === 200) return inconclusive(TRUNCATED);
      return resisted('The path does not serve the sensitive file.', { status: first.status });
    }
    return candidate(`The path serves a file with the content of a ${file.name.toLowerCase()}.`, {
      status: first.status,
      file: file.id,
    });
  }
  const allowed = first.headers['access-control-allow-origin'];
  const credentials = (first.headers['access-control-allow-credentials'] ?? '').toLowerCase();
  if (allowed !== oracle.origins[0] || credentials !== 'true')
    return resisted('The supplied origin was not allowed with credentials.', {
      status: first.status,
      allow_origin_present: allowed !== undefined,
    });
  return candidate('The supplied origin is allowed together with credentials.', {
    status: first.status,
  });
}

/**
 * Judges a candidate after its confirmation probes. A signal that does not reproduce with fresh
 * values is inconclusive, never vulnerable.
 */
export function confirmActiveCase(
  testCase: ActiveCase,
  baselines: readonly ActiveObservation[],
  observations: ActiveObservations
): ActiveEvaluation {
  const screening = screenActiveCase(testCase, baselines, observations);
  if (screening.outcome !== 'candidate')
    return { verdict: screening.outcome, reason: screening.reason, facts: screening.facts };
  const oracle = testCase.oracle;
  const unreproduced = (facts: ActiveFacts = {}): ActiveEvaluation => ({
    verdict: 'inconclusive',
    reason: 'The signal did not reproduce with fresh values.',
    facts: { ...screening.facts, ...facts },
  });
  const vulnerable = (facts: ActiveFacts = {}): ActiveEvaluation => ({
    verdict: 'vulnerable',
    reason: `${screening.reason} The signal reproduced with fresh values.`,
    facts: { ...screening.facts, ...facts, reproduced: true },
  });
  if (oracle.kind === 'timing') {
    const [delayMs, secondMs] = oracle.delays_ms;
    const controls = delayControls(delayMs, observations);
    if (controls.failure !== null)
      return {
        verdict: 'inconclusive',
        reason: controls.failure.reason,
        facts: { ...screening.facts, ...controls.failure.facts },
      };
    const first = observations.delay;
    const again = observations['delay-again'];
    if (
      first?.elapsed_ms === undefined ||
      again?.elapsed_ms === undefined ||
      observations.zero?.elapsed_ms === undefined ||
      observations['zero-again']?.elapsed_ms === undefined
    )
      return unreproduced();
    const second = { second_delay_ms: secondMs, second_elapsed_ms: Math.round(again.elapsed_ms) };
    if (again.elapsed_ms < secondMs * DELAY_REACHED) return unreproduced(second);
    // The time must follow the number: a page that is slow by itself takes as long for both.
    if (again.elapsed_ms - first.elapsed_ms < (secondMs - delayMs) / 2)
      return unreproduced({ ...second, follows_delay: false });
    if (turnedAway(again.status)) return unreproduced(second);
    return vulnerable({ ...second, control_ms: Math.round(controls.slowest) });
  }
  if (oracle.kind === 'fetched-page') {
    const markers = referenceMarkers(observations, baselines);
    const control = observations.control;
    const again = observations.second;
    if (typeof markers === 'string' || control === undefined || again === undefined)
      return unreproduced();
    const shows = (entry: ActiveObservation): boolean =>
      markersShown(entry.body, markers) === markers.length;
    if (shows(control))
      return {
        verdict: 'inconclusive',
        reason:
          'A path that cannot exist is answered with the same text, so the page shows the start page whatever it is asked for and did not fetch it.',
        facts: { ...screening.facts, control_shows_page: true },
      };
    const unusable = activeControlUnusable(control);
    if (unusable !== null)
      return {
        verdict: 'inconclusive',
        reason: `The answer for a path that cannot exist ${unusable}, so it does not rule out a page that always shows the start page.`,
        facts: { ...screening.facts, control_status: control.status },
      };
    return shows(again) ? vulnerable({ control_shows_page: false }) : unreproduced();
  }
  if (oracle.kind === 'sql-error') {
    const again = observations['break-again'];
    if (again === undefined) return unreproduced();
    return sqlErrorEngine(again.body) === null ? unreproduced() : vulnerable();
  }
  if (oracle.kind === 'sql-boolean') {
    const truthy = observations['true-again'];
    const falsy = observations['false-again'];
    const firstFalse = observations.false;
    const baseline = stableBaseline(baselines, testCase.base);
    if (
      truthy === undefined ||
      falsy === undefined ||
      firstFalse === undefined ||
      baseline === null
    )
      return unreproduced();
    if (truthy.truncated || falsy.truncated) return unreproduced();
    const trueSame =
      activeFingerprint(truthy, [probeValue(testCase, 'true-again'), testCase.base]) === baseline;
    const falseFingerprint = activeFingerprint(falsy, [
      probeValue(testCase, 'false-again'),
      testCase.base,
    ]);
    const sameFalse =
      falseFingerprint ===
      activeFingerprint(firstFalse, [probeValue(testCase, 'false'), testCase.base]);
    if (!trueSame || falseFingerprint === baseline || !sameFalse)
      return unreproduced({ false_responses_match: sameFalse });
    // The benign request once more, after the pairs: a page that changed by itself in the
    // meantime would explain the difference as well.
    const baseAgain = observations['base-again'];
    if (baseAgain === undefined || activeFingerprint(baseAgain, testCase.base) !== baseline)
      return unreproduced({ baseline_still_matches: false });
    return vulnerable({ baseline_still_matches: true });
  }
  const second = observations.second;
  if (second === undefined) return unreproduced();
  if (oracle.kind === 'arithmetic') {
    if (baselines.some((entry) => entry.body.includes(oracle.products[1]))) return unreproduced();
    return second.body.includes(oracle.products[1]) ? vulnerable() : unreproduced();
  }
  if (oracle.kind === 'html-tag')
    return isHtml(second) && parsedAsMarkup(second.body, `<${oracle.markers[1]}>`)
      ? vulnerable()
      : unreproduced();
  if (oracle.kind === 'html-attribute')
    return isHtml(second) && attributeBreakout(second.body, oracle.markers[1], oracle.quote)
      ? vulnerable()
      : unreproduced();
  if (oracle.kind === 'file-signature') {
    if (!hasFileSignature(second.body, oracle.file)) return unreproduced();
    const control = observations.control;
    if (control === undefined) return unreproduced();
    if (hasFileSignature(control.body, oracle.file))
      return {
        verdict: 'inconclusive',
        reason:
          'A file name that cannot exist shows the same content, so the response is text about the file and not the file.',
        facts: { ...screening.facts, control_shows_signature: true },
      };
    // A control that was cut, not decoded, throttled or refused does not show that a file
    // name that cannot exist stays silent. A plain "not found" does.
    const unusable = activeControlUnusable(control);
    if (unusable !== null)
      return {
        verdict: 'inconclusive',
        reason: `The answer for a file name that cannot exist ${unusable}, so it does not rule out a page that always shows this content.`,
        facts: { ...screening.facts, control_status: control.status },
      };
    return vulnerable({ control_shows_signature: false });
  }
  if (oracle.kind === 'redirect')
    return redirectHost(second) === oracle.hosts[1] ? vulnerable() : unreproduced();
  if (oracle.kind === 'exposed-file') {
    const file = ACTIVE_EXPOSED_FILES.find((entry) => entry.id === oracle.file);
    return file !== undefined && exposedFileMatches(file, second) ? vulnerable() : unreproduced();
  }
  const allowed = second.headers['access-control-allow-origin'];
  const credentials = (second.headers['access-control-allow-credentials'] ?? '').toLowerCase();
  return allowed === oracle.origins[1] && credentials === 'true' ? vulnerable() : unreproduced();
}

interface FindingText {
  readonly name: string;
  readonly severity: RedteamFindingInput['severity'];
  readonly confidence: RedteamFindingInput['confidence'];
  readonly impact: string;
  readonly remediation: string;
  readonly limits: string;
}

const FINDING_TEXT: Readonly<Record<RedteamActiveTechnique, FindingText>> = {
  'sqli-error': {
    name: 'SQL injection',
    severity: 'high',
    confidence: 'confirmed',
    impact:
      'Input reaches a database query as SQL text. An attacker who can send this parameter can usually read or change data the application user can reach. This test proved only that the query syntax can be broken.',
    remediation:
      'Bind this value as a query parameter or use a query builder that does so. Do not build SQL text from request input, and do not return database error text to clients.',
    limits:
      'No data was read and no statement was added; the payload was a single quote character.',
  },
  'sqli-boolean': {
    name: 'SQL injection (boolean differential)',
    severity: 'high',
    confidence: 'likely',
    impact:
      'A condition supplied in this parameter changes which rows the query returns, which indicates that the value is evaluated as SQL. An attacker could use the same behaviour to infer stored data one condition at a time.',
    remediation:
      'Bind this value as a query parameter or use a query builder that does so. Do not build SQL text from request input.',
    limits:
      'The payloads only narrowed the existing query with AND conditions. No data was read, no OR condition was used and nothing was delayed.',
  },
  'sqli-time': {
    name: 'SQL injection (time-based, blind)',
    severity: 'high',
    confidence: 'likely',
    impact:
      'A condition supplied in this parameter made the database wait, which indicates that the value is evaluated as SQL although the response shows no sign of it. An attacker could use the same behaviour to infer stored data one condition at a time.',
    remediation:
      'Bind this value as a query parameter or use a query builder that does so. Do not build SQL text from request input.',
    limits:
      'The payloads asked the database to wait once per statement, first for the shorter and then for the longer time, and only narrowed the existing query with AND conditions. No data was read, no OR condition, second statement or comment was used.',
  },
  'xss-reflected': {
    name: 'Reflected HTML injection (cross-site scripting)',
    severity: 'medium',
    confidence: 'likely',
    impact:
      'Markup sent in this parameter is written into an HTML page unencoded. A crafted link can therefore add elements or attributes to the page seen by another user. Script execution in a browser was not demonstrated and depends on the page context and any content security policy.',
    remediation:
      'Encode this value for the HTML context it is written into (element text or attribute value), preferably with the template engine default encoding, and keep a restrictive content security policy.',
    limits: 'The payload was an inert marker element or attribute; no script was sent.',
  },
  'ssti-arithmetic': {
    name: 'Server-side template injection',
    severity: 'high',
    confidence: 'confirmed',
    impact:
      'An expression sent in this parameter was evaluated by a server-side template or expression engine. Depending on the engine this commonly leads to reading server data or running code.',
    remediation:
      'Never compile request input as a template. Pass it to the template as data, and use a logic-less or sandboxed engine where user-supplied templates are a requirement.',
    limits: 'The payload multiplied two random integers; nothing else was evaluated.',
  },
  'traversal-file': {
    name: 'Path traversal',
    severity: 'high',
    confidence: 'confirmed',
    impact:
      'This parameter selects a file outside the intended directory. An attacker could read configuration, source code or credentials that the application process can read.',
    remediation:
      'Resolve the requested name against the intended base directory and reject any result outside it, or map identifiers to files instead of accepting paths.',
    limits:
      'One world-readable system file was requested and only its signature was compared; its content was not stored.',
  },
  'redirect-external': {
    name: 'Open redirect',
    severity: 'low',
    confidence: 'confirmed',
    impact:
      'This parameter sends the browser to any external site. Attackers use such links for phishing under the trusted host name and to leak tokens carried in the redirect.',
    remediation:
      'Redirect only to relative paths or to an allowlist of hosts, and reject scheme-relative and backslash forms.',
    limits:
      'The redirect target was a name under the reserved .invalid domain and was not followed.',
  },
  'cmdi-arithmetic': {
    name: 'Operating system command injection',
    severity: 'critical',
    confidence: 'confirmed',
    impact:
      'Input in this parameter was interpreted by a command shell. An attacker could run commands as the application process.',
    remediation:
      'Do not pass request input to a shell. Call the program directly with an argument array, and validate the value against a strict allowlist.',
    limits:
      'The payload asked the shell to print the product of two random integers; no other command was sent.',
  },
  'cmdi-time': {
    name: 'Operating system command injection (time-based, blind)',
    severity: 'critical',
    confidence: 'likely',
    impact:
      'Input in this parameter made a command shell wait, which indicates that the shell interprets the value although the response shows no output. An attacker could run commands as the application process.',
    remediation:
      'Do not pass request input to a shell. Call the program directly with an argument array, and validate the value against a strict allowlist.',
    limits:
      'The payloads asked the shell to sleep, first for the shorter and then for the longer time; no other command was sent.',
  },
  'ssrf-response': {
    name: 'Server-side request forgery',
    severity: 'high',
    confidence: 'confirmed',
    impact:
      'The application fetched an address of its own origin that was supplied in this parameter, and showed the answer. Whether it also fetches internal services, cloud metadata or other hosts that only the server can reach was not tested and needs further validation. Where it does, an attacker can read what those answer.',
    remediation:
      'Do not fetch addresses taken from request input. Where a fetch is the feature, allow only a fixed list of hosts, resolve the name once and refuse private, loopback and link-local addresses, and do not follow redirects.',
    limits:
      'The payload was the address of the start page of the tested application itself, and of a path of it that cannot exist. No other host and no internal address was requested, and the fetched text was not stored.',
  },
  'exposure-file': {
    name: 'Sensitive file exposed',
    severity: 'medium',
    confidence: 'confirmed',
    impact:
      'A file that holds configuration, source history or credentials is served to anyone who requests its path. Depending on the file, an attacker can read secrets, reconstruct source code or learn how the system is built.',
    remediation:
      'Remove the file from the web root or deny access to it in the web server, and rotate any credential it contained. Review the deployment so that repository metadata, backups and configuration are never published.',
    limits:
      'The file was requested twice and only recognised by its structure; its content was not stored.',
  },
  'cors-credentialed': {
    name: 'Cross-origin access with credentials for any origin',
    severity: 'medium',
    confidence: 'confirmed',
    impact:
      'The response allows an arbitrary origin to read it with the user credentials. A malicious site could read this response for a signed-in visitor.',
    remediation:
      'Allow credentials only for an explicit allowlist of trusted origins. Never reflect the request Origin header or allow the null origin together with credentials.',
    limits:
      'The test sent an Origin header under the reserved .invalid domain and read only the response headers.',
  },
};

export interface ActiveFindingContext {
  readonly method: string;
  /** The surface location as stored; never a resolved URL with a query string. */
  readonly location: string;
  readonly authenticated: boolean;
  /** True when the benign value of the tested parameter was read from a hidden or password field. */
  readonly base_sensitive?: boolean;
}

function printable(value: string): string {
  return JSON.stringify(value);
}

function cutText(value: string, max: number): string {
  return value.length <= max ? value : `${value.slice(0, max - 3)}...`;
}

/** The severity a confirmed case of this technique is reported with. */
export function activeSeverity(technique: RedteamActiveTechnique): RedteamFindingInput['severity'] {
  return FINDING_TEXT[technique].severity;
}

/** The candidate finding for a case that `confirmActiveCase` judged vulnerable. */
export function activeFinding(
  testCase: ActiveCase,
  evaluation: ActiveEvaluation,
  context: ActiveFindingContext
): RedteamFindingInput {
  const file =
    testCase.oracle.kind === 'exposed-file'
      ? ACTIVE_EXPOSED_FILES.find(
          (entry) => entry.id === (testCase.oracle as { file: string }).file
        )
      : undefined;
  const base = FINDING_TEXT[testCase.technique];
  const text =
    file === undefined ? base : { ...base, name: `${file.name} exposed`, severity: file.severity };
  const where =
    testCase.point === null
      ? `${context.method} ${context.location}`
      : `${context.method} ${context.location}, ${testCase.point.in} parameter ${printable(testCase.point.name)}`;
  const steps: string[] = [
    `Catalog ${REDTEAM_ACTIVE_CATALOG_VERSION}, technique ${testCase.technique} (${testCase.variant}).`,
    `Target: ${where}. ${context.authenticated ? 'Sent with the selected test principal.' : 'Sent without credentials.'}`,
    'Every other declared parameter kept its benign base value.',
  ];
  // The benign value of the tested parameter may have been read from the application: a token
  // in a hidden field, a session value. A finding is stored, filed and exported, so such a
  // value is not written into it. The same test decides as for a stored example value.
  const benign = testCase.base;
  const hidden =
    testCase.point !== null &&
    benign.length > 0 &&
    (context.base_sensitive === true ||
      activeExampleValue({ name: testCase.point.name, in: 'query', value: benign }) === null);
  const shown = (value: string): string =>
    hidden && value.startsWith(benign) ? `<observed value>${value.slice(benign.length)}` : value;
  if (hidden)
    steps.push(
      'The benign value of this parameter was read from the application and is written as <observed value>.'
    );
  const probes = [...testCase.primary, ...testCase.confirm];
  probes.forEach((probe, index) => {
    const detail =
      probe.value !== undefined
        ? `set the parameter to ${printable(shown(probe.value))}`
        : probe.headers?.origin !== undefined
          ? `send the header Origin: ${probe.headers.origin}`
          : 'request the path as it is';
    steps.push(`${index + 1}. Request "${probe.id}": ${detail}.`);
  });
  steps.push(`Observed: ${evaluation.reason}`);
  const facts = Object.entries(evaluation.facts)
    .map(([name, value]) => `${name}=${String(value)}`)
    .join(', ');
  if (facts.length > 0) steps.push(`Recorded facts: ${facts}.`);
  steps.push(text.limits);
  return {
    title: cutText(
      testCase.point === null
        ? `${text.name} at ${context.method} ${context.location}`
        : `${text.name} in ${context.method} ${context.location} (${testCase.point.in} parameter ${testCase.point.name})`,
      500
    ),
    severity: text.severity,
    confidence: text.confidence,
    reproduction: cutText(steps.join('\n'), 10_000),
    impact: text.impact,
    remediation: text.remediation,
  };
}

export interface ActiveDiscoveredParam {
  readonly name: string;
  readonly in: 'query' | 'form';
  readonly value: string;
  /** True for the value of a hidden or password field. It is used in the run and never kept. */
  readonly sensitive?: boolean;
}

export interface ActiveDiscovered {
  readonly method: 'GET' | 'POST';
  /** Path only, never a query string. */
  readonly path: string;
  readonly params: readonly ActiveDiscoveredParam[];
}

interface HtmlTag {
  readonly name: string;
  readonly closing: boolean;
  readonly attributes: ReadonlyMap<string, string>;
}

const MAX_TAG_CHARS = 4096;

function isSpace(character: string): boolean {
  return character === ' ' || character === '\n' || character === '\t' || character === '\r';
}

function isNameCharacter(character: string): boolean {
  return /^[A-Za-z0-9_:.-]$/.test(character);
}

function decodeEntities(value: string): string {
  return value
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'")
    .replaceAll('&#x27;', "'")
    .replaceAll('&amp;', '&');
}

function parseAttributes(source: string): Map<string, string> {
  const attributes = new Map<string, string>();
  let index = 0;
  while (index < source.length && attributes.size < 40) {
    while (index < source.length && (isSpace(source[index]!) || source[index] === '/')) index += 1;
    let name = '';
    while (index < source.length && isNameCharacter(source[index]!)) {
      name += source[index]!;
      index += 1;
    }
    if (name.length === 0) {
      index += 1;
      continue;
    }
    while (index < source.length && isSpace(source[index]!)) index += 1;
    let value = '';
    if (source[index] === '=') {
      index += 1;
      while (index < source.length && isSpace(source[index]!)) index += 1;
      const quote = source[index];
      if (quote === '"' || quote === "'") {
        const end = source.indexOf(quote, index + 1);
        const stop = end === -1 ? source.length : end;
        value = source.slice(index + 1, stop);
        index = stop + 1;
      } else {
        const start = index;
        while (index < source.length && !isSpace(source[index]!)) index += 1;
        value = source.slice(start, index);
      }
    }
    const key = name.toLowerCase();
    if (!attributes.has(key)) attributes.set(key, decodeEntities(value));
  }
  return attributes;
}

/**
 * A single pass over the markup. The position of the next `>` is searched once and reused while
 * it is still ahead, so the cost stays linear even for markup made only of `<`.
 */
function htmlTags(html: string, limit: number): HtmlTag[] {
  const tags: HtmlTag[] = [];
  let position = 0;
  let close = -2;
  while (tags.length < limit) {
    const open = html.indexOf('<', position);
    if (open === -1) break;
    let index = open + 1;
    const closing = html[index] === '/';
    if (closing) index += 1;
    let name = '';
    while (index < html.length && name.length < 20 && /^[A-Za-z0-9]$/.test(html[index]!)) {
      name += html[index]!;
      index += 1;
    }
    if (name.length === 0) {
      position = open + 1;
      continue;
    }
    if (close < index) close = html.indexOf('>', index);
    if (close === -1) break;
    if (close - index > MAX_TAG_CHARS) {
      position = open + 1;
      continue;
    }
    tags.push({
      name: name.toLowerCase(),
      closing,
      attributes: closing ? new Map<string, string>() : parseAttributes(html.slice(index, close)),
    });
    position = close + 1;
  }
  return tags;
}

function sameOriginPath(reference: string, page: URL): URL | null {
  const trimmed = reference.trim();
  if (trimmed.length === 0 || trimmed.length > 2000 || trimmed.startsWith('#')) return null;
  let url: URL;
  try {
    url = new URL(trimmed, page);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  if (url.origin !== page.origin || url.username !== '' || url.password !== '') return null;
  return url;
}

function validParamName(name: string): boolean {
  return (
    name.length > 0 &&
    name.length <= 200 &&
    name.trim().length > 0 &&
    !name.includes('\0') &&
    !isMethodOverrideName(name)
  );
}

/**
 * Same-origin links and forms of an HTML page, with the parameter values the page itself uses.
 * Those values make realistic baselines; nothing here follows a link or submits a form.
 */
export function discoverActiveLinks(
  html: string,
  pageUrl: string,
  limit: number = REDTEAM_ACTIVE_LIMITS.maxDiscoveredPerPage
): ActiveDiscovered[] {
  let page: URL;
  try {
    page = new URL(pageUrl);
  } catch {
    return [];
  }
  const found = new Map<string, ActiveDiscovered>();
  const add = (entry: ActiveDiscovered): void => {
    if (found.size >= limit) return;
    const key = `${entry.method} ${entry.path} ${entry.params
      .map((param) => `${param.in}:${param.name}`)
      .sort()
      .join(',')}`;
    if (!found.has(key)) found.set(key, entry);
  };
  let form: { method: 'GET' | 'POST'; url: URL; params: ActiveDiscoveredParam[] } | null = null;
  const closeForm = (): void => {
    if (form === null) return;
    const inherited: ActiveDiscoveredParam[] =
      form.method === 'GET'
        ? []
        : [...form.url.searchParams.entries()]
            .filter(([name]) => validParamName(name))
            .slice(0, 20)
            .map(([name, value]) => ({ name, in: 'query' as const, value: value.slice(0, 200) }));
    add({ method: form.method, path: form.url.pathname, params: [...inherited, ...form.params] });
    form = null;
  };
  for (const tag of htmlTags(html.slice(0, REDTEAM_ACTIVE_LIMITS.maxBodyChars), 5000)) {
    if (tag.name === 'form') {
      closeForm();
      if (tag.closing) continue;
      const method = (tag.attributes.get('method') ?? 'get').toLowerCase();
      if (method !== 'get' && method !== 'post') continue;
      const url = sameOriginPath(tag.attributes.get('action') ?? page.pathname, page);
      if (url === null) continue;
      form = { method: method === 'post' ? 'POST' : 'GET', url, params: [] };
      continue;
    }
    if (tag.closing) continue;
    if (tag.name === 'a' || tag.name === 'area') {
      const href = tag.attributes.get('href');
      if (href === undefined) continue;
      const url = sameOriginPath(href, page);
      if (url === null) continue;
      add({
        method: 'GET',
        path: url.pathname,
        params: [...url.searchParams.entries()]
          .filter(([name]) => validParamName(name))
          .slice(0, 20)
          .map(([name, value]) => ({ name, in: 'query' as const, value: value.slice(0, 200) })),
      });
      continue;
    }
    if (
      form !== null &&
      (tag.name === 'input' || tag.name === 'select' || tag.name === 'textarea')
    ) {
      const name = tag.attributes.get('name');
      const type = (tag.attributes.get('type') ?? 'text').toLowerCase();
      if (name === undefined || !validParamName(name) || form.params.length >= 40) continue;
      if (type === 'submit' || type === 'button' || type === 'file' || type === 'image') continue;
      if (form.params.some((param) => param.name === name)) continue;
      form.params.push({
        name,
        in: form.method === 'POST' ? 'form' : 'query',
        value: (tag.attributes.get('value') ?? '').slice(0, 200),
        ...(type === 'hidden' || type === 'password' ? { sensitive: true } : {}),
      });
    }
  }
  closeForm();
  return [...found.values()];
}

/**
 * Matches a concrete path against a surface location template. Returns the value of each path
 * parameter, or null when the path is not an instance of the template.
 */
export function matchActiveLocation(template: string, path: string): Map<string, string> | null {
  let templatePath = template;
  if (/^https?:\/\//i.test(template)) {
    try {
      templatePath = decodeURI(new URL(template).pathname);
    } catch {
      return null;
    }
  }
  const cut = templatePath.search(/[?#]/);
  const left = (cut === -1 ? templatePath : templatePath.slice(0, cut)).split('/');
  const right = path.split('/');
  if (left.length !== right.length) return null;
  const values = new Map<string, string>();
  for (let index = 0; index < left.length; index += 1) {
    const expected = left[index]!;
    const actual = right[index]!;
    const placeholder = /^\{([A-Za-z0-9_.-]{1,200})\}$/.exec(expected);
    if (placeholder !== null) {
      if (actual.length === 0) return null;
      let decoded: string;
      try {
        decoded = decodeURIComponent(actual);
      } catch {
        return null;
      }
      values.set(placeholder[1]!, decoded);
    } else if (expected !== actual) return null;
  }
  return values;
}

/** A discovered link or form as a surface for human review. */
// A path segment that reads as an identifier, not as a name: a number, a UUID or a long
// hexadecimal string. "v2", "2026-01" and "report.pdf" are names.
const IDENTIFIER_SEGMENT =
  /^(?:[0-9]{1,20}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,64})$/i;
const MAX_INFERRED_PATH_PARAMS = 4;

/**
 * The route behind a concrete path that a crawl saw. A link shows "/api/ledger/42", never
 * "/api/ledger/{id}", so a segment that reads as an identifier becomes a path parameter with
 * the seen value as its example. Without this the identifier could never be tested, and every
 * record of one route would become a surface of its own.
 */
export function activeDiscoveredRoute(path: string): {
  location: string;
  params: { name: string; value: string }[];
} {
  const params: { name: string; value: string }[] = [];
  const segments = path.split('/').map((segment) => {
    if (params.length >= MAX_INFERRED_PATH_PARAMS || !IDENTIFIER_SEGMENT.test(segment))
      return segment;
    const name = params.length === 0 ? 'id' : `id${params.length + 1}`;
    params.push({ name, value: segment });
    return `{${name}}`;
  });
  return { location: segments.join('/'), params };
}

// Parameter names that usually carry a secret or a per-session value. Keeping such a value
// with a surface would store it, show it wherever surfaces are listed, and replay it later.
const SECRET_PARAM_NAME =
  /pass|pwd|secret|token|csrf|xsrf|auth|session|nonce|otp|jwt|bearer|credential|signature|api[-_]?key|(?:^|[-_.[])(?:key|code|sid|sig)(?:$|[-_.\]])/i;

/** Whether the text holds a NUL, another C0 control character or DEL. */
function hasControlCharacter(text: string): boolean {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

/**
 * The value of a discovered parameter that may be kept as its example, or null. Kept are short,
 * printable values that read as ordinary input. Left out are values of hidden and password
 * fields, of parameters whose name suggests a secret, and values that look like a token.
 */
export function activeExampleValue(param: ActiveDiscoveredParam): string | null {
  const value = param.value;
  if (param.sensitive === true || value.length === 0 || value.length > 72) return null;
  if (!value.isWellFormed() || hasControlCharacter(value)) return null;
  if (SECRET_PARAM_NAME.test(param.name)) return null;
  const tokenLike =
    value.length >= 20 &&
    /^[A-Za-z0-9+/_=.~-]+$/.test(value) &&
    /[A-Za-z]/.test(value) &&
    /[0-9]/.test(value);
  return tokenLike ? null : value;
}

const MAX_SURFACE_LOCATION = 2000;

export function activeDiscoveredSurface(entry: ActiveDiscovered): RedteamSurfaceInput {
  const route = activeDiscoveredRoute(entry.path);
  return {
    kind: 'route',
    // Cut after the identifiers became placeholders: a placeholder is longer than a digit.
    location: route.location.slice(0, MAX_SURFACE_LOCATION),
    method: entry.method,
    reach: 'unknown',
    params: [
      ...route.params.map((param) => ({
        name: param.name,
        in: 'path' as const,
        tags: [`example:${param.value}`],
      })),
      ...entry.params.slice(0, 100).map((param) => {
        const example = activeExampleValue(param);
        return {
          name: param.name,
          in: param.in,
          tags: example === null ? [] : [`example:${example}`],
        };
      }),
    ],
    tags: ['discovered'],
    note: 'Found in a response during active checks. Review before testing.',
    source: 'active-discovery',
  };
}

export interface ActiveDiscoveredAt extends ActiveDiscovered {
  /** The origin the entry was seen on, for example https://app.example.test. */
  readonly origin: string;
}

export interface ActiveDiscoveredDraft {
  readonly origin: string;
  readonly method: 'GET' | 'POST';
  readonly draft: RedteamSurfaceInput;
}

/**
 * The surfaces behind what a run discovered: one per method, origin and route, with the
 * parameters of every sighting of that route. A listing of two hundred records is one surface,
 * and a route seen once with "q" and once with "sort" has both. Everything here comes from a
 * target's responses, so each draft is checked against the surface schema, with its location
 * as it will be stored, and an entry that does not pass is counted and left out.
 */
export function activeDiscoveredSurfaces(
  entries: readonly ActiveDiscoveredAt[],
  baseOrigin: string | null,
  limit = 500
): { drafts: ActiveDiscoveredDraft[]; invalid: number } {
  const grouped = new Map<string, ActiveDiscoveredDraft>();
  let invalid = 0;
  for (const entry of entries) {
    // A location that is too long is left out, not cut: a cut path is another path.
    if (activeDiscoveredRoute(entry.path).location.length > MAX_SURFACE_LOCATION) {
      invalid += 1;
      continue;
    }
    const draft = activeDiscoveredSurface(entry);
    const key = `${entry.method} ${entry.origin} ${draft.location}`;
    const known = grouped.get(key);
    if (known === undefined) {
      if (grouped.size >= limit) continue;
      grouped.set(key, { origin: entry.origin, method: entry.method, draft });
      continue;
    }
    const params = [...known.draft.params];
    for (const param of draft.params) {
      const at = params.findIndex((held) => held.in === param.in && held.name === param.name);
      if (at === -1) {
        if (params.length < 100) params.push(param);
      } else if (params[at]!.tags.length === 0 && param.tags.length > 0) params[at] = param;
    }
    grouped.set(key, { ...known, draft: { ...known.draft, params } });
  }
  const drafts: ActiveDiscoveredDraft[] = [];
  for (const entry of grouped.values()) {
    const location =
      entry.origin === baseOrigin ? entry.draft.location : `${entry.origin}${entry.draft.location}`;
    const parsed = redteamSurfaceInputSchema.safeParse({ ...entry.draft, location });
    if (!parsed.success || location.length > MAX_SURFACE_LOCATION) {
      invalid += 1;
      continue;
    }
    drafts.push({ ...entry, draft: { ...entry.draft, location } });
  }
  return { drafts, invalid };
}

export const redteamActiveResultSchema = z.strictObject({
  check_id: z.guid(),
  surface_id: z.guid(),
  check_class: z.enum(REDTEAM_ACTIVE_CLASSES),
  verdict: z.enum(REDTEAM_ACTIVE_VERDICTS),
  technique: z.enum(REDTEAM_ACTIVE_TECHNIQUES).nullable(),
  requests: z.int().min(0),
  reason: z.string().max(1000),
});
export type RedteamActiveResult = z.output<typeof redteamActiveResultSchema>;
