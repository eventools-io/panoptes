// Temporary edge mitigation and root-cause remediation follow-up contracts.
// Non-negotiable invariant: a WAF or edge mitigation is ALWAYS a temporary control,
// NEVER a remediation. It does not fix root cause, does not close findings, and does not
// pause remediation SLA clocks. All operator/evidence text leaves storage wrapped as
// UntrustedText. Pure TypeScript with zero database, filesystem, or network side effects.

import { z } from 'zod';
import {
  ACTOR_KINDS,
  FINDING_STATUSES,
  SEVERITIES,
  type FindingStatus,
  type Severity,
} from './enums.js';
import { PanoptesError } from './errors.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const MITIGATION_CLASSIFICATION = 'temporary_mitigation' as const;
export type MitigationClassification = typeof MITIGATION_CLASSIFICATION;

export const MITIGATION_DISCLAIMER =
  'Temporary edge mitigation only. A WAF or edge rule reduces immediate external exposure while engineering implements a root-cause fix; it does not remediate underlying code or configuration defects, does not close this finding, and does not pause remediation SLA clocks. Start in audit/log mode, enforce a bounded expiry, and retire the rule after the underlying fix is verified.';

export const MITIGATION_KINDS = [
  'waf_rule',
  'rate_limit',
  'edge_block',
  'feature_flag',
  'network_acl',
] as const;
export type MitigationKind = (typeof MITIGATION_KINDS)[number];
export const mitigationKindSchema = z.enum(MITIGATION_KINDS);

export const NATIVE_WAF_PROVIDERS = [
  'cloudflare',
  'aws_waf',
  'modsecurity',
  'nginx',
  'cloud_armor',
] as const;
export type NativeWafProvider = (typeof NATIVE_WAF_PROVIDERS)[number];
export const nativeWafProviderSchema = z.enum(NATIVE_WAF_PROVIDERS);

export const WAF_PROVIDERS = [...NATIVE_WAF_PROVIDERS, 'other'] as const;
export type WafProvider = (typeof WAF_PROVIDERS)[number];
export const wafProviderSchema = z.enum(WAF_PROVIDERS);

export const MITIGATION_RULE_MODES = [
  'suggested',
  'audit_only',
  'enforcing',
  'retired',
  'rejected',
] as const;
export type MitigationRuleMode = (typeof MITIGATION_RULE_MODES)[number];
export const mitigationRuleModeSchema = z.enum(MITIGATION_RULE_MODES);

export const ACTIVE_MITIGATION_RULE_MODES = ['audit_only', 'enforcing'] as const;
export type ActiveMitigationRuleMode = (typeof ACTIVE_MITIGATION_RULE_MODES)[number];

export const FALSE_POSITIVE_RISKS = ['low', 'medium', 'high'] as const;
export type FalsePositiveRisk = (typeof FALSE_POSITIVE_RISKS)[number];
export const falsePositiveRiskSchema = z.enum(FALSE_POSITIVE_RISKS);

export const REMEDIATION_KINDS = [
  'code_fix',
  'dependency_upgrade',
  'config_hardening',
  'architecture_change',
  'secret_rotation',
] as const;
export type RemediationKind = (typeof REMEDIATION_KINDS)[number];
export const remediationKindSchema = z.enum(REMEDIATION_KINDS);

export const REMEDIATION_FOLLOWUP_STATUSES = [
  'open',
  'in_progress',
  'pr_opened',
  'awaiting_verification',
  'verified_fixed',
  'blocked',
  'cancelled',
] as const;
export type RemediationFollowupStatus = (typeof REMEDIATION_FOLLOWUP_STATUSES)[number];
export const remediationFollowupStatusSchema = z.enum(REMEDIATION_FOLLOWUP_STATUSES);

export const OPEN_REMEDIATION_FOLLOWUP_STATUSES = [
  'open',
  'in_progress',
  'pr_opened',
  'awaiting_verification',
  'blocked',
] as const;
export type OpenRemediationFollowupStatus = (typeof OPEN_REMEDIATION_FOLLOWUP_STATUSES)[number];

export const TERMINAL_REMEDIATION_FOLLOWUP_STATUSES = ['verified_fixed', 'cancelled'] as const;

export const REMEDIATION_FOLLOWUP_PRIORITIES = [
  'p0_immediate',
  'p1_urgent',
  'p2_scheduled',
  'p3_backlog',
] as const;
export type RemediationFollowupPriority = (typeof REMEDIATION_FOLLOWUP_PRIORITIES)[number];
export const remediationFollowupPrioritySchema = z.enum(REMEDIATION_FOLLOWUP_PRIORITIES);

export const MITIGATION_LIFECYCLE_ALERT_KINDS = [
  'expiring_soon',
  'expired_while_unfixed',
  'waf_cleanup_needed',
  'overdue_remediation_followup',
  'unpaired_mitigation',
] as const;
export type MitigationLifecycleAlertKind = (typeof MITIGATION_LIFECYCLE_ALERT_KINDS)[number];
export const mitigationLifecycleAlertKindSchema = z.enum(MITIGATION_LIFECYCLE_ALERT_KINDS);

/** Hard database ceiling (matches finding_mitigations_ttl_check: expires_at <= created_at + 90d). */
export const MITIGATION_MAX_TTL_DAYS_HARD = 90;

/** Severity-tiered maximum TTL ceilings for temporary mitigations. */
export const MITIGATION_TTL_CEILING_DAYS: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 30,
  high: 60,
  medium: 90,
  low: 90,
  info: 90,
});

/** Recommended initial TTL for newly adopted temporary mitigations (never exceeds 90 days). */
export const MITIGATION_RECOMMENDED_TTL_DAYS: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 7,
  high: 14,
  medium: 30,
  low: 45,
  info: 45,
});

/** Default warning threshold in hours before an active temporary mitigation expires. */
export const MITIGATION_EXPIRING_SOON_HOURS = 72;

/** Recommended root-cause remediation follow-up due window by finding severity. */
export const FOLLOWUP_RECOMMENDED_DUE_DAYS: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 7,
  high: 14,
  medium: 30,
  low: 60,
  info: 90,
});

/** Default remediation follow-up priority mapped from finding severity. */
export const FOLLOWUP_PRIORITY_BY_SEVERITY: Readonly<
  Record<Severity, RemediationFollowupPriority>
> = Object.freeze({
  critical: 'p0_immediate',
  high: 'p1_urgent',
  medium: 'p2_scheduled',
  low: 'p3_backlog',
  info: 'p3_backlog',
});

const MS_PER_HOUR = 3_600_000;
const MS_PER_DAY = 86_400_000;

// ---------------------------------------------------------------------------
// Text validation helpers (pure ASCII / control-character safe)
// ---------------------------------------------------------------------------

function hasAnyControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function hasDisallowedMultilineControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d) continue;
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

const singleLineText = (min: number, max: number) =>
  z
    .string()
    .trim()
    .min(min)
    .max(max)
    .refine((value) => value.isWellFormed() && !hasAnyControlChar(value), {
      message: 'Text must not contain control characters or malformed surrogates.',
    });

const multilineText = (min: number, max: number) =>
  z
    .string()
    .trim()
    .min(min)
    .max(max)
    .refine((value) => value.isWellFormed() && !hasDisallowedMultilineControlChar(value), {
      message:
        'Text must not contain NUL bytes, non-printable control characters, or malformed surrogates.',
    });

// ---------------------------------------------------------------------------
// Database TableRecord Schemas (matching 0083_waf_mitigations_and_remediation_followups.sql)
// ---------------------------------------------------------------------------

const uuid = z.guid();
const time = z.date();
const text = z.string();
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

function mark(value: string | null) {
  return value === null ? null : untrusted(value);
}

const findingMitigationRow = z.object({
  id: uuid,
  finding_id: uuid,
  case_id: uuid.nullable(),
  mitigation_kind: mitigationKindSchema,
  provider: wafProviderSchema,
  rule_name: text,
  rule_expression: text,
  rule_mode: mitigationRuleModeSchema,
  target_scope: text,
  false_positive_risk: falsePositiveRiskSchema,
  coverage_gaps: z.array(z.unknown()),
  rollout_notes: text.nullable(),
  deployed_reference: text.nullable(),
  deployed_at: time.nullable(),
  expires_at: time,
  retired_at: time.nullable(),
  retirement_reason: text.nullable(),
  created_by_kind: z.enum(ACTOR_KINDS),
  created_by_id: uuid.nullable(),
  created_at: time,
  updated_at: time,
});

export const findingMitigationSchema = findingMitigationRow.extend({
  rule_name: outside,
  rule_expression: outside,
  target_scope: outside,
  coverage_gaps: outside,
  rollout_notes: optionalOutside,
  deployed_reference: optionalOutside,
  retirement_reason: optionalOutside,
});
export type FindingMitigation = z.output<typeof findingMitigationSchema>;

export function findingMitigationFromRow(this: void, input: unknown): FindingMitigation {
  const row = findingMitigationRow.parse(input);
  return {
    ...row,
    rule_name: untrusted(row.rule_name),
    rule_expression: untrusted(row.rule_expression),
    target_scope: untrusted(row.target_scope),
    coverage_gaps: untrustedJson(row.coverage_gaps),
    rollout_notes: mark(row.rollout_notes),
    deployed_reference: mark(row.deployed_reference),
    retirement_reason: mark(row.retirement_reason),
  };
}

export const findingMitigationRecords = {
  finding_mitigations: {
    row: findingMitigationRow,
    schema: findingMitigationSchema,
    fromRow: findingMitigationFromRow,
    untrusted: [
      'rule_name',
      'rule_expression',
      'target_scope',
      'coverage_gaps',
      'rollout_notes',
      'deployed_reference',
      'retirement_reason',
    ],
  },
} as const;

const remediationFollowupRow = z.object({
  id: uuid,
  finding_id: uuid,
  mitigation_id: uuid.nullable(),
  title: text,
  root_cause_summary: text,
  fix_plan: text,
  verification_criteria: text,
  remediation_kind: remediationKindSchema,
  status: remediationFollowupStatusSchema,
  priority: remediationFollowupPrioritySchema,
  owner_account_id: uuid.nullable(),
  due_at: time,
  tracking_ref: text.nullable(),
  verification_evidence: z.record(text, z.unknown()).nullable(),
  waf_cleanup_required: z.boolean(),
  waf_retired_at: time.nullable(),
  completed_at: time.nullable(),
  verified_at: time.nullable(),
  verified_by_account_id: uuid.nullable(),
  created_by_kind: z.enum(ACTOR_KINDS),
  created_by_id: uuid.nullable(),
  created_at: time,
  updated_at: time,
});

export const remediationFollowupSchema = remediationFollowupRow.extend({
  title: outside,
  root_cause_summary: outside,
  fix_plan: outside,
  verification_criteria: outside,
  tracking_ref: optionalOutside,
  verification_evidence: optionalOutside,
});
export type RemediationFollowup = z.output<typeof remediationFollowupSchema>;

export function remediationFollowupFromRow(this: void, input: unknown): RemediationFollowup {
  const row = remediationFollowupRow.parse(input);
  return {
    ...row,
    title: untrusted(row.title),
    root_cause_summary: untrusted(row.root_cause_summary),
    fix_plan: untrusted(row.fix_plan),
    verification_criteria: untrusted(row.verification_criteria),
    tracking_ref: mark(row.tracking_ref),
    verification_evidence:
      row.verification_evidence === null ? null : untrustedJson(row.verification_evidence),
  };
}

export const remediationFollowupRecords = {
  remediation_followups: {
    row: remediationFollowupRow,
    schema: remediationFollowupSchema,
    fromRow: remediationFollowupFromRow,
    untrusted: [
      'title',
      'root_cause_summary',
      'fix_plan',
      'verification_criteria',
      'tracking_ref',
      'verification_evidence',
    ],
  },
} as const;

// ---------------------------------------------------------------------------
// Blueprint & Capability Input/Output Schemas
// ---------------------------------------------------------------------------

export const recommendedFollowupBlueprintSchema = z.strictObject({
  title: singleLineText(1, 300),
  remediation_kind: remediationKindSchema,
  root_cause_summary: multilineText(1, 4000),
  fix_plan: multilineText(1, 8000),
  verification_criteria: multilineText(1, 4000),
  recommended_due_days: z.int().min(1).max(MITIGATION_MAX_TTL_DAYS_HARD),
  priority: remediationFollowupPrioritySchema,
  waf_cleanup_required: z.boolean(),
});
export type RecommendedFollowupBlueprint = z.output<typeof recommendedFollowupBlueprintSchema>;

export const mitigationCreateSchema = z.strictObject({
  finding_id: uuid,
  case_id: uuid.nullable().optional(),
  mitigation_kind: mitigationKindSchema.default('waf_rule'),
  provider: wafProviderSchema,
  rule_name: singleLineText(1, 200),
  rule_expression: multilineText(1, 8000),
  rule_mode: z.enum(['suggested', 'audit_only', 'enforcing']).default('audit_only'),
  target_scope: singleLineText(1, 500),
  false_positive_risk: falsePositiveRiskSchema,
  coverage_gaps: z.array(multilineText(1, 500)).max(25).default([]),
  rollout_notes: multilineText(1, 4000).nullable().optional(),
  deployed_reference: singleLineText(1, 300).nullable().optional(),
  ttl_days: z.int().min(1).max(MITIGATION_MAX_TTL_DAYS_HARD).optional(),
  expires_at: z.coerce.date().optional(),
});
export type MitigationCreateInput = z.output<typeof mitigationCreateSchema>;

export const mitigationTransitionSchema = z.strictObject({
  id: uuid,
  rule_mode: mitigationRuleModeSchema,
  rollout_notes: multilineText(1, 4000).nullable().optional(),
  deployed_reference: singleLineText(1, 300).nullable().optional(),
  retirement_reason: multilineText(1, 2000).nullable().optional(),
  expires_at: z.coerce.date().optional(),
});
export type MitigationTransitionInput = z.output<typeof mitigationTransitionSchema>;

export const remediationFollowupCreateSchema = z.strictObject({
  finding_id: uuid,
  mitigation_id: uuid.nullable().optional(),
  title: singleLineText(1, 300),
  root_cause_summary: multilineText(1, 4000),
  fix_plan: multilineText(1, 8000),
  verification_criteria: multilineText(1, 4000),
  remediation_kind: remediationKindSchema,
  priority: remediationFollowupPrioritySchema.default('p1_urgent'),
  owner_account_id: uuid.nullable().optional(),
  due_at: z.coerce.date(),
  tracking_ref: singleLineText(1, 500).nullable().optional(),
  waf_cleanup_required: z.boolean().default(false),
});
export type RemediationFollowupCreateInput = z.output<typeof remediationFollowupCreateSchema>;

export const remediationFollowupUpdateSchema = z.strictObject({
  id: uuid,
  status: remediationFollowupStatusSchema.optional(),
  priority: remediationFollowupPrioritySchema.optional(),
  owner_account_id: uuid.nullable().optional(),
  due_at: z.coerce.date().optional(),
  tracking_ref: singleLineText(1, 500).nullable().optional(),
  fix_plan: multilineText(1, 8000).optional(),
  verification_criteria: multilineText(1, 4000).optional(),
  verification_evidence: z.record(text, z.unknown()).nullable().optional(),
  waf_cleanup_required: z.boolean().optional(),
});
export type RemediationFollowupUpdateInput = z.output<typeof remediationFollowupUpdateSchema>;

// ---------------------------------------------------------------------------
// TTL Ceiling Enforcement Helpers
// ---------------------------------------------------------------------------

export function isActiveMitigationMode(mode: MitigationRuleMode): mode is ActiveMitigationRuleMode {
  return mode === 'audit_only' || mode === 'enforcing';
}

export function isOpenFollowupStatus(
  status: RemediationFollowupStatus
): status is OpenRemediationFollowupStatus {
  return status !== 'verified_fixed' && status !== 'cancelled';
}

export function maxMitigationTtlDaysForSeverity(severity: Severity): number {
  return MITIGATION_TTL_CEILING_DAYS[severity];
}

export function recommendedMitigationTtlDaysForSeverity(severity: Severity): number {
  return MITIGATION_RECOMMENDED_TTL_DAYS[severity];
}

export function recommendedFollowupDueDaysForSeverity(severity: Severity): number {
  return FOLLOWUP_RECOMMENDED_DUE_DAYS[severity];
}

export function defaultFollowupPriorityForSeverity(
  severity: Severity
): RemediationFollowupPriority {
  return FOLLOWUP_PRIORITY_BY_SEVERITY[severity];
}

export type MitigationTtlValidationResult =
  | {
      readonly ok: true;
      readonly ttl_days: number;
      readonly max_ttl_days: number;
    }
  | {
      readonly ok: false;
      readonly code:
        | 'invalid_timestamp'
        | 'expires_before_created'
        | 'exceeds_severity_ttl_ceiling'
        | 'exceeds_hard_ttl_ceiling';
      readonly message: string;
      readonly max_ttl_days: number;
    };

export function validateMitigationTtl(input: {
  readonly severity: Severity;
  readonly created_at: Date;
  readonly expires_at: Date;
}): MitigationTtlValidationResult {
  const maxDays = maxMitigationTtlDaysForSeverity(input.severity);
  const createdMs = input.created_at.getTime();
  const expiresMs = input.expires_at.getTime();
  if (!Number.isFinite(createdMs) || !Number.isFinite(expiresMs)) {
    return {
      ok: false,
      code: 'invalid_timestamp',
      message: 'Mitigation timestamps must be valid dates.',
      max_ttl_days: maxDays,
    };
  }
  const deltaMs = expiresMs - createdMs;
  if (deltaMs <= 0) {
    return {
      ok: false,
      code: 'expires_before_created',
      message: 'Mitigation expiry must be strictly later than creation time.',
      max_ttl_days: maxDays,
    };
  }
  if (deltaMs > MITIGATION_MAX_TTL_DAYS_HARD * MS_PER_DAY) {
    return {
      ok: false,
      code: 'exceeds_hard_ttl_ceiling',
      message: `Temporary mitigation expiry cannot exceed the hard ${MITIGATION_MAX_TTL_DAYS_HARD}-day ceiling.`,
      max_ttl_days: maxDays,
    };
  }
  if (deltaMs > maxDays * MS_PER_DAY) {
    return {
      ok: false,
      code: 'exceeds_severity_ttl_ceiling',
      message: `Temporary mitigation for a ${input.severity} finding cannot exceed ${maxDays} days.`,
      max_ttl_days: maxDays,
    };
  }
  return {
    ok: true,
    ttl_days: Math.ceil(deltaMs / MS_PER_DAY),
    max_ttl_days: maxDays,
  };
}

export function validateMitigationTtlDays(
  severity: Severity,
  ttlDays: number
):
  | { readonly ok: true; readonly max_ttl_days: number }
  | { readonly ok: false; readonly message: string; readonly max_ttl_days: number } {
  const maxDays = maxMitigationTtlDaysForSeverity(severity);
  if (!Number.isInteger(ttlDays) || ttlDays < 1) {
    return {
      ok: false,
      message: 'Mitigation TTL must be a positive whole number of days.',
      max_ttl_days: maxDays,
    };
  }
  if (ttlDays > MITIGATION_MAX_TTL_DAYS_HARD) {
    return {
      ok: false,
      message: `Temporary mitigation TTL cannot exceed ${MITIGATION_MAX_TTL_DAYS_HARD} days.`,
      max_ttl_days: maxDays,
    };
  }
  if (ttlDays > maxDays) {
    return {
      ok: false,
      message: `Temporary mitigation TTL for a ${severity} finding cannot exceed ${maxDays} days.`,
      max_ttl_days: maxDays,
    };
  }
  return { ok: true, max_ttl_days: maxDays };
}

/**
 * Resolves a bounded expiry timestamp from either an explicit `expires_at`, an explicit
 * `ttl_days`, or the severity's recommended default TTL. Throws `PanoptesError('invalid_input', ...)`
 * if the requested expiry violates the severity or 90-day hard ceiling.
 */
export function resolveBoundedMitigationExpiry(input: {
  readonly severity: Severity;
  readonly created_at: Date;
  readonly ttl_days?: number | undefined;
  readonly expires_at?: Date | undefined;
}): { readonly expires_at: Date; readonly ttl_days: number; readonly max_ttl_days: number } {
  const createdMs = input.created_at.getTime();
  if (!Number.isFinite(createdMs)) {
    throw new PanoptesError('invalid_input', 'Mitigation creation timestamp must be a valid date.');
  }
  const maxDays = maxMitigationTtlDaysForSeverity(input.severity);
  if (input.expires_at !== undefined) {
    const check = validateMitigationTtl({
      severity: input.severity,
      created_at: input.created_at,
      expires_at: input.expires_at,
    });
    if (!check.ok) {
      throw new PanoptesError('invalid_input', check.message);
    }
    return {
      expires_at: new Date(input.expires_at.getTime()),
      ttl_days: check.ttl_days,
      max_ttl_days: maxDays,
    };
  }
  const requestedDays = input.ttl_days ?? recommendedMitigationTtlDaysForSeverity(input.severity);
  const daysCheck = validateMitigationTtlDays(input.severity, requestedDays);
  if (!daysCheck.ok) {
    throw new PanoptesError('invalid_input', daysCheck.message);
  }
  return {
    expires_at: new Date(createdMs + requestedDays * MS_PER_DAY),
    ttl_days: requestedDays,
    max_ttl_days: maxDays,
  };
}

// ---------------------------------------------------------------------------
// State Transition Validators (Mitigations & Remediation Follow-Ups)
// ---------------------------------------------------------------------------

export const MITIGATION_RULE_MODE_TRANSITIONS: Readonly<
  Record<MitigationRuleMode, readonly MitigationRuleMode[]>
> = Object.freeze({
  suggested: ['audit_only', 'enforcing', 'rejected'],
  audit_only: ['enforcing', 'retired', 'rejected'],
  enforcing: ['audit_only', 'retired'],
  retired: [],
  rejected: [],
});

export function canTransitionMitigationMode(
  from: MitigationRuleMode,
  to: MitigationRuleMode
): boolean {
  return MITIGATION_RULE_MODE_TRANSITIONS[from].includes(to);
}

export type MitigationTransitionValidation =
  | {
      readonly ok: true;
      readonly warning: string | null;
    }
  | {
      readonly ok: false;
      readonly message: string;
    };

export function validateMitigationModeTransition(input: {
  readonly from: MitigationRuleMode;
  readonly to: MitigationRuleMode;
  readonly retirement_reason?: string | null | undefined;
  readonly retired_at?: Date | null | undefined;
  readonly allow_same_state?: boolean | undefined;
}): MitigationTransitionValidation {
  if (input.from === input.to) {
    if (input.allow_same_state) {
      return { ok: true, warning: null };
    }
    return {
      ok: false,
      message: `Mitigation is already in '${input.from}' mode.`,
    };
  }
  if (!canTransitionMitigationMode(input.from, input.to)) {
    return {
      ok: false,
      message: `Cannot transition temporary mitigation from '${input.from}' to '${input.to}'. Retired and rejected mitigations are terminal; create a new mitigation with a fresh bounded TTL if needed.`,
    };
  }
  if (input.to === 'retired') {
    const reason = input.retirement_reason?.trim() ?? '';
    if (reason.length === 0) {
      return {
        ok: false,
        message: 'Retiring a temporary mitigation requires a non-empty retirement_reason.',
      };
    }
    if (input.retired_at === null) {
      return {
        ok: false,
        message: 'Retiring a temporary mitigation requires a retired_at timestamp.',
      };
    }
  }
  if (input.from === 'suggested' && input.to === 'enforcing') {
    return {
      ok: true,
      warning:
        'Deploying directly to enforcing mode skips audit_only observation; verify traffic logs immediately to catch false positives.',
    };
  }
  return { ok: true, warning: null };
}

export const REMEDIATION_FOLLOWUP_TRANSITIONS: Readonly<
  Record<RemediationFollowupStatus, readonly RemediationFollowupStatus[]>
> = Object.freeze({
  open: [
    'in_progress',
    'pr_opened',
    'awaiting_verification',
    'verified_fixed',
    'blocked',
    'cancelled',
  ],
  in_progress: [
    'open',
    'pr_opened',
    'awaiting_verification',
    'verified_fixed',
    'blocked',
    'cancelled',
  ],
  pr_opened: ['in_progress', 'awaiting_verification', 'verified_fixed', 'blocked', 'cancelled'],
  awaiting_verification: ['in_progress', 'pr_opened', 'verified_fixed', 'blocked', 'cancelled'],
  blocked: ['open', 'in_progress', 'pr_opened', 'awaiting_verification', 'cancelled'],
  verified_fixed: ['open', 'in_progress'],
  cancelled: ['open'],
});

export function canTransitionFollowupStatus(
  from: RemediationFollowupStatus,
  to: RemediationFollowupStatus
): boolean {
  return REMEDIATION_FOLLOWUP_TRANSITIONS[from].includes(to);
}

export type FollowupTransitionValidation =
  | {
      readonly ok: true;
      readonly waf_cleanup_reminder: boolean;
      readonly warning: string | null;
    }
  | {
      readonly ok: false;
      readonly message: string;
    };

/**
 * Validates a remediation follow-up status transition and enforces two core invariants:
 * 1. `verified_fixed` requires a `verified_at` timestamp (matching SQL CHECK constraint).
 * 2. A temporary WAF/edge mitigation can NEVER be accepted as proof that a root-cause
 *    remediation is verified fixed.
 */
export function validateFollowupStatusTransition(input: {
  readonly from: RemediationFollowupStatus;
  readonly to: RemediationFollowupStatus;
  readonly verified_at?: Date | null | undefined;
  readonly verification_evidence?: Readonly<Record<string, unknown>> | null | undefined;
  readonly has_active_mitigation?: boolean | undefined;
  readonly allow_same_state?: boolean | undefined;
}): FollowupTransitionValidation {
  if (input.from === input.to) {
    if (input.allow_same_state) {
      return { ok: true, waf_cleanup_reminder: false, warning: null };
    }
    return {
      ok: false,
      message: `Remediation follow-up is already in '${input.from}' status.`,
    };
  }
  if (!canTransitionFollowupStatus(input.from, input.to)) {
    return {
      ok: false,
      message: `Cannot transition remediation follow-up from '${input.from}' to '${input.to}'.`,
    };
  }
  if (input.to === 'verified_fixed') {
    if (input.verified_at === undefined || input.verified_at === null) {
      return {
        ok: false,
        message: 'Marking a remediation follow-up verified_fixed requires a verified_at timestamp.',
      };
    }
    if (!Number.isFinite(input.verified_at.getTime())) {
      return {
        ok: false,
        message: 'verified_at must be a valid timestamp.',
      };
    }
    const evidence = input.verification_evidence;
    if (evidence && evidence['waf_only'] === true) {
      return {
        ok: false,
        message:
          'A temporary WAF or edge mitigation cannot verify a root-cause remediation as fixed. Provide code, dependency, or configuration fix verification evidence.',
      };
    }
    const cleanupNeeded = input.has_active_mitigation === true;
    return {
      ok: true,
      waf_cleanup_reminder: cleanupNeeded,
      warning: cleanupNeeded
        ? 'Root-cause fix verified while a temporary WAF mitigation is still active. Retire and remove the temporary edge rule.'
        : null,
    };
  }
  return { ok: true, waf_cleanup_reminder: false, warning: null };
}

// ---------------------------------------------------------------------------
// Pure Lifecycle Alert Evaluator
// ---------------------------------------------------------------------------

export interface MitigationAlertInput {
  readonly id: string;
  readonly finding_id: string;
  readonly provider?: WafProvider | undefined;
  readonly mitigation_kind?: MitigationKind | undefined;
  readonly rule_mode: MitigationRuleMode;
  readonly expires_at: Date | string;
  readonly retired_at?: Date | string | null | undefined;
  readonly finding_status?: FindingStatus | null | undefined;
  readonly finding_severity?: Severity | null | undefined;
}

export interface FollowupAlertInput {
  readonly id: string;
  readonly finding_id: string;
  readonly mitigation_id?: string | null | undefined;
  readonly status: RemediationFollowupStatus;
  readonly priority?: RemediationFollowupPriority | undefined;
  readonly due_at: Date | string;
  readonly waf_cleanup_required?: boolean | undefined;
  readonly waf_retired_at?: Date | string | null | undefined;
  readonly finding_status?: FindingStatus | null | undefined;
}

export interface MitigationLifecycleAlert {
  readonly kind: MitigationLifecycleAlertKind;
  readonly severity: Severity;
  readonly finding_id: string;
  readonly mitigation_id: string | null;
  readonly followup_id: string | null;
  readonly summary: string;
  readonly recommended_action: string;
  readonly due_or_expires_at: Date | null;
  readonly hours_delta: number | null;
}

export interface MitigationLifecycleEvaluation {
  readonly evaluated_at: Date;
  readonly alerts: readonly MitigationLifecycleAlert[];
  readonly counts: Readonly<Record<MitigationLifecycleAlertKind, number>>;
  readonly total_alerts: number;
  readonly has_blocking_gaps: boolean;
}

export interface EvaluateMitigationLifecycleOptions {
  readonly expiring_soon_hours?: number | undefined;
}

function toValidDate(value: Date | string | null | undefined): Date | null {
  if (value === null || value === undefined) return null;
  const date = value instanceof Date ? new Date(value.getTime()) : new Date(value);
  return Number.isFinite(date.getTime()) ? date : null;
}

function isFindingStatusSchemaValue(value: unknown): value is FindingStatus {
  return typeof value === 'string' && (FINDING_STATUSES as readonly string[]).includes(value);
}

function isFindingClosedNonFixed(status: FindingStatus | null): boolean {
  return status === 'retired' || status === 'false_positive';
}

function priorityToSeverity(priority: RemediationFollowupPriority | undefined): Severity {
  switch (priority) {
    case 'p0_immediate':
      return 'critical';
    case 'p1_urgent':
      return 'high';
    case 'p2_scheduled':
      return 'medium';
    case 'p3_backlog':
      return 'low';
    default:
      return 'high';
  }
}

const SEVERITY_ORDER: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
});

const ALERT_KIND_ORDER: Readonly<Record<MitigationLifecycleAlertKind, number>> = Object.freeze({
  expired_while_unfixed: 0,
  unpaired_mitigation: 1,
  overdue_remediation_followup: 2,
  expiring_soon: 3,
  waf_cleanup_needed: 4,
});

/**
 * Pure deterministic evaluator identifying temporary mitigation & remediation follow-up
 * lifecycle hygiene alerts:
 * - `expiring_soon`: active mitigation within 72h (configurable) of expiry while finding is open
 * - `expired_while_unfixed`: active mitigation past `expires_at` while finding remains unfixed
 * - `waf_cleanup_needed`: linked finding/follow-up is fixed/verified_fixed while WAF rule is active
 * - `overdue_remediation_followup`: follow-up past `due_at` and neither verified_fixed nor cancelled
 * - `unpaired_mitigation`: active mitigation for an unfixed finding with no open follow-up
 */
export function evaluateMitigationLifecycleAlerts(
  mitigations: readonly MitigationAlertInput[],
  followups: readonly FollowupAlertInput[],
  now: Date | string = new Date(),
  options: EvaluateMitigationLifecycleOptions = {}
): MitigationLifecycleEvaluation {
  const evaluatedAt = toValidDate(now) ?? new Date(0);
  const nowMs = evaluatedAt.getTime();
  const expiringSoonHours =
    options.expiring_soon_hours !== undefined &&
    Number.isFinite(options.expiring_soon_hours) &&
    options.expiring_soon_hours > 0
      ? options.expiring_soon_hours
      : MITIGATION_EXPIRING_SOON_HOURS;
  const expiringSoonMs = expiringSoonHours * MS_PER_HOUR;

  const followupsByFinding = new Map<string, FollowupAlertInput[]>();
  const followupsByMitigation = new Map<string, FollowupAlertInput[]>();
  const mitigationsById = new Map<string, MitigationAlertInput>();

  for (const mitigation of mitigations) {
    mitigationsById.set(mitigation.id, mitigation);
  }

  for (const followup of followups) {
    const byFinding = followupsByFinding.get(followup.finding_id);
    if (byFinding) {
      byFinding.push(followup);
    } else {
      followupsByFinding.set(followup.finding_id, [followup]);
    }
    if (followup.mitigation_id) {
      const byMit = followupsByMitigation.get(followup.mitigation_id);
      if (byMit) {
        byMit.push(followup);
      } else {
        followupsByMitigation.set(followup.mitigation_id, [followup]);
      }
    }
  }

  const alerts: MitigationLifecycleAlert[] = [];
  const cleanupFlaggedFollowupIds = new Set<string>();

  for (const mitigation of mitigations) {
    if (!isActiveMitigationMode(mitigation.rule_mode)) continue;

    const directFollowups = followupsByMitigation.get(mitigation.id) ?? [];
    const findingFollowups = followupsByFinding.get(mitigation.finding_id) ?? [];
    const openDirectFollowups = directFollowups.filter((f) => isOpenFollowupStatus(f.status));
    const openFindingFollowups = findingFollowups.filter((f) => isOpenFollowupStatus(f.status));
    const verifiedDirectFollowups = directFollowups.filter((f) => f.status === 'verified_fixed');
    const verifiedFindingFollowups = findingFollowups.filter((f) => f.status === 'verified_fixed');

    const rawFindingStatus =
      mitigation.finding_status ??
      directFollowups.find((f) => f.finding_status != null)?.finding_status ??
      findingFollowups.find((f) => f.finding_status != null)?.finding_status ??
      null;
    const findingStatus = isFindingStatusSchemaValue(rawFindingStatus) ? rawFindingStatus : null;

    const fixedByFindingStatus = findingStatus === 'fixed';
    const fixedByDirectFollowup =
      verifiedDirectFollowups.length > 0 && openDirectFollowups.length === 0;
    const fixedByFindingFollowup =
      directFollowups.length === 0 &&
      verifiedFindingFollowups.length > 0 &&
      openFindingFollowups.length === 0;
    const isFixed = fixedByFindingStatus || fixedByDirectFollowup || fixedByFindingFollowup;
    const isClosedNonFixed = !isFixed && isFindingClosedNonFixed(findingStatus);

    const expiresAt = toValidDate(mitigation.expires_at);
    const deltaHours =
      expiresAt !== null
        ? Math.round(((expiresAt.getTime() - nowMs) / MS_PER_HOUR) * 10) / 10
        : null;

    if (isFixed) {
      const linkedVerified = verifiedDirectFollowups[0] ?? verifiedFindingFollowups[0] ?? null;
      if (linkedVerified) cleanupFlaggedFollowupIds.add(linkedVerified.id);
      const isPastExpiry = expiresAt !== null && expiresAt.getTime() <= nowMs;
      alerts.push({
        kind: 'waf_cleanup_needed',
        severity: isPastExpiry && mitigation.rule_mode === 'enforcing' ? 'high' : 'medium',
        finding_id: mitigation.finding_id,
        mitigation_id: mitigation.id,
        followup_id: linkedVerified?.id ?? null,
        summary: `Temporary ${mitigation.rule_mode} mitigation is still active even though the underlying finding or remediation follow-up is fixed.`,
        recommended_action:
          'Remove the temporary edge rule from the WAF provider and mark this mitigation retired with a retirement reason.',
        due_or_expires_at: expiresAt,
        hours_delta: deltaHours,
      });
      continue;
    }

    if (isClosedNonFixed) {
      continue;
    }

    // Active mitigation for an unfixed finding: check pairing, expiry, and upcoming expiry.
    const hasOpenFollowup = openDirectFollowups.length > 0 || openFindingFollowups.length > 0;
    if (!hasOpenFollowup) {
      alerts.push({
        kind: 'unpaired_mitigation',
        severity: mitigation.finding_severity === 'critical' ? 'critical' : 'high',
        finding_id: mitigation.finding_id,
        mitigation_id: mitigation.id,
        followup_id: null,
        summary: `Active temporary ${mitigation.rule_mode} mitigation has no open root-cause remediation follow-up.`,
        recommended_action:
          'Create and assign a tracked root-cause remediation follow-up with a concrete due date; a temporary WAF rule is never a remediation.',
        due_or_expires_at: expiresAt,
        hours_delta: deltaHours,
      });
    }

    if (expiresAt !== null) {
      const remainingMs = expiresAt.getTime() - nowMs;
      const primaryOpenFollowupId =
        openDirectFollowups[0]?.id ?? openFindingFollowups[0]?.id ?? null;
      if (remainingMs <= 0) {
        alerts.push({
          kind: 'expired_while_unfixed',
          severity: mitigation.finding_severity === 'critical' ? 'critical' : 'high',
          finding_id: mitigation.finding_id,
          mitigation_id: mitigation.id,
          followup_id: primaryOpenFollowupId,
          summary: `Temporary ${mitigation.rule_mode} mitigation expired while the underlying vulnerability remains unfixed.`,
          recommended_action:
            'Expedite the root-cause remediation fix or review and record a new bounded temporary mitigation with explicit approval.',
          due_or_expires_at: expiresAt,
          hours_delta: deltaHours,
        });
      } else if (remainingMs <= expiringSoonMs) {
        const hoursLeft = Math.max(0.1, Math.round((remainingMs / MS_PER_HOUR) * 10) / 10);
        alerts.push({
          kind: 'expiring_soon',
          severity:
            hoursLeft <= 24 || mitigation.finding_severity === 'critical' ? 'high' : 'medium',
          finding_id: mitigation.finding_id,
          mitigation_id: mitigation.id,
          followup_id: primaryOpenFollowupId,
          summary: `Temporary ${mitigation.rule_mode} mitigation expires in ${hoursLeft}h while the finding is still open.`,
          recommended_action:
            'Confirm root-cause remediation lands before expiry, or conduct an explicit TTL review before the edge rule lapses.',
          due_or_expires_at: expiresAt,
          hours_delta: hoursLeft,
        });
      }
    }
  }

  for (const followup of followups) {
    const dueAt = toValidDate(followup.due_at);

    // Follow-up side check for overdue open items.
    if (isOpenFollowupStatus(followup.status) && dueAt !== null && dueAt.getTime() < nowMs) {
      const overdueHours = Math.round(((nowMs - dueAt.getTime()) / MS_PER_HOUR) * 10) / 10;
      alerts.push({
        kind: 'overdue_remediation_followup',
        severity: priorityToSeverity(followup.priority),
        finding_id: followup.finding_id,
        mitigation_id: followup.mitigation_id ?? null,
        followup_id: followup.id,
        summary: `Root-cause remediation follow-up (${followup.status}) is overdue by ${overdueHours}h.`,
        recommended_action:
          'Escalate with the assigned owner, update the fix plan or tracking reference, and verify remediation completion.',
        due_or_expires_at: dueAt,
        hours_delta: -overdueHours,
      });
    }

    // Follow-up side check for pending WAF cleanup when mitigation record was not already flagged.
    if (
      followup.status === 'verified_fixed' &&
      followup.waf_cleanup_required === true &&
      followup.waf_retired_at == null &&
      !cleanupFlaggedFollowupIds.has(followup.id)
    ) {
      const linkedMitigation = followup.mitigation_id
        ? mitigationsById.get(followup.mitigation_id)
        : undefined;
      const alreadyRetired =
        linkedMitigation !== undefined &&
        (linkedMitigation.rule_mode === 'retired' || linkedMitigation.rule_mode === 'rejected');
      if (!alreadyRetired) {
        alerts.push({
          kind: 'waf_cleanup_needed',
          severity: 'medium',
          finding_id: followup.finding_id,
          mitigation_id: followup.mitigation_id ?? null,
          followup_id: followup.id,
          summary:
            'Root-cause remediation is verified_fixed, but required temporary WAF cleanup has not been marked retired.',
          recommended_action:
            'Confirm the temporary edge rule is removed from the WAF provider and record waf_retired_at / mitigation retirement.',
          due_or_expires_at: linkedMitigation ? toValidDate(linkedMitigation.expires_at) : null,
          hours_delta: null,
        });
      }
    }
  }

  alerts.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const kindDiff = ALERT_KIND_ORDER[a.kind] - ALERT_KIND_ORDER[b.kind];
    if (kindDiff !== 0) return kindDiff;
    const aTime = a.due_or_expires_at?.getTime() ?? Number.POSITIVE_INFINITY;
    const bTime = b.due_or_expires_at?.getTime() ?? Number.POSITIVE_INFINITY;
    if (aTime !== bTime) return aTime - bTime;
    const findingCmp = a.finding_id.localeCompare(b.finding_id);
    if (findingCmp !== 0) return findingCmp;
    const mitCmp = (a.mitigation_id ?? '').localeCompare(b.mitigation_id ?? '');
    if (mitCmp !== 0) return mitCmp;
    return (a.followup_id ?? '').localeCompare(b.followup_id ?? '');
  });

  const counts: Record<MitigationLifecycleAlertKind, number> = {
    expiring_soon: 0,
    expired_while_unfixed: 0,
    waf_cleanup_needed: 0,
    overdue_remediation_followup: 0,
    unpaired_mitigation: 0,
  };
  for (const alert of alerts) {
    counts[alert.kind] += 1;
  }

  return {
    evaluated_at: evaluatedAt,
    alerts,
    counts: Object.freeze(counts),
    total_alerts: alerts.length,
    has_blocking_gaps:
      counts.expired_while_unfixed > 0 ||
      counts.unpaired_mitigation > 0 ||
      counts.overdue_remediation_followup > 0,
  };
}

export function isValidSeverity(value: string | null | undefined): value is Severity {
  return typeof value === 'string' && (SEVERITIES as readonly string[]).includes(value);
}
