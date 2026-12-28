import { describe, expect, it } from 'vitest';
import {
  MATCH_KINDS,
  matchKindOf,
  parseDuration,
  ruleListNames,
  validateRuleDocument,
} from './rules.js';

const baseRule = {
  key: 'behavioral_velocity_spike',
  title: 'Behavioral velocity spike',
  description: 'Detects sustained activity far above an identity baseline.',
  severity: 'high' as const,
  events: {
    actions: ['bulk_read', 'export'] as const,
    where: [{ field: 'outcome' as const, equals: 'success' }],
  },
  alert: {
    subject: ['identity' as const],
    title: 'Behavioral velocity spike ({count} records in {minutes}m)',
    severity_for_team_admins: 'critical' as const,
  },
};

describe('rule document DSL and anomaly match kind', () => {
  it('declares anomaly as the 5th match kind while preserving legacy match kinds', () => {
    expect(MATCH_KINDS).toEqual(['single', 'threshold', 'sequence', 'first_seen', 'anomaly']);
  });

  it('validates anomaly rules across velocity, MAD z-score, off-hours, spray entropy, and beaconing', () => {
    const velocity = validateRuleDocument({
      ...baseRule,
      match: {
        anomaly: {
          window: '1h',
          by: 'identity',
          min_events: 10,
          baseline_multiplier: 4.5,
          mad_zscore_min: 3.5,
          off_hours_circadian_min: 0.5,
          needs_history: true,
        },
      },
    });
    expect(velocity.ok).toBe(true);
    if (velocity.ok) {
      expect(matchKindOf(velocity.document)).toBe('anomaly');
      expect(velocity.document.match.anomaly?.baseline_multiplier).toBe(4.5);
    }

    const spray = validateRuleDocument({
      ...baseRule,
      key: 'network_spray_entropy',
      alert: {
        subject: ['network'],
        title: 'Network spray entropy ({count} records)',
      },
      match: {
        anomaly: {
          window: '15m',
          by: 'network',
          spray_entropy: {
            field: 'identity',
            min_distinct: 8,
            min_entropy: 0.75,
          },
          needs_history: false,
        },
      },
    });
    expect(spray.ok).toBe(true);
    if (spray.ok) expect(matchKindOf(spray.document)).toBe('anomaly');

    const beaconing = validateRuleDocument({
      ...baseRule,
      key: 'target_beaconing_cadence',
      alert: {
        subject: ['target'],
        title: 'Beaconing against target ({count} records)',
      },
      match: {
        anomaly: {
          window: '6h',
          by: 'target',
          beaconing: {
            max_cv: 0.2,
            min_regularity: 0.75,
            min_intervals: 6,
          },
          needs_history: false,
        },
      },
    });
    expect(beaconing.ok).toBe(true);
    if (beaconing.ok) expect(matchKindOf(beaconing.document)).toBe('anomaly');
  });

  it('rejects malformed anomaly clauses, mismatched subjects, empty criteria, and dual match kinds', () => {
    // Missing any anomaly criterion
    const noCriteria = validateRuleDocument({
      ...baseRule,
      match: { anomaly: { window: '1h', by: 'identity' } },
    });
    expect(noCriteria.ok).toBe(false);
    if (!noCriteria.ok) {
      expect(noCriteria.issues).toContain('Specify at least one anomaly criterion.');
    }

    // Subject mismatch with anomaly.by
    const wrongSubject = validateRuleDocument({
      ...baseRule,
      alert: { subject: ['network'], title: 'Mismatch ({count} records)' },
      match: {
        anomaly: { window: '1h', by: 'identity', baseline_multiplier: 3 },
      },
    });
    expect(wrongSubject.ok).toBe(false);
    if (!wrongSubject.ok) {
      expect(wrongSubject.issues).toContain('Use one subject matching the anomaly key.');
    }

    // Multiple subjects for anomaly
    const multiSubject = validateRuleDocument({
      ...baseRule,
      alert: { subject: ['identity', 'network'], title: 'Too many subjects ({count} records)' },
      match: {
        anomaly: { window: '1h', by: 'identity', baseline_multiplier: 3 },
      },
    });
    expect(multiSubject.ok).toBe(false);

    // Combining two match kinds must fail
    const dualMatch = validateRuleDocument({
      ...baseRule,
      match: {
        single: {},
        anomaly: { window: '1h', by: 'identity', baseline_multiplier: 3 },
      },
    });
    expect(dualMatch.ok).toBe(false);

    // Out-of-bounds parameter values & unknown fields rejected by strictObject
    for (const badAnomaly of [
      { window: '1h', by: 'identity', baseline_multiplier: 1.1 },
      { window: '1h', by: 'identity', baseline_multiplier: 101 },
      { window: '1h', by: 'identity', mad_zscore_min: 0.5 },
      { window: '1h', by: 'identity', off_hours_circadian_min: 1.5 },
      { window: '91d', by: 'identity', baseline_multiplier: 3 },
      { window: '1h', by: 'identity', beaconing: { min_regularity: 0.1 } },
      { window: '1h', by: 'identity', beaconing: { max_cv: 0, min_regularity: 0.8 } },
      { window: '1h', by: 'identity', spray_entropy: { field: 'address_lists', min_distinct: 5 } },
      { window: '1h', by: 'identity', spray_entropy: { field: 'target_id', min_distinct: 1 } },
      { window: '1h', by: 'identity', baseline_multiplier: 3, script: 'eval(1)' },
    ]) {
      expect(
        validateRuleDocument({
          ...baseRule,
          match: { anomaly: badAnomaly },
        }).ok
      ).toBe(false);
    }
  });

  it('preserves backwards compatibility for single, threshold, sequence, first_seen, and helpers', () => {
    expect(parseDuration('15m')).toBe(900_000);
    expect(parseDuration('2h')).toBe(7_200_000);
    expect(() => parseDuration('invalid')).toThrow();

    const seq = validateRuleDocument({
      key: 'legacy_sequence_rule',
      title: 'Legacy sequence rule',
      description: 'Validates legacy sequence support.',
      severity: 'medium',
      events: {
        actions: ['role_change', 'export'],
        where: [{ field: 'identity', not_in_list: 'service_accounts' }],
      },
      match: {
        sequence: {
          by: 'identity',
          window: '1h',
          steps: [
            { name: 'elevate', actions: ['role_change'] },
            { name: 'exfil', actions: ['export'], count: 2 },
          ],
        },
      },
      alert: { subject: ['identity'], title: 'Legacy sequence ({count} records)' },
    });
    expect(seq.ok).toBe(true);
    if (seq.ok) {
      expect(matchKindOf(seq.document)).toBe('sequence');
      expect(ruleListNames(seq.document)).toEqual(['service_accounts']);
    }
  });
});
