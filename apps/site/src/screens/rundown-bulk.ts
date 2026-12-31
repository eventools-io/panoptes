// Bulk review on the rundown saves one finding at a time. A batch can stop part way, so its result
// always says what was saved and which findings are left. Nothing already saved is sent again.
import { ApiError, errorCodeOf } from '../api.js';
import { errorSentence } from '../errors.js';

export interface BulkOutcome {
  updated: number;
  /** Changed or removed by someone else since the list was read. */
  skipped: number;
  /** The findings to try again, in order. Empty when the batch finished. */
  remaining: string[];
  /** The code of the error that stopped the batch. */
  error: string | null;
  /** The reply that stopped the batch was lost, and the record could not be read either. */
  unconfirmed: boolean;
}

/**
 * Saves each target in turn and stops at the first unexpected error. A save whose reply was lost
 * may still have landed, so `wasSaved` reads that record before the target counts as unsaved.
 */
export async function applyInTurn<T extends { id: string }>(
  targets: readonly T[],
  save: (target: T) => Promise<unknown>,
  wasSaved: (target: T) => Promise<boolean>
): Promise<BulkOutcome> {
  let updated = 0;
  let skipped = 0;
  for (const [at, target] of targets.entries()) {
    try {
      await save(target);
      updated += 1;
    } catch (failure) {
      const error = errorCodeOf(failure);
      if (error === 'conflict' || error === 'not_found') {
        skipped += 1;
        continue;
      }
      const lost = failure instanceof ApiError && failure.responseMissing;
      const saved = lost ? await wasSaved(target).catch(() => null) : false;
      if (saved) {
        updated += 1;
        continue;
      }
      const remaining = targets.slice(at).map((left) => left.id);
      return { updated, skipped, remaining, error, unconfirmed: saved === null };
    }
  }
  return { updated, skipped, remaining: [], error: null, unconfirmed: false };
}

/** What the desk says about a batch: the count saved, then anything that was not. */
export function bulkMessage(outcome: BulkOutcome): string {
  const { updated, skipped, remaining, error, unconfirmed } = outcome;
  const left = remaining.length;
  const total = updated + skipped + left;
  const count = error === null ? `${updated}` : `${updated} of ${total}`;
  const noun = (error === null ? updated : total) === 1 ? 'finding' : 'findings';
  const saved =
    `Updated ${count} ${noun}` +
    (skipped > 0 ? `; ${skipped} skipped after concurrent change.` : '.');
  if (error === null) return saved;
  if (unconfirmed)
    return `${saved} The request failed and ${left} could not be confirmed. Check any that are still selected before you try again.`;
  return `${saved} ${left} ${left === 1 ? 'was not saved and stays' : 'were not saved and stay'} selected. ${errorSentence(error)}`;
}
