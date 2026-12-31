import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api.js';
import { applyInTurn, bulkMessage } from './rundown-bulk.js';

const targets = ['one', 'two', 'three', 'four'].map((id) => ({ id }));
const refused = (code: string, status: number) => new ApiError(code, status);
const lost = () => new ApiError('internal', 0, [], true);
const unread = () => Promise.reject(lost());

/** A save that fails for the named findings and works for the rest. */
function saves(failures: Record<string, () => Error>) {
  return vi.fn(({ id }: { id: string }) => {
    const failure = failures[id];
    return failure ? Promise.reject(failure()) : Promise.resolve();
  });
}

describe('applyInTurn', () => {
  it('saves every finding once and leaves nothing to retry', async () => {
    const save = saves({});
    const outcome = await applyInTurn(targets, save, unread);
    expect(save.mock.calls).toEqual(targets.map((target) => [target]));
    expect(outcome).toEqual({
      updated: 4,
      skipped: 0,
      remaining: [],
      error: null,
      unconfirmed: false,
    });
    expect(bulkMessage(outcome)).toBe('Updated 4 findings.');
  });

  it('stops at the first unexpected error and returns what was and was not saved', async () => {
    const save = saves({ three: () => refused('internal', 500) });
    const wasSaved = vi.fn(() => Promise.resolve(true));
    const outcome = await applyInTurn(targets, save, wasSaved);
    expect(save).toHaveBeenCalledTimes(3);
    // The server answered, so nothing was saved and there is nothing to look up.
    expect(wasSaved).not.toHaveBeenCalled();
    expect(outcome).toEqual({
      updated: 2,
      skipped: 0,
      remaining: ['three', 'four'],
      error: 'internal',
      unconfirmed: false,
    });
    expect(bulkMessage(outcome)).toBe(
      'Updated 2 of 4 findings. 2 were not saved and stay selected. The request failed. Check your connection and try again.'
    );
  });

  it('counts a changed or removed finding as skipped and keeps going', async () => {
    const save = saves({
      one: () => refused('conflict', 409),
      three: () => refused('not_found', 404),
    });
    const outcome = await applyInTurn(targets, save, unread);
    expect(outcome).toMatchObject({ updated: 2, skipped: 2, remaining: [], error: null });
    expect(bulkMessage(outcome)).toBe('Updated 2 findings; 2 skipped after concurrent change.');
  });

  it('accounts for every finding when a skip comes before the stop', async () => {
    const save = saves({
      one: () => refused('conflict', 409),
      four: () => refused('forbidden', 403),
    });
    const outcome = await applyInTurn(targets, save, unread);
    expect(outcome).toMatchObject({ updated: 2, skipped: 1, remaining: ['four'] });
    expect(bulkMessage(outcome)).toBe(
      'Updated 2 of 4 findings; 1 skipped after concurrent change. 1 was not saved and stays selected. Your account is not allowed to do this. Ask a workspace administrator for access.'
    );
  });

  it('counts a decision whose reply was lost once its record shows it', async () => {
    const save = saves({ three: lost });
    const wasSaved = vi.fn(() => Promise.resolve(true));
    const outcome = await applyInTurn(targets, save, wasSaved);
    expect(wasSaved.mock.calls).toEqual([[{ id: 'three' }]]);
    expect(save.mock.calls).toEqual(targets.map((target) => [target]));
    expect(outcome).toMatchObject({ updated: 4, remaining: [], error: null });
  });

  it('keeps a finding whose reply was lost when its record does not show the decision', async () => {
    const outcome = await applyInTurn(targets, saves({ three: lost }), () =>
      Promise.resolve(false)
    );
    expect(outcome).toEqual({
      updated: 2,
      skipped: 0,
      remaining: ['three', 'four'],
      error: 'internal',
      unconfirmed: false,
    });
  });

  it('reports a batch whose first save failed as nothing updated', async () => {
    const outcome = await applyInTurn(
      targets.slice(0, 1),
      saves({ one: () => refused('internal', 500) }),
      unread
    );
    expect(bulkMessage(outcome)).toBe(
      'Updated 0 of 1 finding. 1 was not saved and stays selected. The request failed. Check your connection and try again.'
    );
  });

  it('does not claim an outcome it could not read', async () => {
    const outcome = await applyInTurn(targets, saves({ three: lost }), unread);
    expect(outcome).toMatchObject({
      updated: 2,
      remaining: ['three', 'four'],
      error: 'internal',
      unconfirmed: true,
    });
    expect(bulkMessage(outcome)).toBe(
      'Updated 2 of 4 findings. The request failed and 2 could not be confirmed. Check any that are still selected before you try again.'
    );
  });
});
