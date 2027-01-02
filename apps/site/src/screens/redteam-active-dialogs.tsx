// Launch dialogs for active testing on an authorized red-team workflow: the native check catalog,
// the bundled katana crawl and bundled nuclei templates. Each dialog shows every option of its
// capability input, the limits that hold for the run, and an acknowledgement that starts clear
// every time the dialog opens. A dialog queues a job. It never reports a result.

import { type FormEvent, type ReactNode, useId, useLayoutEffect, useRef, useState } from 'react';
import {
  REDTEAM_ACTIVE_CLASSES,
  REDTEAM_ACTIVE_LIMITS,
  REDTEAM_TEMPLATE_PROFILES,
  REDTEAM_TOOL_LIMITS,
} from '@panoptes/core/redteam-active';
import { Button, Dialog, Field, INPUT, useApp } from '../ui.js';
import { check, hint, Problem, type useAction } from './workflow-ui.js';
import {
  redteamQueueResultSchema,
  type RedteamQueueResult,
  type RedteamWorkflowItem,
} from './redteam-api.js';
import {
  ACTIVE_CLASS_LABELS,
  ACTIVE_RUNS,
  TEMPLATE_PROFILE_LABELS,
  defaultActiveChecksForm,
  defaultCrawlForm,
  defaultTemplatesForm,
  queueErrorSentence,
  validateActiveChecks,
  validateCrawl,
  validateTemplates,
  wholeNumber,
  type ActiveRunKind,
  type FieldErrors,
  type PrincipalItem,
  type SurfaceItem,
  type Validation,
} from './redteam-active-model.js';

type Action = ReturnType<typeof useAction>;

export interface LaunchDialogProps {
  open: boolean;
  workflow: RedteamWorkflowItem;
  /** Principals that hold a sealed authorization. No other principal can be selected. */
  principals: readonly PrincipalItem[];
  action: Action;
  onClose: () => void;
  onQueued: (kind: ActiveRunKind, result: RedteamQueueResult) => void;
}
type LaunchFormProps = Omit<LaunchDialogProps, 'open'>;

const legend = 'text-sm font-medium';
// The console's own rule for form borders comes after the invalid-field rule of parts.css and
// wins over it, so a failing field states its `--status-stop` border here.
const INVALID_BORDER = 'aria-[invalid=true]:border-stop!';
const group = 'flex min-w-0 flex-col gap-1';
const WRITE_METHODS_OFF =
  'Write methods (POST, PUT, PATCH) are off for this run. Tick Send write methods to allow them.';
const WRITE_METHODS_ON = 'Write methods (POST, PUT, PATCH) are on for this run.';
const ONE_RUN = 'A workflow holds one queued or running run of this kind. The job has one attempt.';

function budgetLine(requests: number | null, min: number, max: number): string {
  return requests === null
    ? `Request budget: a whole number from ${min} to ${max}. A refused request is not counted.`
    : `Request budget: at most ${requests} requests (${min} to ${max} allowed). A refused request is not counted.`;
}

function scopeLine(workflow: RedteamWorkflowItem): string {
  return `Every request is checked against the workflow scope and the shared limit of ${workflow.rate_limit} requests per second for each host.`;
}

/** Validates in place, moves focus to the first field that failed, and queues on success. */
function useLaunch<Name extends string, Input extends object>(
  kind: ActiveRunKind,
  props: LaunchFormProps,
  validate: () => Validation<Name, Input>
) {
  const { api } = useApp();
  const form = useRef<HTMLFormElement>(null);
  const [errors, setErrors] = useState<FieldErrors<Name>>({});
  const [attempt, setAttempt] = useState(0);
  useLayoutEffect(() => {
    if (attempt > 0) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [attempt]);
  function submit(event: FormEvent): void {
    event.preventDefault();
    const result = validate();
    if (!result.ok) {
      props.action.reset();
      setErrors(result.errors);
      setAttempt((count) => count + 1);
      return;
    }
    setErrors({});
    props.action.run(async () => {
      const queued = await api.call(
        ACTIVE_RUNS[kind].operation,
        result.input,
        redteamQueueResultSchema
      );
      props.onQueued(kind, queued);
    });
  }
  return { form, errors, submit };
}

function RunLimits({ id, items }: { id: string; items: readonly string[] }): ReactNode {
  return (
    <div id={id} className="rounded-[var(--radius-control)] border border-line p-3">
      <h3 id={`${id}-title`} className="text-sm font-medium">
        Limits of this run
      </h3>
      <ul aria-labelledby={`${id}-title`} className="mt-1 list-disc pl-5 text-sm text-muted">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </div>
  );
}

function PrincipalField({
  id,
  principals,
  value,
  disabled,
  set,
}: {
  id: string;
  principals: readonly PrincipalItem[];
  value: string;
  disabled: boolean;
  set: (value: string) => void;
}): ReactNode {
  return (
    <Field
      label="Principal (optional)"
      htmlFor={id}
      hint={
        principals.length === 0
          ? 'No principal of this workflow holds a sealed authorization, so requests are sent without one.'
          : 'Only principals with a sealed authorization are listed. Principals are used only over HTTPS: an authorization is never sent to a plain HTTP address.'
      }
    >
      <select
        id={id}
        className={INPUT}
        disabled={disabled}
        value={value}
        onChange={(event) => set(event.target.value)}
      >
        <option value="">No principal: requests carry no authorization</option>
        {principals.map((principal) => (
          <option key={principal.id} value={principal.id}>
            {principal.name.text} - {principal.role.text} / {principal.tenant.text}
          </option>
        ))}
      </select>
    </Field>
  );
}

function NumberField({
  id,
  label,
  help,
  value,
  problem,
  disabled,
  set,
}: {
  id: string;
  label: string;
  help: string;
  value: string;
  problem: string | undefined;
  disabled: boolean;
  set: (value: string) => void;
}): ReactNode {
  return (
    <Field label={label} htmlFor={id} hint={help}>
      <input
        id={id}
        className={`${INPUT} ${INVALID_BORDER}`}
        type="text"
        inputMode="numeric"
        autoComplete="off"
        disabled={disabled}
        value={value}
        aria-invalid={problem !== undefined}
        aria-describedby={problem === undefined ? undefined : `${id}-error`}
        onChange={(event) => set(event.target.value)}
      />
      <Problem id={`${id}-error`} text={problem} />
    </Field>
  );
}

function Option({
  id,
  label,
  help,
  checked,
  disabled,
  set,
}: {
  id: string;
  label: string;
  help: string;
  checked: boolean;
  disabled: boolean;
  set: (checked: boolean) => void;
}): ReactNode {
  return (
    <div className={group}>
      <label className={check}>
        <input
          id={id}
          type="checkbox"
          disabled={disabled}
          checked={checked}
          aria-describedby={`${id}-help`}
          onChange={(event) => set(event.target.checked)}
        />
        <span>{label}</span>
      </label>
      <p id={`${id}-help`} className="text-xs text-muted">
        {help}
      </p>
    </div>
  );
}

function Acknowledgement({
  id,
  limitsId,
  text,
  checked,
  problem,
  disabled,
  set,
}: {
  id: string;
  limitsId: string;
  text: string;
  checked: boolean;
  problem: string | undefined;
  disabled: boolean;
  set: (checked: boolean) => void;
}): ReactNode {
  return (
    <div className={group}>
      <label className={check}>
        <input
          id={id}
          type="checkbox"
          disabled={disabled}
          checked={checked}
          aria-invalid={problem !== undefined}
          aria-describedby={problem === undefined ? limitsId : `${id}-error ${limitsId}`}
          onChange={(event) => set(event.target.checked)}
        />
        <span>{text}</span>
      </label>
      <Problem id={`${id}-error`} text={problem} />
    </div>
  );
}

function LaunchFooter({
  action,
  problem,
  submitLabel,
  onClose,
}: {
  action: Action;
  problem: string | undefined;
  submitLabel: string;
  onClose: () => void;
}): ReactNode {
  return (
    <>
      {problem === undefined ? null : (
        <p className="text-sm text-danger" role="alert">
          {problem}
        </p>
      )}
      {action.error === null ? null : (
        <p className="text-sm text-danger" role="alert">
          {queueErrorSentence(action.error)}
        </p>
      )}
      <div className="flex flex-wrap justify-end gap-2">
        <Button disabled={action.busy} onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" busy={action.busy}>
          {submitLabel}
        </Button>
      </div>
    </>
  );
}

function toggled<Value extends string>(values: readonly Value[], value: Value, on: boolean) {
  return on
    ? [...values.filter((item) => item !== value), value]
    : values.filter((item) => item !== value);
}

function ActiveChecksForm({
  surfaces,
  surfacesPartial,
  ...props
}: LaunchFormProps & {
  surfaces: readonly SurfaceItem[] | null;
  surfacesPartial: boolean;
}): ReactNode {
  const id = useId();
  const [values, setValues] = useState(defaultActiveChecksForm);
  const { form, errors, submit } = useLaunch('active', props, () =>
    validateActiveChecks(props.workflow.id, values)
  );
  const busy = props.action.busy;
  const requests = wholeNumber(
    values.max_requests,
    REDTEAM_ACTIVE_LIMITS.minRequests,
    REDTEAM_ACTIVE_LIMITS.maxRequests
  );
  return (
    <form ref={form} noValidate className="flex flex-col gap-3" onSubmit={submit}>
      <p className={hint}>
        Active checks send bounded, non-destructive payloads from the native catalog to reviewed
        surfaces of this workflow and compare the responses. This dialog queues the run. It does not
        show a result.
      </p>
      <fieldset
        className={group}
        aria-describedby={
          errors.surface_ids === undefined
            ? `${id}-surfaces-help`
            : `${id}-surfaces-help ${id}-surfaces-error`
        }
      >
        <legend className={legend}>Surfaces (optional)</legend>
        <p id={`${id}-surfaces-help`} className="text-xs text-muted">
          Leave every box clear to test all reviewed surfaces. Tick 1 to{' '}
          {REDTEAM_ACTIVE_LIMITS.maxSurfaces} to limit the run. Only surfaces that active checks can
          test are offered: reviewed HTTP routes and services, except HEAD and DELETE.
          {surfacesPartial
            ? ' This workflow has more surfaces than this dialog lists. Clear the selection to include them.'
            : ''}
        </p>
        {surfaces === null ? (
          <p className="text-sm text-muted">
            The surfaces of this workflow have not been read, so this run cannot be limited here.
          </p>
        ) : surfaces.length === 0 ? (
          <p className="text-sm text-muted">
            No surface that active checks can test is recorded for this workflow.
          </p>
        ) : (
          <div className="max-h-40 overflow-y-auto rounded-[var(--radius-control)] border border-line px-2">
            {surfaces.map((surface) => (
              <label key={surface.id} className={check}>
                <input
                  type="checkbox"
                  disabled={busy}
                  checked={values.surface_ids.includes(surface.id)}
                  aria-invalid={errors.surface_ids !== undefined}
                  onChange={(event) =>
                    setValues({
                      ...values,
                      surface_ids: toggled(values.surface_ids, surface.id, event.target.checked),
                    })
                  }
                />
                <span>
                  {surface.method ?? surface.kind} {surface.location.text}
                </span>
              </label>
            ))}
          </div>
        )}
        <p className="text-xs text-muted">
          {values.surface_ids.length === 0
            ? 'Selected: all reviewed surfaces.'
            : `Selected: ${values.surface_ids.length} of ${surfaces?.length ?? 0} listed.`}
        </p>
        <Problem id={`${id}-surfaces-error`} text={errors.surface_ids} />
      </fieldset>
      <fieldset
        className={group}
        aria-describedby={
          errors.check_classes === undefined
            ? `${id}-classes-help`
            : `${id}-classes-help ${id}-classes-error`
        }
      >
        <legend className={legend}>Check classes</legend>
        <p id={`${id}-classes-help`} className="text-xs text-muted">
          The catalog settles these ledger classes with deterministic proof. Clear a class to leave
          it out of this run.
        </p>
        <div className="grid gap-x-3 md:grid-cols-2">
          {REDTEAM_ACTIVE_CLASSES.map((name) => (
            <label key={name} className={check}>
              <input
                type="checkbox"
                disabled={busy}
                checked={values.check_classes.includes(name)}
                aria-invalid={errors.check_classes !== undefined}
                onChange={(event) =>
                  setValues({
                    ...values,
                    check_classes: toggled(values.check_classes, name, event.target.checked),
                  })
                }
              />
              <span>{ACTIVE_CLASS_LABELS[name]}</span>
            </label>
          ))}
        </div>
        <Problem id={`${id}-classes-error`} text={errors.check_classes} />
      </fieldset>
      <Field
        label="Coverage"
        htmlFor={`${id}-coverage`}
        hint="Full tests every selected class on every parameter. Ledger tests only the checks that the planner derived from parameter names."
      >
        <select
          id={`${id}-coverage`}
          className={INPUT}
          disabled={busy}
          value={values.coverage}
          onChange={(event) =>
            setValues({ ...values, coverage: event.target.value === 'ledger' ? 'ledger' : 'full' })
          }
        >
          <option value="full">Full</option>
          <option value="ledger">Ledger</option>
        </select>
      </Field>
      <fieldset className="flex min-w-0 flex-col gap-2">
        <legend className={legend}>Run options</legend>
        <Option
          id={`${id}-mutating`}
          label="Send write methods (POST, PUT, PATCH)"
          help="Off: only surfaces read with GET are tested. On: POST, PUT and PATCH surfaces are tested too, which can change data on the target. DELETE is never sent."
          checked={values.include_mutating}
          disabled={busy}
          set={(include_mutating) => setValues({ ...values, include_mutating })}
        />
        <Option
          id={`${id}-recheck`}
          label="Recheck decided checks"
          help="Tests checks again that already have a pass or finding outcome, and records a rejected candidate again if the weakness is proven again. A recheck never closes an open finding."
          checked={values.recheck}
          disabled={busy}
          set={(recheck) => setValues({ ...values, recheck })}
        />
        <Option
          id={`${id}-discover`}
          label="Store discovered endpoints"
          help="Links and forms found in responses are stored as surfaces with a pending review. A discovered surface is tested only after a reviewer accepts it."
          checked={values.discover}
          disabled={busy}
          set={(discover) => setValues({ ...values, discover })}
        />
      </fieldset>
      <NumberField
        id={`${id}-requests`}
        label={`Request budget (${REDTEAM_ACTIVE_LIMITS.minRequests}-${REDTEAM_ACTIVE_LIMITS.maxRequests})`}
        help="The most requests this run may send in total."
        value={values.max_requests}
        problem={errors.max_requests}
        disabled={busy}
        set={(max_requests) => setValues({ ...values, max_requests })}
      />
      <PrincipalField
        id={`${id}-principal`}
        principals={props.principals}
        value={values.principal_id}
        disabled={busy}
        set={(principal_id) => setValues({ ...values, principal_id })}
      />
      <RunLimits
        id={`${id}-limits`}
        items={[
          budgetLine(
            requests,
            REDTEAM_ACTIVE_LIMITS.minRequests,
            REDTEAM_ACTIVE_LIMITS.maxRequests
          ),
          scopeLine(props.workflow),
          'DELETE is never sent.',
          values.include_mutating ? WRITE_METHODS_ON : WRITE_METHODS_OFF,
          'Results wait for review: a proven weakness is stored as a candidate, and it is filed as a finding only when a reviewer accepts it.',
          ONE_RUN,
        ]}
      />
      <Acknowledgement
        id={`${id}-acknowledge`}
        limitsId={`${id}-limits`}
        text="I authorize these active checks within the workflow scope."
        checked={values.acknowledged}
        problem={errors.acknowledged}
        disabled={busy}
        set={(acknowledged) => setValues({ ...values, acknowledged })}
      />
      <LaunchFooter
        action={props.action}
        problem={errors.form}
        submitLabel="Queue active checks"
        onClose={props.onClose}
      />
    </form>
  );
}

function CrawlForm(props: LaunchFormProps): ReactNode {
  const id = useId();
  const [values, setValues] = useState(defaultCrawlForm);
  const { form, errors, submit } = useLaunch('crawl', props, () =>
    validateCrawl(props.workflow.id, values)
  );
  const busy = props.action.busy;
  const requests = wholeNumber(
    values.max_requests,
    REDTEAM_ACTIVE_LIMITS.minRequests,
    REDTEAM_TOOL_LIMITS.crawlMaxRequests
  );
  return (
    <form ref={form} noValidate className="flex flex-col gap-3" onSubmit={submit}>
      <p className={hint}>
        The bundled katana crawler reads pages of the in-scope origins of this workflow through a
        proxy that enforces the workflow scope. This dialog queues the crawl. It does not show a
        result.
      </p>
      <NumberField
        id={`${id}-depth`}
        label={`Crawl depth (1-${REDTEAM_TOOL_LIMITS.crawlMaxDepth})`}
        help="How many links the crawler follows from a starting page."
        value={values.depth}
        problem={errors.depth}
        disabled={busy}
        set={(depth) => setValues({ ...values, depth })}
      />
      <NumberField
        id={`${id}-requests`}
        label={`Request budget (${REDTEAM_ACTIVE_LIMITS.minRequests}-${REDTEAM_TOOL_LIMITS.crawlMaxRequests})`}
        help="The most requests this crawl may send in total."
        value={values.max_requests}
        problem={errors.max_requests}
        disabled={busy}
        set={(max_requests) => setValues({ ...values, max_requests })}
      />
      <PrincipalField
        id={`${id}-principal`}
        principals={props.principals}
        value={values.principal_id}
        disabled={busy}
        set={(principal_id) => setValues({ ...values, principal_id })}
      />
      <RunLimits
        id={`${id}-limits`}
        items={[
          budgetLine(
            requests,
            REDTEAM_ACTIVE_LIMITS.minRequests,
            REDTEAM_TOOL_LIMITS.crawlMaxRequests
          ),
          scopeLine(props.workflow),
          'The crawler reads pages. It does not submit forms.',
          'DELETE is never sent. A crawl sends no write method (POST, PUT, PATCH).',
          'Results wait for review: an endpoint the crawl finds is stored as a surface with a pending review, and it is tested only after a reviewer accepts it.',
          ONE_RUN,
        ]}
      />
      <Acknowledgement
        id={`${id}-acknowledge`}
        limitsId={`${id}-limits`}
        text="I authorize this crawl within the workflow scope."
        checked={values.acknowledged}
        problem={errors.acknowledged}
        disabled={busy}
        set={(acknowledged) => setValues({ ...values, acknowledged })}
      />
      <LaunchFooter
        action={props.action}
        problem={errors.form}
        submitLabel="Queue crawl"
        onClose={props.onClose}
      />
    </form>
  );
}

function TemplatesForm(props: LaunchFormProps): ReactNode {
  const id = useId();
  const [values, setValues] = useState(defaultTemplatesForm);
  const { form, errors, submit } = useLaunch('templates', props, () =>
    validateTemplates(props.workflow.id, values)
  );
  const busy = props.action.busy;
  const requests = wholeNumber(
    values.max_requests,
    REDTEAM_ACTIVE_LIMITS.minRequests,
    REDTEAM_TOOL_LIMITS.templatesMaxRequests
  );
  return (
    <form ref={form} noValidate className="flex flex-col gap-3" onSubmit={submit}>
      <p className={hint}>
        Bundled nuclei templates request known exposure and vulnerability patterns on the in-scope
        origins of this workflow through a proxy that enforces the workflow scope. This dialog
        queues the run. It does not show a result.
      </p>
      <fieldset
        className={group}
        aria-describedby={
          errors.profiles === undefined
            ? `${id}-profiles-help`
            : `${id}-profiles-help ${id}-profiles-error`
        }
      >
        <legend className={legend}>Template profiles</legend>
        <p id={`${id}-profiles-help`} className="text-xs text-muted">
          Tick at least one group of templates. Default logins is refused unless Send write methods
          is ticked.
        </p>
        {REDTEAM_TEMPLATE_PROFILES.map((name) => (
          <label key={name} className={check}>
            <input
              type="checkbox"
              disabled={busy}
              checked={values.profiles.includes(name)}
              aria-invalid={errors.profiles !== undefined}
              onChange={(event) =>
                setValues({
                  ...values,
                  profiles: toggled(values.profiles, name, event.target.checked),
                })
              }
            />
            <span>{TEMPLATE_PROFILE_LABELS[name]}</span>
          </label>
        ))}
        <Problem id={`${id}-profiles-error`} text={errors.profiles} />
      </fieldset>
      <Option
        id={`${id}-mutating`}
        label="Send write methods (POST, PUT, PATCH)"
        help="Off: a POST, PUT or PATCH request of a template is refused. On: such requests are sent, which can change data on the target. DELETE is never sent."
        checked={values.include_mutating}
        disabled={busy}
        set={(include_mutating) => setValues({ ...values, include_mutating })}
      />
      <NumberField
        id={`${id}-requests`}
        label={`Request budget (${REDTEAM_ACTIVE_LIMITS.minRequests}-${REDTEAM_TOOL_LIMITS.templatesMaxRequests})`}
        help="The most requests this run may send in total."
        value={values.max_requests}
        problem={errors.max_requests}
        disabled={busy}
        set={(max_requests) => setValues({ ...values, max_requests })}
      />
      <PrincipalField
        id={`${id}-principal`}
        principals={props.principals}
        value={values.principal_id}
        disabled={busy}
        set={(principal_id) => setValues({ ...values, principal_id })}
      />
      <RunLimits
        id={`${id}-limits`}
        items={[
          budgetLine(
            requests,
            REDTEAM_ACTIVE_LIMITS.minRequests,
            REDTEAM_TOOL_LIMITS.templatesMaxRequests
          ),
          scopeLine(props.workflow),
          'DELETE is never sent.',
          values.include_mutating ? WRITE_METHODS_ON : WRITE_METHODS_OFF,
          'Results wait for review: a template match is stored as a candidate, and it is filed as a finding only when a reviewer accepts it.',
          ONE_RUN,
        ]}
      />
      <Acknowledgement
        id={`${id}-acknowledge`}
        limitsId={`${id}-limits`}
        text="I authorize these template checks within the workflow scope."
        checked={values.acknowledged}
        problem={errors.acknowledged}
        disabled={busy}
        set={(acknowledged) => setValues({ ...values, acknowledged })}
      />
      <LaunchFooter
        action={props.action}
        problem={errors.form}
        submitLabel="Queue template checks"
        onClose={props.onClose}
      />
    </form>
  );
}

// Each form mounts when its dialog opens, so every opening starts from the defaults with the
// acknowledgement clear. A pending request keeps the dialog open.
function close(props: LaunchDialogProps): () => void {
  return () => {
    if (!props.action.busy) props.onClose();
  };
}

export function ActiveChecksDialog({
  surfaces,
  surfacesPartial,
  ...props
}: LaunchDialogProps & {
  surfaces: readonly SurfaceItem[] | null;
  surfacesPartial: boolean;
}): ReactNode {
  const { open, ...form } = props;
  return (
    <Dialog open={open} title="Run active checks" onClose={close(props)}>
      <ActiveChecksForm surfaces={surfaces} surfacesPartial={surfacesPartial} {...form} />
    </Dialog>
  );
}

export function CrawlDialog(props: LaunchDialogProps): ReactNode {
  const { open, ...form } = props;
  return (
    <Dialog open={open} title="Crawl for endpoints" onClose={close(props)}>
      <CrawlForm {...form} />
    </Dialog>
  );
}

export function TemplatesDialog(props: LaunchDialogProps): ReactNode {
  const { open, ...form } = props;
  return (
    <Dialog open={open} title="Run template checks" onClose={close(props)}>
      <TemplatesForm {...form} />
    </Dialog>
  );
}
