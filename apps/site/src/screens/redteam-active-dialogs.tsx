// Launch dialogs for active testing on an authorized red-team workflow: the native check catalog,
// the bundled katana crawl, bundled nuclei templates, and the full assessment that runs the three
// as a chain. Each dialog of a run shows every option of its capability input; the assessment
// dialog shows the choices of the chain and states the depth and budgets it runs with. Every
// dialog shows the limits that hold, and an acknowledgement that starts clear every time it
// opens. A dialog queues a job. It never reports a result.

import { type FormEvent, type ReactNode, useId, useLayoutEffect, useRef, useState } from 'react';
import {
  REDTEAM_ACTIVE_CLASSES,
  REDTEAM_ACTIVE_LIMITS,
  REDTEAM_ASSESSMENT_STAGES,
  REDTEAM_TEMPLATE_PROFILES,
  REDTEAM_TOOL_LIMITS,
  type RedteamTemplateProfile,
} from '@panoptes/core/redteam-active';
import { Button, Dialog, Field, INPUT, useApp } from '../ui.js';
import { check, hint, Problem, type useAction } from './workflow-ui.js';
import {
  redteamAssessmentResultSchema,
  redteamQueueResultSchema,
  type RedteamAssessmentResult,
  type RedteamQueueResult,
  type RedteamWorkflowItem,
} from './redteam-api.js';
import {
  ACTIVE_CLASS_LABELS,
  ACTIVE_RUNS,
  ASSESSMENT_LIMITS,
  ASSESSMENT_OPERATION,
  ASSESSMENT_STAGE_LABELS,
  TEMPLATE_PROFILE_LABELS,
  assessmentErrorSentence,
  defaultActiveChecksForm,
  defaultAssessmentForm,
  defaultCrawlForm,
  defaultTemplatesForm,
  queueErrorSentence,
  validateActiveChecks,
  validateAssessment,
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

export interface AssessmentDialogProps extends Omit<LaunchDialogProps, 'onQueued'> {
  onQueued: (result: RedteamAssessmentResult) => void;
}
type AssessmentFormProps = Omit<AssessmentDialogProps, 'open'>;

const legend = 'text-sm font-medium';
// The console's own rule for form borders comes after the invalid-field rule of parts.css and
// wins over it, so a failing field states its `--status-stop` border here.
const INVALID_BORDER = 'aria-[invalid=true]:border-stop!';
const group = 'flex min-w-0 flex-col gap-1';
function writeMethodsLine(on: boolean, subject = 'this run'): string {
  return on
    ? `Write methods (POST, PUT, PATCH) are on for ${subject}.`
    : `Write methods (POST, PUT, PATCH) are off for ${subject}. Tick Send write methods to allow them.`;
}
function delayLine(on: boolean, subject = 'this run'): string {
  return on
    ? `Delay payloads are on for ${subject}. A proven one holds a request on the target for up to five seconds.`
    : `Delay payloads are off for ${subject}. An injection that shows nothing in the answer is not tested.`;
}
const DELAY_LABEL = 'Send delay payloads';
const DELAY_HELP =
  'On: a check may ask a database or a shell to wait three seconds, and five seconds to confirm. A wait is the only proof for an injection that shows nothing in the answer. Off: no payload asks for a wait.';
const ONE_RUN = 'A workflow holds one queued or running run of this kind. The job has one attempt.';
const DISCOVERED_WAIT =
  'Discovered surfaces wait for review. A stage tests only surfaces that are past review.';
const DISCOVERED_ACCEPTED =
  'Discovered surfaces are accepted without review: in-scope surfaces that the crawl or the active checks discover are tested by the stages that follow.';

function budgetLine(requests: number | null, min: number, max: number): string {
  return requests === null
    ? `Request budget: a whole number from ${min} to ${max}. A refused request is not counted.`
    : `Request budget: at most ${requests} requests (${min} to ${max} allowed). A refused request is not counted.`;
}

function scopeLine(workflow: RedteamWorkflowItem): string {
  return `Every request is checked against the workflow scope and the shared limit of ${workflow.rate_limit} requests per second for each host.`;
}

/** Validates in place, moves focus to the first field that failed, and queues on success. */
function useQueueForm<Name extends string, Input extends object>(
  action: Action,
  validate: () => Validation<Name, Input>,
  queue: (input: Input) => Promise<void>
) {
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
      action.reset();
      setErrors(result.errors);
      setAttempt((count) => count + 1);
      return;
    }
    setErrors({});
    action.run(() => queue(result.input));
  }
  return { form, errors, submit };
}

/** The form of one run: it queues with the operation of its kind. */
function useLaunch<Name extends string, Input extends object>(
  kind: ActiveRunKind,
  props: LaunchFormProps,
  validate: () => Validation<Name, Input>
) {
  const { api } = useApp();
  return useQueueForm(props.action, validate, async (input) => {
    props.onQueued(
      kind,
      await api.call(ACTIVE_RUNS[kind].operation, input, redteamQueueResultSchema)
    );
  });
}

function RunLimits({
  id,
  title = 'Limits of this run',
  items,
}: {
  id: string;
  title?: string;
  items: readonly string[];
}): ReactNode {
  return (
    <div id={id} className="rounded-[var(--radius-control)] border border-line p-3">
      <h3 id={`${id}-title`} className="text-sm font-medium">
        {title}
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
  sentence = queueErrorSentence,
  onClose,
}: {
  action: Action;
  problem: string | undefined;
  submitLabel: string;
  /** The sentence for a refusal of this request. */
  sentence?: (code: string) => string;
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
          {sentence(action.error)}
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

function TemplateProfiles({
  id,
  selected,
  problem,
  disabled,
  set,
}: {
  id: string;
  selected: readonly RedteamTemplateProfile[];
  problem: string | undefined;
  disabled: boolean;
  set: (profiles: RedteamTemplateProfile[]) => void;
}): ReactNode {
  return (
    <fieldset
      className={group}
      aria-describedby={problem === undefined ? `${id}-help` : `${id}-help ${id}-error`}
    >
      <legend className={legend}>Template profiles</legend>
      <p id={`${id}-help`} className="text-xs text-muted">
        Tick at least one group of templates. Default logins is refused unless Send write methods is
        ticked. DAST sends the fuzzing payloads of the upstream templates, which include delays and
        OR conditions: leave it out where a GET request can change data.
      </p>
      {REDTEAM_TEMPLATE_PROFILES.map((name) => (
        <label key={name} className={check}>
          <input
            type="checkbox"
            disabled={disabled}
            checked={selected.includes(name)}
            aria-invalid={problem !== undefined}
            onChange={(event) => set(toggled(selected, name, event.target.checked))}
          />
          <span>{TEMPLATE_PROFILE_LABELS[name]}</span>
        </label>
      ))}
      <Problem id={`${id}-error`} text={problem} />
    </fieldset>
  );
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
          id={`${id}-timing`}
          label={DELAY_LABEL}
          help={DELAY_HELP}
          checked={values.include_timing}
          disabled={busy}
          set={(include_timing) => setValues({ ...values, include_timing })}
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
          writeMethodsLine(values.include_mutating),
          delayLine(values.include_timing),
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
      <TemplateProfiles
        id={`${id}-profiles`}
        selected={values.profiles}
        problem={errors.profiles}
        disabled={busy}
        set={(profiles) => setValues({ ...values, profiles })}
      />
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
          writeMethodsLine(values.include_mutating),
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

function AssessmentForm(props: AssessmentFormProps): ReactNode {
  const id = useId();
  const { api } = useApp();
  const [values, setValues] = useState(defaultAssessmentForm);
  const { form, errors, submit } = useQueueForm(
    props.action,
    () => validateAssessment(props.workflow.id, values),
    async (input) => {
      props.onQueued(await api.call(ASSESSMENT_OPERATION, input, redteamAssessmentResultSchema));
    }
  );
  const busy = props.action.busy;
  const crawl = values.stages.includes('crawl');
  const active = values.stages.includes('active');
  const templates = values.stages.includes('templates');
  return (
    <form ref={form} noValidate className="flex flex-col gap-3" onSubmit={submit}>
      <p className={hint}>
        A full assessment runs the selected stages as a chain in a fixed order: the crawl, then the
        active checks, then the template checks. Each stage is a job of its own and queues the next
        one when it ends. This dialog queues the first stage. It does not show a result.
      </p>
      <fieldset
        className={group}
        aria-describedby={
          errors.stages === undefined ? `${id}-stages-help` : `${id}-stages-help ${id}-stages-error`
        }
      >
        <legend className={legend}>Stages</legend>
        <p id={`${id}-stages-help`} className="text-xs text-muted">
          Tick at least one stage. A stage you clear is left out. The order cannot be changed,
          because discovery comes before testing.
        </p>
        {REDTEAM_ASSESSMENT_STAGES.map((stage) => (
          <label key={stage} className={check}>
            <input
              type="checkbox"
              disabled={busy}
              checked={values.stages.includes(stage)}
              aria-invalid={errors.stages !== undefined}
              onChange={(event) =>
                setValues({
                  ...values,
                  stages: toggled(values.stages, stage, event.target.checked),
                })
              }
            />
            <span>{ASSESSMENT_STAGE_LABELS[stage]}</span>
          </label>
        ))}
        <Problem id={`${id}-stages-error`} text={errors.stages} />
      </fieldset>
      <fieldset className="flex min-w-0 flex-col gap-2">
        <legend className={legend}>Assessment options</legend>
        <Option
          id={`${id}-accept`}
          label="Accept discovered surfaces without review"
          help="Off: discovered surfaces wait for review. On: in-scope surfaces that the crawl or the active checks discover are accepted and tested without a person reviewing them first; every weakness a stage finds still waits for review as a candidate."
          checked={values.accept_discovered}
          disabled={busy}
          set={(accept_discovered) => setValues({ ...values, accept_discovered })}
        />
        <Option
          id={`${id}-mutating`}
          label="Send write methods (POST, PUT, PATCH)"
          help="Off: the active checks test only surfaces read with GET, and a POST, PUT or PATCH request of a template is refused. On: such surfaces are tested and such requests are sent, which can change data on the target. DELETE is never sent, and the crawl sends no write method."
          checked={values.include_mutating}
          disabled={busy}
          set={(include_mutating) => setValues({ ...values, include_mutating })}
        />
        {active ? (
          <Option
            id={`${id}-timing`}
            label={DELAY_LABEL}
            help={`${DELAY_HELP} This option is for the active checks; the fuzzing templates send their own delays.`}
            checked={values.include_timing}
            disabled={busy}
            set={(include_timing) => setValues({ ...values, include_timing })}
          />
        ) : null}
      </fieldset>
      {templates ? (
        <TemplateProfiles
          id={`${id}-profiles`}
          selected={values.profiles}
          problem={errors.profiles}
          disabled={busy}
          set={(profiles) => setValues({ ...values, profiles })}
        />
      ) : null}
      <PrincipalField
        id={`${id}-principal`}
        principals={props.principals}
        value={values.principal_id}
        disabled={busy}
        set={(principal_id) => setValues({ ...values, principal_id })}
      />
      <RunLimits
        id={`${id}-limits`}
        title="Limits of this assessment"
        items={[
          ...(crawl
            ? [
                `Crawl: depth ${ASSESSMENT_LIMITS.depth}, at most ${ASSESSMENT_LIMITS.crawl_max_requests} requests. The crawler reads pages. It does not submit forms.`,
              ]
            : []),
          ...(active
            ? [
                `Active checks: ${ASSESSMENT_LIMITS.coverage} coverage, at most ${ASSESSMENT_LIMITS.active_max_requests} requests.`,
              ]
            : []),
          ...(templates
            ? [`Template checks: at most ${ASSESSMENT_LIMITS.templates_max_requests} requests.`]
            : []),
          'Each stage has its own request budget. A refused request is not counted.',
          scopeLine(props.workflow),
          'DELETE is never sent.',
          writeMethodsLine(values.include_mutating, 'this assessment'),
          ...(active ? [delayLine(values.include_timing, 'the active checks')] : []),
          values.accept_discovered ? DISCOVERED_ACCEPTED : DISCOVERED_WAIT,
          'Results wait for review: a weakness a stage finds is stored as a candidate, and it is filed as a finding only when a reviewer accepts it.',
          'Each stage is one job with one attempt. The assessment is refused while a run of its first stage is queued or running for this workflow.',
        ]}
      />
      <Acknowledgement
        id={`${id}-acknowledge`}
        limitsId={`${id}-limits`}
        text="I authorize this full assessment within the workflow scope."
        checked={values.acknowledged}
        problem={errors.acknowledged}
        disabled={busy}
        set={(acknowledged) => setValues({ ...values, acknowledged })}
      />
      <LaunchFooter
        action={props.action}
        problem={errors.form}
        submitLabel="Queue full assessment"
        sentence={assessmentErrorSentence}
        onClose={props.onClose}
      />
    </form>
  );
}

// Each form mounts when its dialog opens, so every opening starts from the defaults with the
// acknowledgement clear. A pending request keeps the dialog open.
function close(props: Pick<LaunchDialogProps, 'action' | 'onClose'>): () => void {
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

export function AssessmentDialog(props: AssessmentDialogProps): ReactNode {
  const { open, ...form } = props;
  return (
    <Dialog open={open} title="Run full assessment" onClose={close(props)}>
      <AssessmentForm {...form} />
    </Dialog>
  );
}
