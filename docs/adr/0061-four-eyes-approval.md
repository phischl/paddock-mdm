# 0061 — Four-eyes approval for high-risk configuration
Status: Accepted (proposed by the architect and accepted by the maintainer on 2026-12-08: a pull-request review
does not count as the second approval and the declarative path answers 409 while four-eyes is on, only
administrators create change requests, and the platform switch-off is an audited operator command; plan
`docs/plans/M21-compliance-baseline.md`)

## Context

An organization administrator can make every configuration change alone. Only Destroy needs a second person
(architecture §12.3). An auditor who samples a change that grants root asks for the approval (ISO 27001 A.8.32
change management, A.5.3 segregation of duties; roadmap AUD-15). Small organizations have one administrator, so the
rule must be optional.

Facts that bound the design (checked 2026-12-08, `main` at `3466f843`):

- High-risk writes already meet in a few gate functions of the use-case layer: `requireRootGrant` (and the guards
  `grantGuard.check`, `subjectGuard.check`, `requireTokenGroups`, `server/internal/app/rootgrant.go`),
  `requireSensitiveFile` (`managedconfig.go`), the step-up of the dead man's switch (`dms.go`), and the specs of
  software sources and the managed-file settings (`RequiresStepUp`). They are reached from about a dozen admin API
  operations.
- An API token can never satisfy a step-up (ADR 0034 decision 3), so pipelines cannot make these changes today.
- Staged rollouts (ADR 0033) overlay only the rollout-able sections; privilege changes are immediate by decision.
- Every privileged action is recorded by `app.ActionRunner`, exactly one event per attempt; the actor is the
  principal of the request.

## Options

### A. Where a change waits for its approval
- **A1 — Apply the change to the database, hold it back at the compiler until approved.** + Reuses the rollout
  overlay. − Works only for rollout-able sections; a root grant would be visible as applied in the portal and in
  `GET /api/v1/config` while it is not; privilege changes have no before-overlay. Rejected.
- **A2 — A pending variant of every affected resource (draft rows).** − A second state for a dozen tables and every
  read path. Rejected.
- **A3 — A change request stores the refused operation (operation ID, path parameters, body); on approval the
  server executes exactly that operation through its normal handler and use case, under the approver's session.**
  + One mechanism for all gated operations; nothing is half applied; the executed change is audited by its own code
  as today. − The stored input is replayed against a state that may have moved (a fingerprint of the target guards
  against it). **Chosen.**

### B. How an operation learns that it needs approval
- **B1 — A list of endpoints in the HTTP layer.** − The rule "what grants root" lives in the use cases; a list beside
  it drifts.
- **B2 — The existing gate functions answer `approval_required` (409) when the organization has four-eyes on and
  the request is not the execution of an approved change request.** + The rule stays where the step-up rule is; an
  operation that newly reaches a gate is covered at once (and a test forces it into the replay registry).
  **Chosen.**

### C. Who is the actor of the executed change
- **C1 — The requester, impersonated at approval.** − An audit event for an action the named person did not perform
  at that time, with someone else's step-up.
- **C2 — The approver executes; the event carries `change_request_id` and `requested_by`; the request and the
  approval are events of their own.** + Every event names who acted. **Chosen.**

### D. Pipelines and the declarative document
- **D1 — Accept a pull-request review as the approval and record its URL.** − Paddock cannot verify the review; API
  tokens are refused for these changes anyway.
- **D2 — `PUT /api/v1/config` with a gated change answers 409 `approval_required` while four-eyes is on; gated
  changes are made in the portal.** **Chosen** for this release; D1 is a maintainer question.

## Decision

1. **Setting.** `organization_approval_settings.four_eyes_enabled` (default false). Switching it on needs a step-up
   and at least two active organization administrators, counted at the request from the identity provider; a
   deactivated account does not count (409 `second_admin_required`). Switching it
   off is itself a gated operation. A platform administrator can switch it off for an organization that lost its
   second administrator (`paddock-server admin four-eyes disable --org <slug> --reason …`, audited
   `organization.four_eyes_disabled_by_platform`).
2. **Gate.** `app.Approvals.Gate` is called by `requireRootGrant`, `requireSensitiveFile`, the dead man's switch
   enable, the software-source create and update, the managed-file settings change and the approval settings change.
   It returns `problem.ApprovalRequired` (HTTP 409, code `approval_required`) unless four-eyes is off or the context
   carries the approved change request being executed. The refused attempt is recorded by `ActionRunner` as today.
3. **Change request.** `POST /api/v1/change-requests` (`org_admin`, step-up; `operation`, `path_params`, `body`,
   `reason`, optional `change_ref`) stores the request after decoding it strictly with the operation's own request
   type; `GET` list and detail (list contract; `org_auditor` reads); `POST …/{id}/approve` (another `org_admin`,
   step-up; 403 `self_approval` for the requester), `…/reject`, `…/cancel`. States: `requested → executed | failed |
   rejected | cancelled | expired` (7 days). Approval executes the operation at once; a target that changed since the
   request ends it `failed` with `stale_request`.
4. **Audit.** `change_request.requested`, `.approved`, `.rejected`, `.cancelled`, `.expired`; the executed operation
   records its own code with params `change_request_id` and `requested_by`. `change_request.requested` joins the
   security preset of notifications, so the second administrator is told.
5. **Registry.** `changerequest.Operations` maps each gated operation ID to its decoder, target fingerprint and
   executor. A test fails when a use case that reaches the gate has no registry entry. No operation whose request
   body carries a secret value enters the registry (the stored body would keep it).
6. **Not covered.** Lock and Destroy (own two-person path), platform-scope actions, reads and reveals, the urgent
   opt-out of a rollout. They keep their step-up rules.

## Consequences

+ An organization that switches four-eyes on has, for every change that grants root in effect or writes a sensitive
  path, a request with a reason, a second person's approval and the executed change, all in the audit chain.
− Gated changes take two people and two step-ups; with one administrator on holiday they wait up to 7 days. Request
  bodies are stored for the retention of the organization's actions (a managed file's content included — the same
  content the database holds once the change is executed). The declarative path cannot carry gated changes while
  four-eyes is on.
Follow-ups: plan M21 tickets PDK-1179 to PDK-1182; `docs/operations/approvals.md`; `iso27001-mapping.md` rows A.8.32
and A.5.3; retention matrix entry for `change_request`; no new dependency.

## Amendment 2026-12-08 (architect, design review of plan M21)

Corrections within the accepted direction: decision 1 counts only active administrators (a locked or deactivated
second administrator cannot approve, so it must not satisfy the precondition); decision 5 keeps secrets out of
stored request bodies. Device hand-over and user offboarding do not reach the gate (plan M20 decision 30, plan M21
decision 36). Details: plan M21 decisions 25, 33, 35a and 36.

## Amendment 2026-12-09 (architect, PDK-1180)

Decision 5 gets an exception and a second rule. An operation whose success response carries a value that is shown
once and never stored cannot be executed for someone else: the approver's request would receive the value or
nobody would. Such an operation stays out of the registry unless another operation issues the value again. Creating
an enrollment token is the one case today: while four-eyes is on, a token for a device group that gives root grants
is refused with 409 `approval_unavailable` (new code) instead of `approval_required` and cannot be requested; the
administrator creates the token without that group and requests the change of the enrolled device's groups, so the
second administrator approves a named device instead of a token for up to 1000 unknown ones. Creating a user stays
requestable, because the setup link can be issued again. Returning the secret to the approver, storing it for the
requester and gating only auto-approve tokens were rejected; a requestable token whose secret is issued after
approval is an open follow-up. Consequence: the first sentence of *Consequences* holds with this exception — that
change has no request, it is refused. Details: plan M21 amendment 2026-12-09 b.

## Amendment 2026-12-15 (PDK-1291) — outcome unknown

Decision 4 gains the audit code `change_request.outcome_unknown`: an approved request whose change committed in the
first transaction of an operation with an identity-provider step, and whose outcome the server could not record,
ends `failed` with `result_code` `outcome_unknown` and records this code once (actor: system). It joins the security
preset of notifications like `change_request.requested`. Details: plan M21, amendment 2026-12-15 a.
