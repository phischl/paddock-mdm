# Four-eyes approval

An organization can require that a second organization administrator approves every change that grants administrator
(root) rights on devices or writes a sensitive path. Without the setting one administrator makes these changes alone
(with a step-up); with it, the change waits as a *change request* until another administrator approves it, and takes
effect only then. This is the evidence behind ISO 27001 A.8.32 (change management) and A.5.3 (segregation of duties):
a request with a reason, a second person's approval and the executed change, all in the audit log
([iso27001-mapping.md](../compliance/iso27001-mapping.md)). Decision: ADR 0061, plan M21.

The setting is **off** by default, because a small organization may have one administrator. Lock and Destroy keep their
own two-person path ([revocation.md](revocation.md)) and are not part of this.

## 1. Switching it on and off

The page *Approval setting* in the settings navigation (`/settings/approvals`), or `GET`/`PUT /api/v1/settings/approvals` with
`{"four_eyes_enabled": true|false}`. Every portal role reads the setting; `org_admin` changes it, with a step-up
([step-up.md](step-up.md)). The call is the audit event `settings.approvals_changed`.

- **On:** needs at least **two active organization administrators**, counted at the request from the identity provider
  (members of the group `paddock.<slug>.admins`; an account that is deactivated or locked in the identity provider does
  not count). With fewer, the answer is 409 `second_admin_required` and nothing changes. If the identity provider cannot
  list the group, the answer is 502 `upstream_unavailable` and nothing changes. Switching on is not itself a gated
  change.
- **Off:** is itself a gated change. While four-eyes is on, switching it off answers 409 `approval_required`; the portal
  offers the request dialog, and a second administrator approves the switch-off like any other change.
- **The organization lost its second administrator.** Gated changes then wait for up to 7 days for an approval that
  cannot come, and the switch-off cannot be approved either. A **platform operator** switches four-eyes off on the
  control-plane host:

  ```
  ./paddock compose run --rm --no-deps paddock-worker admin four-eyes disable --org <slug> --reason "<text>"
  ```

  `--reason` has 2 to 500 characters and is mandatory; an unknown slug is refused (`no organization has this slug`). The
  command prints `four-eyes approval is off for <slug>`. It is audited as `organization.four_eyes_disabled_by_platform`
  (params `reason` and `was_enabled`) in the organization's own log, so the organization's auditor sees who removed the
  control and why. Open change requests stay open; approving one no longer needs four-eyes, but still executes the stored
  operation. Afterwards restore the second administrator and switch four-eyes on again.

## 2. What needs approval

While four-eyes is on, the use cases that grant root in effect or write a sensitive path answer **409
`approval_required`** instead of making the change; nothing is saved. The gate sits behind the existing role and
step-up checks, so a caller without a fresh step-up still gets `step_up_required` first.

| Change (portal wording) | Operation (API) | Needs approval when |
| --- | --- | --- |
| Create or change a permission profile | `createPermissionProfile`, `updatePermissionProfile` | the profile grants administrator rights (class *full* or a root-equivalent command), or becomes such a profile |
| Assign a permission profile, change an assignment | `createProfileAssignment`, `updateProfileAssignment` | the assignment grants administrator rights in effect |
| Create a user, create a user group, add a user to a group | `createUser`, `createUserGroup`, `addUserGroupMember` | the change gives a user administrator rights on a device |
| Change a device's groups, approve a device, release it from quarantine | `setDeviceGroups`, `approveDevice`, `releaseDeviceQuarantine` | the change gives a user administrator rights on that device |
| Create or change a managed file | `createManagedFile`, `updateManagedFile` | the path is a sensitive path ([step-up.md](step-up.md), *Managed files*) |
| Dead man's switch | `updateDMSSettings` | the switch is enabled |
| Software source | `createSoftwareSource`, `updateSoftwareSource` | always |
| Operator root settings for managed files | `updateManagedFileSettings` | always |
| Four-eyes setting | `updateApprovalSettings` | four-eyes is switched off |

Not covered: Lock and Destroy, platform-scope actions, reads and reveals, the urgent opt-out of a rollout, device
hand-over and user offboarding (they never grant root; with four-eyes on they behave as with it off).

**Pipelines and the declarative document.** A request cannot be made by an API token (the step-up refuses it), and a
declarative `PUT /api/v1/config` (`paddockctl apply`) or the revert of a change set that reaches the gate answers 409
`approval_required` while four-eyes is on; nothing is applied. Make gated changes in the portal. A request is not
accepted for any operation outside the table above (422 `invalid_request`).

**Enrollment tokens** are a special case, see section 6.

## 3. Requesting, approving, rejecting, cancelling

### Requesting

When a save in the portal answers 409 `approval_required`, the portal opens the dialog *Request approval*: a **reason**
(2 to 500 characters; explain the change, including any administrator rights it grants) and an optional **reference**
(up to 200 characters, for example the number of your change record). Confirming stores a change request from the
same operation, path parameters and body; nothing has been changed yet. Through the API, the same is
`POST /api/v1/change-requests` with `operation` (the operation name of the table above), `path_params`, `body`,
`reason` and optional `change_ref`; it answers 201 with the change request, 409 `invalid_state` while four-eyes is off,
and 422 `invalid_request` for an unknown operation, a body the operation does not accept, or a reason or reference
outside the bounds.

Only an `org_admin` with a fresh step-up requests. The request is the audit event `change_request.requested`; it is part
of the security preset of notification destinations ([notifications.md](notifications.md)), so the second
administrator is told. The refused attempt that led to the request is recorded as before, as a failure with
`approval_required`.

No secret is ever stored in a request: an operation whose request body carries a secret value is not requestable, and
the audit events name a request's body only by its SHA-256 (`body_sha256`), never carry it.

### Approving

The page *Approvals* (`/approvals`, roles `org_admin` and `org_auditor`) has the tabs *Waiting for me*, *My requests*
and *All*; the navigation shows the number of requests waiting for you. The detail shows the operation, a readable
summary of the body, the reason, the reference, the requester, the state and the result.

*Approve* needs another `org_admin` with a fresh step-up; the requester gets 403 `self_approval` (the portal disables
the button and says why). Approval executes the stored operation **at once**, in this order, and answers 200 with the
change request in both outcomes:

1. `change_request.approved` is recorded.
2. The stored fingerprint of the target is compared with the target's current state. A different state ends the request
   as `failed` with `result_code: stale_request` (see section 4).
3. The operation runs under the **approver's** session, through the same use case as the direct call.
4. The request ends `executed` (with the ID of the executed change's audit event) or `failed` (with the problem code
   of the operation as `result_code`, or with `outcome_unknown`, see *Interrupted approvals*).

The executed change records its own audit event as it does today, with the extra params `change_request_id` and
`requested_by`; its actor is the approver. So there are three events for one change: *requested*, *approved*, and the
change itself, each naming who acted.

### Rejecting and cancelling

*Reject* needs another `org_admin` and a reason of 2 to 500 characters; no step-up (`change_request.rejected`). The
requester cancels the own request instead (`change_request.cancelled`); the requester gets 403 on *Reject* and any other
administrator gets 403 on *Cancel*. Both answer 409 `invalid_state` unless the request is open.

### The states

`requested` (waiting) → `executed`, `failed`, `rejected`, `cancelled` or `expired`. Only `requested` is open; every other
state is final. A new request is made to try again.

### Expiry

A request expires **7 days** after it was requested. The worker's change request round (every 10 minutes) ends it as
`expired` and records `change_request.expired`. An expired request cannot be approved even in the minutes before the
round has run (409 `invalid_state`).

### Interrupted approvals

Approving *claims* the request; nobody can approve, reject or cancel it a second time while it is executing. If the
server stops before the execution ends, the request stays claimed and shows as waiting. The first worker round an
**hour** after the approval ends it in one of two ways:

- `failed` with `result_code: interrupted`, recorded as `change_request.expired` with `interrupted: true`: the change
  did **not** take effect. A gated change ends its request in its own transaction, so nothing of it committed.
- `failed` with `result_code: outcome_unknown`, recorded as `change_request.outcome_unknown`: the change **may be in
  effect**. Creating a user and adding a user to a group (`createUser`, `addUserGroupMember`) commit their change in
  Paddock before they call the identity provider and mark the request in the same step; if the server stops before
  the outcome is recorded, Paddock cannot tell whether the identity provider applied it. The portal shows the chip
  *Outcome unknown* and a warning. The same happens without a server stop when recording the outcome fails: the
  approval then answers at once with `outcome_unknown`.

`change_request.outcome_unknown` names the approver (`approved_by`) and the event of the attempted change
(`attempt_event_id`), which keeps its own outcome (`unknown` or `failure`). It belongs to the security preset of
notification destinations ([notifications](notifications.md)). After an `outcome_unknown` request, look at the user or
group in Paddock and at the identity provider before you request the change again, and record the check in the change
record.

Accepted residues (RR-164 in [residual risks](../compliance/residual-risks.md)):

- `outcome_unknown` is conservative: a marked request whose identity provider call failed and was undone, followed by
  a failed recording, also ends `outcome_unknown` although nothing is in effect. The reverse never happens.
- An approved operation that no longer reaches the four-eyes gate when it runs commits on its own and is ended by the
  approval afterwards; a server stop in the milliseconds between ends it `interrupted` although its change is in effect.
  A success event of the change itself names the request in `change_request_id`, so an `interrupted` request that such
  an event names can be recognized and treated as executed; failed or denied attempts name the request too and prove
  nothing.
- **Create a user group** (`createUserGroup`) commits the group without members first; the members that give users
  administrator rights are added in the same step that ends the request `executed`, so `failed` or `interrupted` never
  hides such a grant. But after a failed recording or a server stop the request ends `failed` (with a problem code) or
  `interrupted` while the **empty group** exists in Paddock and possibly at the identity provider. It grants nothing;
  a new request for the same slug answers `slug_taken`. After a `failed` or `interrupted` `createUserGroup` request,
  look at the user groups and delete the empty group before you request again.

## 4. Stale requests

A request stores the operation and the state of its target when it was requested (the *fingerprint*: the target's
`updated_at` or, where it has none, the state the operation replaces, such as a device's groups). If the target
changed in between, for example someone edited the managed file or the profile, the approval does **not** execute
the stored change: the request ends `failed` with `result_code: stale_request` and nothing changes. The approval is
recorded (`change_request.approved`) because it happened. Make the change again from the current state and request it
again.

A create has no target, so it has no fingerprint; what it grants is judged when it is executed, see section 7.

## 5. Reading and filtering requests

`GET /api/v1/change-requests` follows the list contract: sort `requested_at` (`-requested_at` default), `q` on the reason
and the requester's name, and the filters `state`, `operation`, `requested_by_id` and `waiting_for_me`. `GET
/api/v1/change-requests/{id}` returns one request. `org_admin` and `org_auditor` read; an operator and anyone outside
the organization do not (404 `not_found` across organizations).

- **`requested_by_id`** is the requester's ID, the same value `GET /api/v1/me` answers as `id`. Two administrators
  with the same display name are told apart by it; the portal never compares names. The tab *My requests* is this
  filter.
- **`waiting_for_me`**: `true` lists the requests the caller could approve now, apart from the step-up: open, not
  being executed, not expired, requested by someone else, and only for an `org_admin`. `false` lists the others. The tab
  *Waiting for me* and the badge in the navigation use it. An API token with the role `org_admin` gets the same rows,
  although it cannot satisfy the step-up of approving.

A request row (with its body, which can contain a managed file's content) is kept 400 days after its decision and
then deleted ([retention.md](../compliance/retention.md)); an open request is never deleted.

## 6. Enrollment tokens: `approval_unavailable`

An enrollment token is shown **once**, in the response that creates it, and Paddock stores only its hash. A request
executes in the approver's session and answers the approver, so the token's secret would reach nobody. Creating an
enrollment token is therefore **not requestable**: with four-eyes on, a token for a device group that grants
administrator rights is refused with **409 `approval_unavailable`** (the portal shows it as an inline problem, not as the
request dialog), and `POST /api/v1/change-requests` with `operation: createEnrollmentToken` answers 422. No token is
created; the refused attempt is recorded once as `enrollment_token.created` with the error `approval_unavailable`.

The way forward:

1. Create the token **without** the root-granting device group (not gated; its secret is shown as usual).
2. Enroll the device.
3. Change the device's groups (`setDeviceGroups`). That change is requested and approved **per device**, so the second
   administrator approves a named device rather than a token that can enroll up to 1000 unknown ones.

A token without a device group, and one whose group grants no administrator rights, is created as before.

A second case follows the same rule: **creating a user** *is* requestable, but its recovery link is shown only in the
direct call. A user created through an approved request is created **without** a setup link being shown (the server
neither stores, logs nor returns it). The detail of an executed `createUser` request says so (*The user was created
without a setup link being shown. Issue one on the user's page.*): on the user's page, or with
`POST /api/v1/users/{id}/enrolment-link` (`org_admin`, step-up), issue the link; it ends the discarded one.

## 7. What an approval covers

Read this before you approve; it is also the answer to an auditor who asks what the second administrator saw.

1. **The change is carried out when it is approved, against the configuration of that moment**, not against the state
   it was requested in. The root-grant guards and the four-eyes gate run in the executing transaction and are the only
   judgement of what the change grants; Paddock evaluates and stores nothing about the effect at the time of the request.
   The approval dialog says so (*Approving carries out this change now, with the profiles, assignments and groups as they
   are at this moment – not as they were when it was requested.*).
2. **One administrator alone can still change the placement of restricted profiles that are harmless on their own**,
   for example give a writer command to one group and the runner of the written path to another, when the organization
   already holds that pair. Neither assignment grants administrator rights, so neither needs an approval. The change
   that brings the two together for a user on a device, a device entering both device groups or a user entering the
   second user group, is the one that grants them, and **it always needs an approval** and is executed by the approver.
   Assigning a profile that grants administrator rights on its own, and changing a profile so that it does, needs an
   approval in every case, also for a group without members.
3. **Approvers check what a request grants.** Paddock does not show the approver the effective grant of a request.
   Open the profiles and groups the request names before you approve a change of groups, memberships or assignments,
   and reject a request whose reason does not explain the administrator rights it grants. Record this instruction for
   your approvers in the ISMS.

The residual risk is RR-153 ([residual-risks.md](../compliance/residual-risks.md)); take it into the risk register with
that ID.

## 8. Evidence

| Question | Evidence |
| --- | --- |
| Who asked for the change, and why? | `change_request.requested` (`reason`, `change_ref`, `body_sha256`), the request in *Approvals* |
| Who approved, and what did they approve? | `change_request.approved` (`requested_by`), the request's stored body |
| Did the change happen, and under whose session? | the executed change's own event (`change_request_id`, `requested_by`, actor = approver); `executed_event_id` of the request |
| Why did it not happen? | `change_request.rejected`, `.cancelled`, `.expired`, `.outcome_unknown`; the request's `result_code` (`stale_request`, `interrupted` (the change did not take effect), `outcome_unknown` (the change may be in effect), or the operation's problem code) |
| When was four-eyes on? | `settings.approvals_changed`; `organization.four_eyes_disabled_by_platform` for the platform switch-off |

All of these are in the audit chain ([audit-codes.md](../compliance/audit-codes.md)). Request rows are conveniences for
the portal; the events are the evidence.

## 9. Trying it once

In a development stack with two organization administrators: switch four-eyes on (*Approval setting*), assign a
permission profile of class *full* to a group (confirm the full rights by typing the profile's name as usual; the save
is then refused and the dialog *Request approval* opens, saying that nothing has been saved yet), request it with a
reason, switch to the other administrator, open *Approvals → Waiting for me*, approve, and read the three audit events:
`change_request.requested`, `change_request.approved` and the change's own event (`profile_assignment.created`, which
names the request in `change_request_id`). Then switch four-eyes off through a request and approval of the same kind.
