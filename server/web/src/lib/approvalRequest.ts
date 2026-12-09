import { ref } from 'vue'
import { api, problemCode, type ChangeRequestCreate } from '../api/client'
import { setApprovalHandler, type ApprovalCall, type ApprovalOutcome } from '../api/approvals'
import { useConfirm } from '../composables/useConfirm'
import { referenceMax, reasonMax } from './approvals'
import { startStepUp, stepUpRequired } from './stepUp'

/** What the portal tells after a request: the new request to link to, or the problem code of a failure. */
export type ApprovalNotice = { id: string } | { code: string }

/** The notice the shell shows as a snackbar; null once dismissed. */
export const approvalNotice = ref<ApprovalNotice | null>(null)

/** The step-up action and target of a request that waits for the identity confirmation. */
export const requestStepUp = { action: 'approval-request', target: 'organization' } as const

type Translate = (key: string, named?: Record<string, unknown>) => string

/** Creates the change request; the notice is set on success and on a failure that is not a step-up. */
export async function createChangeRequest(input: ChangeRequestCreate): Promise<ApprovalOutcome> {
  const { data, error } = await api.POST('/api/v1/change-requests', { params: { header: { 'X-Paddock-CSRF': '1' } }, body: input })
  if (data) {
    approvalNotice.value = { id: data.id }
    return { kind: 'requested' }
  }
  const code = problemCode(error)
  if (code === stepUpRequired) {
    startStepUp(requestStepUp.action, requestStepUp.target, input)
    return { kind: 'declined' }
  }
  approvalNotice.value = { code }
  return { kind: 'problem', code }
}

/**
 * Makes the shell answer a held-back save with the dialog Request approval (plan M21 decision 37). Returns the
 * function that removes the handler again.
 */
export function installApprovalRequests(t: Translate): () => void {
  const confirm = useConfirm()
  setApprovalHandler(async (call: ApprovalCall): Promise<ApprovalOutcome> => {
    const answer = await confirm({
      title: t('approvals.request.title'),
      message: t('approvals.request.message', { operation: t('approvals.operations.' + call.operation) }),
      confirmLabel: t('approvals.request.label'),
      reason: { label: t('approvals.request.reason'), hint: t('approvals.request.reasonHint'), required: true, minLength: 2, maxLength: reasonMax },
      reference: { label: t('approvals.request.reference'), hint: t('approvals.request.referenceHint'), maxLength: referenceMax },
    })
    if (!answer) return { kind: 'declined' }
    return createChangeRequest({
      operation: call.operation, path_params: call.pathParams, body: call.body, reason: answer.reason,
      change_ref: answer.reference ? answer.reference : undefined,
    })
  })
  return () => setApprovalHandler(null)
}
