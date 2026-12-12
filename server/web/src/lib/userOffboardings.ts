import {
  api, listPage, problemCode, type OffboardingPlan, type OffboardingStep, type UserOffboarding, type UserOffboardingSort,
  type UserOffboardingState,
} from '../api/client'
import type { Status } from './status'
import type { ListFilter, ListParams, Page } from './listQuery'

export const offboardingStates: UserOffboardingState[] = ['running', 'completed', 'completed_with_errors']

/** Filter of the offboarding list: the state of the record. */
export const offboardingFilters: ListFilter[] = [
  {
    kind: 'enum', key: 'state', label: 'userOffboarding.state',
    options: offboardingStates.map((value) => ({ value, title: 'userOffboarding.states.' + value })),
  },
]

/** The step the plan leaves unchecked: deleting the user cannot be undone and stays a deliberate choice. */
export const uncheckedByDefault: OffboardingStep = 'delete_user'

/** Dot colour of a record state and of a step status. */
export function offboardingStateStatus(state: UserOffboardingState): Status {
  return state === 'completed' ? 'ok' : state === 'running' ? 'info' : 'warn'
}

export function stepStatus(status: 'pending' | 'done' | 'failed' | 'skipped'): Status {
  return status === 'done' ? 'ok' : status === 'failed' ? 'critical' : status === 'pending' ? 'info' : 'neutral'
}

/** True when at least one step failed: the only case that offers Retry failed steps. */
export function hasFailedStep(record: UserOffboarding): boolean {
  return record.steps.some((s) => s.status === 'failed')
}

/** The steps to run: the checked steps in the plan's fixed order. */
export function selectedSteps(plan: OffboardingPlan, checked: ReadonlySet<OffboardingStep>): OffboardingStep[] {
  return plan.steps.filter((s) => s.available && checked.has(s.step)).map((s) => s.step)
}

/** The plan of a user's offboarding; the problem code on failure. */
export async function getOffboardingPlan(userID: string): Promise<OffboardingPlan | string> {
  const { data, error } = await api.GET('/api/v1/users/{id}/offboarding-plan', { params: { path: { id: userID } } })
  return data ?? problemCode(error)
}

/** Runs the chosen steps; the finished record or the problem code. */
export async function offboardUser(
  userID: string, body: { steps: OffboardingStep[]; reason: string; confirm_username: string },
): Promise<UserOffboarding | string> {
  const { data, error } = await api.POST('/api/v1/users/{id}/offboard', {
    params: { path: { id: userID }, header: { 'X-Paddock-CSRF': '1' } }, body,
  })
  return data ?? problemCode(error)
}

/** One offboarding record; the problem code on failure. */
export async function getUserOffboarding(id: string): Promise<UserOffboarding | string> {
  const { data, error } = await api.GET('/api/v1/user-offboardings/{id}', { params: { path: { id } } })
  return data ?? problemCode(error)
}

/** Runs the failed steps of a record again; the finished record or the problem code. */
export async function retryUserOffboarding(id: string): Promise<UserOffboarding | string> {
  const { data, error } = await api.POST('/api/v1/user-offboardings/{id}/retry', {
    params: { path: { id }, header: { 'X-Paddock-CSRF': '1' } },
  })
  return data ?? problemCode(error)
}

/** One page of offboarding records for DataList. */
export async function listUserOffboardings(p: ListParams): Promise<Page<UserOffboarding>> {
  return listPage(
    await api.GET('/api/v1/user-offboardings', {
      params: {
        query: {
          page: p.page, page_size: p.page_size, sort: p.sort as UserOffboardingSort, q: p.q,
          state: p.state as UserOffboardingState[],
        },
      },
    }),
  )
}
