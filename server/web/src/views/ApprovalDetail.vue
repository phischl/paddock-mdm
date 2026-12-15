<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import StatusChip from '../components/StatusChip.vue'
import TimeCell from '../components/TimeCell.vue'
import type { ChangeRequest } from '../api/client'
import { useConfirm } from '../composables/useConfirm'
import { usePending } from '../composables/usePending'
import {
  changeRequestStatus, decideApproval, getApproval, isOwnRequest, reasonMax, reviewVerbs, summarize, type ApprovalVerb,
} from '../lib/approvals'
import { useProblemText } from '../lib/problems'
import { resumeStepUp, startStepUp, stepUpRequired, withoutStepUpParam } from '../lib/stepUp'
import { useSessionStore } from '../stores/session'

/**
 * One change request (plan M21 decision 38): what it asks for in readable lines, the reason, the decision and the
 * result. An administrator other than the requester approves or rejects it after a step-up; the requester cancels it.
 */
const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const confirm = useConfirm()
const problemText = useProblemText()
const session = useSessionStore()
const { pending, run } = usePending()

const id = computed(() => String(route.params.id))
const request = ref<ChangeRequest | null>(null)
const problem = ref('')
const done = ref('')

const verbs = computed(() => (request.value ? reviewVerbs(request.value, session.canDelete, session.me?.id) : []))
const own = computed(() => !!request.value && isOwnRequest(request.value, session.me?.id))
const showSelfApprovalHint = computed(() => session.canDelete && request.value?.state === 'requested' && own.value)
const lines = computed(() => (request.value ? [...summarize(request.value.path_params), ...summarize(request.value.body)] : []))
const showSetupLinkHint = computed(() => request.value?.operation === 'createUser' && request.value.state === 'executed')

/** The pending verb of a step-up: the request and the reason typed (never a secret). */
interface Pending {
  id: string
  reason: string
}
const stepUpAction = (verb: ApprovalVerb) => 'approval-' + verb

async function send(verb: ApprovalVerb, reason: string): Promise<void> {
  const res = await decideApproval(id.value, verb, reason)
  if (res === stepUpRequired) {
    startStepUp(stepUpAction(verb), 'change-request', { id: id.value, reason } satisfies Pending)
    return
  }
  if (typeof res === 'string') {
    problem.value = res
    return
  }
  request.value = res
  done.value = t('approvals.done.' + verb)
}

async function act(verb: ApprovalVerb): Promise<void> {
  problem.value = ''
  done.value = ''
  const key = 'approvals.review.' + verb
  const operation = t('approvals.operations.' + request.value?.operation)
  const base = { title: t(key + '.title'), message: t(key + '.message', { operation }), confirmLabel: t(key + '.label') }
  if (verb === 'reject') {
    const answer = await confirm({
      ...base, destructive: true, reason: { label: t('approvals.review.reject.reason'), required: true, minLength: 2, maxLength: reasonMax },
    })
    if (answer) await send(verb, answer.reason)
    return
  }
  const confirmed = await confirm({
    ...base, destructive: verb === 'approve', warning: verb === 'approve' ? t('approvals.approveNotice') : undefined,
  })
  if (confirmed) await send(verb, '')
}

async function load(): Promise<void> {
  const res = await getApproval(id.value)
  if (typeof res === 'string') {
    problem.value = res
    return
  }
  request.value = res
}

async function resume(): Promise<void> {
  for (const verb of ['approve', 'reject', 'cancel'] as ApprovalVerb[]) {
    const resumed = resumeStepUp<Pending>(stepUpAction(verb), 'change-request')
    if (!resumed) continue
    await router.replace(withoutStepUpParam())
    if (resumed.failed) {
      problem.value = 'step_up_failed'
      return
    }
    // The confirmation was given before the step-up; it is not asked twice.
    await send(verb, resumed.payload.reason)
    return
  }
}

onMounted(async () => {
  await load()
  await run(resume)
})
</script>

<template>
  <section class="page">
    <p>
      <RouterLink :to="{ name: 'approvals' }">
        {{ t('approvals.back') }}
      </RouterLink>
    </p>
    <h1>{{ request ? t('approvals.operations.' + request.operation) : t('approvals.title') }}</h1>
    <p
      v-if="problem"
      class="form-error"
      role="alert"
    >
      {{ problemText(problem) }}
    </p>
    <p
      v-if="done"
      role="status"
      data-testid="approval-done"
    >
      {{ done }}
    </p>
    <template v-if="request">
      <v-alert
        v-if="request.state === 'executed'"
        type="success"
        variant="tonal"
        class="conflict"
        data-testid="approval-result"
      >
        {{ t('approvals.result.executed') }}
      </v-alert>
      <v-alert
        v-else-if="request.state === 'failed' && request.result_code === 'outcome_unknown'"
        type="warning"
        variant="tonal"
        class="conflict"
        data-testid="approval-result"
      >
        {{ t('approvals.result.outcomeUnknown') }}
      </v-alert>
      <v-alert
        v-else-if="request.state === 'failed'"
        type="error"
        variant="tonal"
        class="conflict"
        data-testid="approval-result"
      >
        {{ t('approvals.result.failed', { code: request.result_code ?? 'internal' }) }}
        {{ problemText(request.result_code) }}
      </v-alert>
      <v-alert
        v-if="showSetupLinkHint"
        type="info"
        variant="tonal"
        class="conflict"
        data-testid="approval-setup-link-hint"
      >
        {{ t('approvals.userSetupLinkHint') }}
      </v-alert>
      <dl class="approval-facts">
        <dt>{{ t('approvals.state') }}</dt>
        <dd>
          <StatusChip
            :status="changeRequestStatus(request.state, request.result_code).status"
            :label="t(changeRequestStatus(request.state, request.result_code).label)"
          />
        </dd>
        <dt>{{ t('approvals.requestedBy') }}</dt>
        <dd>{{ request.requested_by_name }}</dd>
        <dt>{{ t('approvals.requestedAt') }}</dt>
        <dd><TimeCell :iso="request.requested_at" /></dd>
        <dt>{{ t('approvals.expiresAt') }}</dt>
        <dd><TimeCell :iso="request.expires_at" /></dd>
        <dt>{{ t('approvals.reason') }}</dt>
        <dd data-testid="approval-reason">
          {{ request.reason }}
        </dd>
        <template v-if="request.change_ref">
          <dt>{{ t('approvals.reference') }}</dt>
          <dd>{{ request.change_ref }}</dd>
        </template>
        <template v-if="request.decided_by_name">
          <dt>{{ t('approvals.decidedBy') }}</dt>
          <dd>{{ request.decided_by_name }}</dd>
        </template>
        <template v-if="request.decision_reason">
          <dt>{{ t('approvals.decisionReason') }}</dt>
          <dd>{{ request.decision_reason }}</dd>
        </template>
      </dl>
      <h2>{{ t('approvals.summary') }}</h2>
      <dl
        class="approval-facts"
        data-testid="approval-summary"
      >
        <template
          v-for="line in lines"
          :key="line.key"
        >
          <dt>{{ line.key }}</dt>
          <dd>
            <pre
              v-if="line.block"
              class="approval-block"
            >{{ line.value }}</pre>
            <template v-else>
              {{ line.value }}
            </template>
          </dd>
        </template>
      </dl>
      <p
        v-if="showSelfApprovalHint"
        class="summary"
        data-testid="approval-self-hint"
      >
        {{ t('approvals.selfApproval') }}
      </p>
      <div
        v-if="session.canDelete && request.state === 'requested'"
        class="form-actions"
      >
        <v-btn
          v-if="own"
          variant="outlined"
          :loading="pending"
          :disabled="pending"
          data-testid="approval-cancel"
          @click="run(() => act('cancel'))"
        >
          {{ t('approvals.review.cancel.label') }}
        </v-btn>
        <v-btn
          variant="outlined"
          :disabled="pending || !verbs.includes('reject')"
          data-testid="approval-reject"
          @click="run(() => act('reject'))"
        >
          {{ t('approvals.review.reject.label') }}
        </v-btn>
        <v-btn
          color="primary"
          variant="flat"
          :disabled="pending || !verbs.includes('approve')"
          data-testid="approval-approve"
          @click="run(() => act('approve'))"
        >
          {{ t('approvals.review.approve.label') }}
        </v-btn>
      </div>
    </template>
  </section>
</template>

<style scoped>
.approval-facts {
  display: grid;
  grid-template-columns: max-content 1fr;
  gap: var(--pd-space-1) var(--pd-space-4);
}

.approval-facts dt {
  color: var(--pd-text-muted);
  overflow-wrap: anywhere;
}

.approval-facts dd {
  margin: 0;
  min-width: 0;
  overflow-wrap: anywhere;
}

.approval-block {
  margin: 0;
  max-height: 24rem;
  overflow: auto;
  white-space: pre-wrap;
  font-family: var(--pd-font-mono);
}
</style>
