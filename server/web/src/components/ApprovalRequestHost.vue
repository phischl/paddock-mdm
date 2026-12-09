<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { approvalNotice, createChangeRequest, installApprovalRequests, requestStepUp } from '../lib/approvalRequest'
import { useProblemText } from '../lib/problems'
import { resumeStepUp, withoutStepUpParam } from '../lib/stepUp'
import type { ChangeRequestCreate } from '../api/client'

/**
 * Shell part of the approval request (plan M21 decision 37): installs the handler that answers a held-back save with
 * the dialog Request approval, repeats a request after its step-up, and tells the outcome in a snackbar.
 */
const { t } = useI18n()
const router = useRouter()
const problemText = useProblemText()
const uninstall = installApprovalRequests((key, named) => t(key, named ?? {}))
onBeforeUnmount(uninstall)

const open = computed({
  get: () => approvalNotice.value !== null,
  set: (value: boolean) => {
    if (!value) approvalNotice.value = null
  },
})
const created = computed(() => (approvalNotice.value && 'id' in approvalNotice.value ? approvalNotice.value.id : null))
const failed = computed(() => (approvalNotice.value && 'code' in approvalNotice.value ? approvalNotice.value.code : null))

onMounted(async () => {
  const resumed = resumeStepUp<ChangeRequestCreate>(requestStepUp.action, requestStepUp.target)
  if (!resumed) return
  await router.replace(withoutStepUpParam())
  if (resumed.failed) {
    approvalNotice.value = { code: 'step_up_failed' }
    return
  }
  await createChangeRequest(resumed.payload)
})
</script>

<template>
  <v-snackbar
    v-model="open"
    :color="failed ? 'error' : 'success'"
    :timeout="12000"
    data-testid="approval-notice"
  >
    <template v-if="created">
      {{ t('approvals.request.created') }}
      <RouterLink
        :to="{ name: 'approval', params: { id: created } }"
        class="approval-notice-link"
        data-testid="approval-notice-link"
      >
        {{ t('approvals.request.open') }}
      </RouterLink>
    </template>
    <template v-else-if="failed">
      {{ problemText(failed) }}
    </template>
  </v-snackbar>
</template>

<style scoped>
.approval-notice-link {
  color: inherit;
  font-weight: 600;
  margin-inline-start: var(--pd-space-2);
}
</style>
