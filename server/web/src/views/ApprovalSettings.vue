<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { usePending } from '../composables/usePending'
import { formatDateTime } from '../lib/format'
import { useProblemText } from '../lib/problems'
import { getApprovalSettings, saveApprovalSettings } from '../lib/approvals'
import { resumeStepUp, startStepUp, stepUpRequired, withoutStepUpParam } from '../lib/stepUp'
import { useSessionStore } from '../stores/session'

/**
 * The switch of four-eyes approval (plan M21 decision 39). Switching on needs a second administrator in the identity
 * provider; switching off is itself a change a second administrator approves, which the request dialog of the shell
 * handles (the answer here is approval_requested).
 */
const { t, locale } = useI18n()
const { pending, run } = usePending()
const router = useRouter()
const problemText = useProblemText()
const session = useSessionStore()

const loaded = ref(false)
const stored = ref(false)
const enabled = ref(false)
const updatedAt = ref('')
const problem = ref('')
const saved = ref(false)
const requested = ref(false)

async function save(next: boolean): Promise<void> {
  problem.value = ''
  saved.value = false
  requested.value = false
  const res = await saveApprovalSettings(next)
  if (res === stepUpRequired) {
    startStepUp('approval-settings', 'organization', { enabled: next })
    return
  }
  if (typeof res === 'string') {
    enabled.value = stored.value
    if (res === 'approval_requested') requested.value = true
    else problem.value = res
    return
  }
  stored.value = res.four_eyes_enabled
  enabled.value = res.four_eyes_enabled
  updatedAt.value = res.updated_at ?? ''
  saved.value = true
}

onMounted(async () => {
  const res = await getApprovalSettings()
  if (typeof res === 'string') {
    problem.value = res
    return
  }
  stored.value = res.four_eyes_enabled
  enabled.value = res.four_eyes_enabled
  updatedAt.value = res.updated_at ?? ''
  loaded.value = true
  const resumed = resumeStepUp<{ enabled: boolean }>('approval-settings', 'organization')
  if (!resumed) return
  await router.replace(withoutStepUpParam())
  if (resumed.failed) {
    problem.value = 'step_up_failed'
    return
  }
  await run(() => save(resumed.payload.enabled))
})
</script>

<template>
  <section class="page">
    <h1>{{ t('approvalSettings.title') }}</h1>
    <p
      v-if="updatedAt"
      class="summary"
    >
      {{ t('loginSettings.updatedAt', { at: formatDateTime(updatedAt, locale) }) }}
    </p>
    <v-alert
      type="info"
      variant="tonal"
      class="conflict"
      data-testid="approval-settings-notice"
    >
      {{ t('approvalSettings.notice') }}
    </v-alert>
    <form
      v-if="loaded"
      class="form settings-form"
      novalidate
      @submit.prevent
    >
      <fieldset :disabled="!session.canDelete || pending">
        <legend>{{ t('approvalSettings.title') }}</legend>
        <v-switch
          v-model="enabled"
          :label="t('approvalSettings.enabled')"
          color="primary"
          inset
          data-testid="approval-enabled"
          @update:model-value="(value: boolean | null) => run(() => save(value === true))"
        />
      </fieldset>
      <p
        v-if="!session.canDelete"
        class="summary"
      >
        {{ t('approvalSettings.readOnly') }}
      </p>
      <v-alert
        v-if="requested"
        type="info"
        variant="tonal"
        class="conflict"
        role="status"
        data-testid="approval-settings-requested"
      >
        {{ t('problems.approval_requested') }}
      </v-alert>
      <span
        v-if="saved"
        role="status"
        data-testid="approval-settings-saved"
      >{{ t('approvalSettings.saved') }}</span>
    </form>
    <p
      v-if="problem"
      class="form-error"
      role="alert"
    >
      {{ problemText(problem) }}
    </p>
  </section>
</template>
