<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import RebootPolicyFields from '../components/RebootPolicyFields.vue'
import type { RebootSettings, RebootSettingsInput } from '../api/client'
import { formatDateTime } from '../lib/format'
import { useProblemText } from '../lib/problems'
import { getRebootSettings, saveRebootSettings, useEnforceConfirm, validateReboot } from '../lib/reboot'
import { hasErrors } from '../lib/validation'
import { useSessionStore } from '../stores/session'
import { usePending } from '../composables/usePending'

/**
 * The organization's reboot policy (plan M20 decision 22, ADR 0058): what devices do once a restart is pending. Switching
 * to "enforce" is confirmed in a modal first; administrators and operators change it, auditors read it.
 */
const { t, locale } = useI18n()
const { pending, run } = usePending()
const problemText = useProblemText()
const session = useSessionStore()
const confirmEnforce = useEnforceConfirm()

const form = ref<RebootSettingsInput | null>(null)
const storedMode = ref<string | null>(null)
const updatedAt = ref('')
const problem = ref('')
const saved = ref(false)
const touched = ref(false)
const invalid = computed(() => !!form.value && hasErrors(validateReboot(form.value)))

function apply(s: RebootSettings): void {
  form.value = {
    mode: s.mode as RebootSettingsInput['mode'], notify_after_days: s.notify_after_days, deadline_days: s.deadline_days,
    max_deferrals: s.max_deferrals, deferral_hours: s.deferral_hours,
  }
  storedMode.value = s.mode
  updatedAt.value = s.updated_at ?? ''
}

async function save(): Promise<void> {
  touched.value = true
  problem.value = ''
  saved.value = false
  if (!form.value || invalid.value) return
  if (!(await confirmEnforce(storedMode.value, form.value.mode))) return
  const res = await saveRebootSettings(form.value)
  if (typeof res === 'string') {
    problem.value = res
    return
  }
  apply(res)
  saved.value = true
}

onMounted(async () => {
  const s = await getRebootSettings()
  if (typeof s === 'string') problem.value = s
  else apply(s)
})
</script>

<template>
  <section class="page">
    <h1>{{ t('reboot.title') }}</h1>
    <p class="summary">
      {{ t('reboot.intro') }}
    </p>
    <p
      v-if="updatedAt"
      class="summary"
    >
      {{ t('loginSettings.updatedAt', { at: formatDateTime(updatedAt, locale) }) }}
    </p>
    <form
      v-if="form"
      class="form settings-form"
      novalidate
      @submit.prevent="run(save)"
    >
      <fieldset :disabled="!session.canWrite">
        <legend>{{ t('reboot.legend') }}</legend>
        <RebootPolicyFields
          v-model="form"
          id-prefix="reboot"
          :disabled="!session.canWrite"
          :show-errors="touched"
        />
        <p
          class="pd-type-caption pd-muted"
          data-testid="reboot-notice"
        >
          {{ t('reboot.notice') }}
        </p>
        <p class="pd-type-caption pd-muted">
          {{ t('reboot.groupsHint') }}
        </p>
      </fieldset>
      <p
        v-if="!session.canWrite"
        class="pd-type-caption pd-muted"
        data-testid="reboot-read-only"
      >
        {{ t('reboot.readOnly') }}
      </p>
      <p
        v-if="problem"
        class="form-error"
        role="alert"
      >
        {{ problemText(problem) }}
      </p>
      <div
        v-if="session.canWrite"
        class="form-actions"
      >
        <v-btn
          type="submit"
          :loading="pending"
          :disabled="pending"
          color="primary"
          data-testid="save-reboot"
        >
          {{ t('common.save') }}
        </v-btn>
      </div>
    </form>
    <p
      v-else-if="problem"
      class="form-error"
      role="alert"
    >
      {{ problemText(problem) }}
    </p>
    <v-snackbar
      v-model="saved"
      color="success"
      data-testid="reboot-saved"
    >
      {{ t('reboot.saved') }}
    </v-snackbar>
  </section>
</template>
