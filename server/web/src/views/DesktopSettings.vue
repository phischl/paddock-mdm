<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import DesktopPolicyFields from '../components/DesktopPolicyFields.vue'
import type { DesktopSettings, DesktopSettingsInput } from '../api/client'
import { desktopInput, getDesktopSettings, idleLockError, saveDesktopSettings } from '../lib/desktop'
import { formatDateTime } from '../lib/format'
import { useProblemText } from '../lib/problems'
import { useSessionStore } from '../stores/session'
import { usePending } from '../composables/usePending'

/**
 * The organization's GNOME desktop policy (plan M22 decision 44, ADR 0062): administrators and operators change it,
 * auditors read it. A device takes the strictest value of this policy and its device groups' overrides.
 */
const { t, locale } = useI18n()
const { pending, run } = usePending()
const problemText = useProblemText()
const session = useSessionStore()

const form = ref<DesktopSettingsInput | null>(null)
const updatedAt = ref('')
const problem = ref('')
const saved = ref(false)
const touched = ref(false)

function apply(s: DesktopSettings): void {
  form.value = desktopInput(s)
  updatedAt.value = s.updated_at ?? ''
}

async function save(): Promise<void> {
  touched.value = true
  problem.value = ''
  saved.value = false
  if (!form.value || idleLockError(form.value)) return
  const res = await saveDesktopSettings(form.value)
  if (typeof res === 'string') {
    problem.value = res
    return
  }
  apply(res)
  saved.value = true
}

onMounted(async () => {
  const s = await getDesktopSettings()
  if (typeof s === 'string') problem.value = s
  else apply(s)
})
</script>

<template>
  <section class="page">
    <h1>{{ t('desktop.title') }}</h1>
    <p class="summary">
      {{ t('desktop.intro') }}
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
        <legend>{{ t('desktop.legend') }}</legend>
        <DesktopPolicyFields
          v-model="form"
          id-prefix="desktop"
          :disabled="!session.canWrite"
          :show-errors="touched"
        />
        <p class="pd-type-caption pd-muted">
          {{ t('desktop.groupsHint') }}
        </p>
      </fieldset>
      <p
        v-if="!session.canWrite"
        class="pd-type-caption pd-muted"
        data-testid="desktop-read-only"
      >
        {{ t('desktop.readOnly') }}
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
          data-testid="save-desktop"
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
      data-testid="desktop-saved"
    >
      {{ t('desktop.saved') }}
    </v-snackbar>
  </section>
</template>
