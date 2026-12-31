<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { NetworkCACertificateWrite } from '../api/client'
import { resourceNamePattern, type RequestProblem } from '../lib/configSecrets'
import { useProblemText } from '../lib/problems'

/** The form of a CA certificate the devices trust and EAP profiles name (plan M22 decisions 25 and 43). */
const props = withDefaults(
  defineProps<{ groups: { id: string; name: string }[]; initial?: NetworkCACertificateWrite | null; existing?: boolean; problem?: RequestProblem | null; pending?: boolean }>(),
  { initial: null, existing: false, problem: null, pending: false },
)
const emit = defineEmits<{ submit: [body: NetworkCACertificateWrite]; cancel: [] }>()
const { t } = useI18n()
const problemText = useProblemText()

const name = ref(props.initial?.name ?? '')
const groupID = ref<string | null>(props.initial?.device_group_id ?? null)
const pem = ref(props.initial?.pem ?? '')
const touched = ref(false)
const nameError = computed(() => (touched.value && !resourceNamePattern.test(name.value.trim()) ? [t('validation.resourceName')] : []))
const pemError = computed(() => (touched.value && !pem.value.includes('-----BEGIN CERTIFICATE-----') ? [t('network.ca.pemInvalid')] : []))

function submit(): void {
  touched.value = true
  if (nameError.value.length || pemError.value.length) return
  emit('submit', { name: name.value.trim(), device_group_id: groupID.value, pem: pem.value.trim() + '\n' })
}
</script>

<template>
  <form
    class="form"
    novalidate
    @submit.prevent="submit"
  >
    <v-text-field
      id="ca-name"
      v-model="name"
      :label="t('common.name')"
      :hint="t('secrets.nameHint')"
      persistent-hint
      autocomplete="off"
      spellcheck="false"
      :error-messages="nameError"
    />
    <v-alert
      v-if="problem?.problem === 'name_taken'"
      type="error"
      variant="tonal"
      role="alert"
      data-testid="name-taken"
    >
      {{ t('network.ca.nameTaken') }}
    </v-alert>
    <v-autocomplete
      id="ca-scope"
      v-model="groupID"
      :label="t('managed.scope')"
      :items="[{ value: null, title: t('managed.allDevices') }, ...groups.map((g) => ({ value: g.id, title: g.name }))]"
    />
    <v-textarea
      id="ca-pem"
      v-model="pem"
      :label="t('network.ca.pem')"
      :hint="t('network.ca.pemHint')"
      persistent-hint
      rows="8"
      spellcheck="false"
      class="config-text"
      :error-messages="pemError"
    />
    <v-alert
      v-if="problem && problem.problem !== 'name_taken'"
      type="error"
      variant="tonal"
      role="alert"
      data-testid="form-problem"
    >
      {{ problemText(problem.problem) }}
      <span v-if="problem.problem === 'invalid_request' && problem.detail"> {{ problem.detail }}</span>
    </v-alert>
    <div class="form-actions">
      <v-btn
        type="button"
        variant="tonal"
        @click="emit('cancel')"
      >
        {{ t('common.cancel') }}
      </v-btn>
      <v-btn
        type="submit"
        :loading="pending"
        :disabled="pending"
        color="primary"
      >
        {{ existing ? t('common.save') : t('common.create') }}
      </v-btn>
    </div>
  </form>
</template>
