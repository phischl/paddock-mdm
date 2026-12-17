<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { ManagedFile, ManagedFileContentEncoding } from '../api/client'
import { base64Size, bytesToBase64 } from '../lib/encoding'
import { belowCARoot, fileIsSensitive, maxBinaryBytes, validateFile, type FileInput } from '../lib/managedConfig'
import FileTriggerPicker from './FileTriggerPicker.vue'
import UrgentOptOut from './UrgentOptOut.vue'
import { noUrgent, validUrgent } from '../lib/configRollouts'
import { useProblemText } from '../lib/problems'
import { hasErrors } from '../lib/validation'

const props = withDefaults(
  defineProps<{ groups: { id: string; name: string }[]; rolloutsEnabled?: boolean; initial?: ManagedFile | null; problem?: string; pending?: boolean }>(),
  { rolloutsEnabled: false, initial: null, problem: '', pending: false },
)
const emit = defineEmits<{ submit: [input: FileInput]; cancel: [] }>()

const { t } = useI18n()
const problemText = useProblemText()
const form = ref<FileInput>({
  groupID: props.initial?.device_group_id ?? null,
  path: props.initial?.path ?? '',
  mode: props.initial?.mode ?? '0644',
  owner: props.initial?.owner ?? 'root',
  group: props.initial?.group ?? 'root',
  content: props.initial?.content ?? '',
  encoding: props.initial?.content_encoding ?? 'text',
  triggers: [...(props.initial?.triggers ?? [])],
})
const touched = ref(false)
const urgent = ref(noUrgent())
const errors = computed(() => validateFile(form.value))
function message(key: string | undefined): string[] {
  return touched.value && key ? [t(key)] : []
}

/** A chosen file that is too large is refused here, before any request (plan M22 decision 42). */
const uploadError = ref('')
const fileName = ref('')
const binarySize = computed(() => (form.value.encoding === 'base64' && form.value.content ? base64Size(form.value.content) : null))
const encodingItems = computed(() => [
  { value: 'text', title: t('managedFiles.encoding.text') },
  { value: 'base64', title: t('managedFiles.encoding.base64') },
])

function setEncoding(value: ManagedFileContentEncoding): void {
  if (value === form.value.encoding) return
  form.value.encoding = value
  // The other encoding's content means nothing in this one; the stored content returns with its own encoding.
  form.value.content = props.initial?.content_encoding === value ? props.initial.content : ''
  uploadError.value = ''
  fileName.value = ''
}

async function upload(files: File | File[] | null | undefined): Promise<void> {
  const file = Array.isArray(files) ? files[0] : files
  uploadError.value = ''
  if (!file) return
  if (file.size > maxBinaryBytes) {
    uploadError.value = t('validation.fileTooLarge')
    fileName.value = ''
    return
  }
  fileName.value = file.name
  form.value.content = bytesToBase64(new Uint8Array(await file.arrayBuffer()))
}

// A path moved into the CA root pre-selects the trust store rebuild (plan M22 decision 42a); a path already there
// when the form opened keeps the stored choice.
watch(
  () => belowCARoot(form.value.path),
  (below, before) => {
    if (below && !before && !form.value.triggers.includes('update_ca_certificates')) {
      form.value.triggers = [...form.value.triggers, 'update_ca_certificates']
    }
  },
)
const caUntrusted = computed(() => belowCARoot(form.value.path) && !form.value.triggers.includes('update_ca_certificates'))
const sensitive = computed(() => fileIsSensitive(form.value))

function submit(): void {
  touched.value = true
  if (hasErrors(errors.value) || uploadError.value || !validUrgent(urgent.value)) return
  emit('submit', { ...form.value, urgent: urgent.value })
}
</script>

<template>
  <form
    class="form"
    novalidate
    @submit.prevent="submit"
  >
    <v-autocomplete
      id="file-scope"
      v-model="form.groupID"
      data-testid="file-scope"
      :label="t('managed.scope')"
      :items="[{ value: null, title: t('managed.allDevices') }, ...props.groups.map((g) => ({ value: g.id, title: g.name }))]"
      :disabled="initial !== null"
    />
    <v-text-field
      id="file-path"
      v-model="form.path"
      :label="t('managed.files.path')"
      :hint="t('managed.files.pathHint')"
      persistent-hint
      autocomplete="off"
      spellcheck="false"
      :error-messages="message(errors.path)"
    />
    <v-alert
      v-if="/[^\x20-\x7e]/.test(form.path)"
      type="info"
      variant="tonal"
      data-testid="path-non-ascii"
    >
      {{ t('managed.files.pathNonAscii') }}
    </v-alert>
    <div class="form-row">
      <v-text-field
        id="file-mode"
        v-model="form.mode"
        :label="t('managed.files.mode')"
        :error-messages="message(errors.mode)"
      />
      <v-text-field
        id="file-owner"
        v-model="form.owner"
        :label="t('managed.files.owner')"
        :error-messages="message(errors.owner)"
      />
      <v-text-field
        id="file-group"
        v-model="form.group"
        :label="t('managed.files.group')"
      />
    </div>
    <v-select
      id="file-encoding"
      :model-value="form.encoding"
      :items="encodingItems"
      :label="t('managedFiles.encoding.label')"
      :hint="t('managedFiles.encoding.hint')"
      persistent-hint
      data-testid="file-encoding"
      @update:model-value="setEncoding"
    />
    <v-textarea
      v-if="form.encoding === 'text'"
      id="file-content"
      v-model="form.content"
      :label="t('managed.files.content')"
      rows="8"
      spellcheck="false"
      class="config-text"
      :error-messages="message(errors.content)"
    />
    <template v-else>
      <v-file-input
        id="file-upload"
        :label="t('managedFiles.upload.label')"
        :hint="t('managedFiles.upload.hint', { max: maxBinaryBytes / 1024 })"
        persistent-hint
        show-size
        prepend-icon=""
        :error-messages="uploadError ? [uploadError] : message(errors.content)"
        data-testid="file-upload"
        @update:model-value="upload"
      />
      <p
        v-if="binarySize !== null"
        class="pd-type-caption"
        data-testid="file-size"
      >
        {{ t('managedFiles.upload.size', { name: fileName || form.path, bytes: binarySize }) }}
      </p>
    </template>
    <FileTriggerPicker
      v-model="form.triggers"
      id-prefix="file-trigger"
      :error-messages="message(errors.triggers)"
    />
    <v-alert
      v-if="caUntrusted"
      type="warning"
      variant="tonal"
      data-testid="ca-untrusted"
    >
      {{ t('managedFiles.caUntrusted') }}
    </v-alert>
    <v-alert
      v-if="sensitive"
      type="info"
      variant="tonal"
      data-testid="file-tier-note"
    >
      {{ t('managedFiles.tierNote') }}
    </v-alert>
    <UrgentOptOut
      v-model="urgent"
      :enabled="rolloutsEnabled"
      :show-errors="touched"
    />
    <p
      v-if="problem"
      class="form-error"
      role="alert"
    >
      {{ problemText(problem) }}
    </p>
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
        {{ initial ? t('common.save') : t('common.create') }}
      </v-btn>
    </div>
  </form>
</template>
