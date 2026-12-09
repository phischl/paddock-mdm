<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { RebootSettingsInput } from '../api/client'
import {
  rebootModes, rebootNumberFields, rebootRanges, validateReboot, type RebootNumberField,
} from '../lib/reboot'

/** The fields of a reboot policy (ADR 0058 decision 1), shared by the organization's page and the device group form. */
const props = defineProps<{
  modelValue: RebootSettingsInput
  idPrefix: string
  disabled?: boolean
  showErrors?: boolean
}>()
const emit = defineEmits<{ 'update:modelValue': [value: RebootSettingsInput] }>()

const { t } = useI18n()
const errors = computed(() => validateReboot(props.modelValue))
const modeItems = computed(() => rebootModes.map((m) => ({ value: m, title: t('reboot.modes.' + m) })))

function setMode(mode: string): void {
  emit('update:modelValue', { ...props.modelValue, mode: mode as RebootSettingsInput['mode'] })
}
function setNumber(field: RebootNumberField, value: string): void {
  emit('update:modelValue', { ...props.modelValue, [field]: value === '' ? Number.NaN : Number(value) })
}
function message(field: RebootNumberField): string[] {
  const key = errors.value[field]
  if (!props.showErrors || !key) return []
  return [t(key, { min: rebootRanges[field].min, max: rebootRanges[field].max })]
}
</script>

<template>
  <div>
    <v-select
      :id="idPrefix + '-mode'"
      :model-value="modelValue.mode"
      :items="modeItems"
      :label="t('reboot.mode')"
      :disabled="disabled"
      :hint="t('reboot.modeHint.' + modelValue.mode)"
      persistent-hint
      class="mb-2"
      :data-testid="idPrefix + '-mode'"
      @update:model-value="setMode"
    />
    <v-text-field
      v-for="f in rebootNumberFields"
      :id="idPrefix + '-' + f"
      :key="f"
      :model-value="modelValue[f]"
      type="number"
      :min="rebootRanges[f].min"
      :max="rebootRanges[f].max"
      :label="t('reboot.fields.' + f)"
      :suffix="t('reboot.units.' + f)"
      :hint="t('reboot.hints.' + f)"
      persistent-hint
      :disabled="disabled"
      class="mb-2"
      :error-messages="message(f)"
      :data-testid="idPrefix + '-' + f"
      @update:model-value="setNumber(f, String($event))"
    />
  </div>
</template>
