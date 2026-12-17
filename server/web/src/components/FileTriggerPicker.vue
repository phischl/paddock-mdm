<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { triggerKinds, unitTriggerKinds, type TriggerKind } from '../lib/managedConfig'

/**
 * The trigger picker of a managed file (plan M22 decision 42): the five kinds, a unit field only for the two unit
 * kinds. The model is the API's list: plain kinds and reload_unit:/restart_unit:<unit>.
 */
const props = defineProps<{ modelValue: string[]; idPrefix: string; errorMessages?: string[] }>()
const emit = defineEmits<{ 'update:modelValue': [value: string[]] }>()
const { t } = useI18n()

function entry(kind: TriggerKind): string | undefined {
  return props.modelValue.find((tr) => tr === kind || tr.startsWith(kind + ':'))
}
const selected = computed(() => new Set(triggerKinds.filter((k) => entry(k) !== undefined)))

function unitOf(kind: TriggerKind): string {
  const e = entry(kind)
  return e && e.includes(':') ? e.slice(e.indexOf(':') + 1) : ''
}

function render(kind: TriggerKind, unit: string): string {
  return unitTriggerKinds.includes(kind) ? `${kind}:${unit.trim()}` : kind
}

function toggle(kind: TriggerKind, on: boolean | null): void {
  const rest = props.modelValue.filter((tr) => tr !== entry(kind))
  emit('update:modelValue', on ? [...rest, render(kind, '')] : rest)
}

function setUnit(kind: TriggerKind, unit: string): void {
  emit('update:modelValue', props.modelValue.map((tr) => (tr === entry(kind) ? render(kind, unit) : tr)))
}
</script>

<template>
  <fieldset
    class="pd-group-staleness"
    data-testid="file-triggers"
  >
    <legend>{{ t('managedFiles.triggers.title') }}</legend>
    <template
      v-for="kind in triggerKinds"
      :key="kind"
    >
      <v-checkbox
        :id="idPrefix + '-' + kind"
        :model-value="selected.has(kind)"
        :label="t('managedFiles.triggers.kinds.' + kind)"
        density="compact"
        hide-details
        :data-testid="'trigger-' + kind"
        @update:model-value="toggle(kind, $event)"
      />
      <v-text-field
        v-if="unitTriggerKinds.includes(kind) && selected.has(kind)"
        :id="idPrefix + '-' + kind + '-unit'"
        :model-value="unitOf(kind)"
        :label="t('managedFiles.triggers.unit')"
        :hint="t('managedFiles.triggers.unitHint')"
        persistent-hint
        autocomplete="off"
        spellcheck="false"
        :data-testid="'trigger-' + kind + '-unit'"
        @update:model-value="setUnit(kind, $event)"
      />
    </template>
    <p class="pd-type-caption pd-muted">
      {{ t('managedFiles.triggers.hint') }}
    </p>
    <p
      v-for="m in errorMessages ?? []"
      :key="m"
      class="form-error"
      role="alert"
    >
      {{ m }}
    </p>
  </fieldset>
</template>
