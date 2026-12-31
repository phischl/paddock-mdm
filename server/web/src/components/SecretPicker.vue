<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { ConfigSecret } from '../api/client'
import { secretChoiceErrors, type SecretChoice } from '../lib/configSecrets'

const props = defineProps<{
  modelValue: SecretChoice
  secrets: ConfigSecret[]
  idPrefix: string
  label: string
  required?: boolean
  showErrors?: boolean
}>()
const emit = defineEmits<{ 'update:modelValue': [value: SecretChoice] }>()
const { t } = useI18n()

const errors = computed(() => (props.showErrors ? secretChoiceErrors(props.modelValue, !!props.required) : {}))
const items = computed(() => [
  ...(props.required ? [] : [{ value: null, title: t('network.secret.none') }]),
  ...props.secrets.map((s) => ({ value: s.id, title: s.name })),
])

function setMode(mode: 'existing' | 'new' | null): void {
  emit('update:modelValue', mode === 'new' ? { mode: 'new', name: '', value: '' } : { mode: 'existing', id: null })
}
function update(patch: Partial<{ id: string | null; name: string; value: string }>): void {
  emit('update:modelValue', { ...props.modelValue, ...patch } as SecretChoice)
}
function msg(key: string | undefined): string[] {
  return key ? [t(key)] : []
}
</script>

<template>
  <fieldset
    class="pd-group-staleness"
    :data-testid="idPrefix"
  >
    <legend>{{ label }}</legend>
    <v-radio-group
      :model-value="modelValue.mode"
      inline
      hide-details
      @update:model-value="setMode"
    >
      <v-radio
        :label="t('network.secret.existing')"
        value="existing"
        :data-testid="idPrefix + '-existing'"
      />
      <v-radio
        :label="t('network.secret.new')"
        value="new"
        :data-testid="idPrefix + '-new'"
      />
    </v-radio-group>
    <v-autocomplete
      v-if="modelValue.mode === 'existing'"
      :id="idPrefix + '-id'"
      :model-value="modelValue.id"
      :items="items"
      :label="t('network.secret.choose')"
      :error-messages="msg(errors.id)"
      @update:model-value="update({ id: $event })"
    />
    <template v-else>
      <v-text-field
        :id="idPrefix + '-name'"
        :model-value="modelValue.name"
        :label="t('network.secret.name')"
        :hint="t('secrets.nameHint')"
        persistent-hint
        autocomplete="off"
        spellcheck="false"
        :error-messages="msg(errors.name)"
        @update:model-value="update({ name: $event })"
      />
      <v-text-field
        :id="idPrefix + '-value'"
        :model-value="modelValue.value"
        type="password"
        :label="t('secrets.value')"
        :hint="t('secrets.valueHint')"
        persistent-hint
        autocomplete="new-password"
        :error-messages="msg(errors.value)"
        @update:model-value="update({ value: $event })"
      />
    </template>
  </fieldset>
</template>
