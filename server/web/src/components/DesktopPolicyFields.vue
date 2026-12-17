<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { DesktopSettingsInput } from '../api/client'
import { desktopSwitches, idleLockError, idleLockRange, type DesktopSwitch } from '../lib/desktop'

/**
 * The fields of a GNOME desktop policy (ADR 0062, plan M22 decision 44), shared by the organization's page and the device
 * group form; each setting says what the user notices. The notices stand outside the fields: a disabled field fades its
 * hint below the WCAG AA contrast (browser check of PDK-1191), and the notice matters most while the policy is off.
 */
const props = defineProps<{
  modelValue: DesktopSettingsInput
  idPrefix: string
  disabled?: boolean
  showErrors?: boolean
}>()
const emit = defineEmits<{ 'update:modelValue': [value: DesktopSettingsInput] }>()

const { t } = useI18n()
const idleError = computed(() => {
  const key = idleLockError(props.modelValue)
  return props.showErrors && key ? [t(key, idleLockRange)] : []
})

function setEnabled(value: boolean | null): void {
  emit('update:modelValue', { ...props.modelValue, enabled: !!value })
}
function setIdle(value: string): void {
  emit('update:modelValue', { ...props.modelValue, idle_lock_minutes: value === '' || value === null ? null : Number(value) })
}
function setSwitch(key: DesktopSwitch, value: boolean | null): void {
  emit('update:modelValue', { ...props.modelValue, [key]: !!value })
}
</script>

<template>
  <div>
    <v-switch
      :id="idPrefix + '-enabled'"
      :model-value="modelValue.enabled"
      :label="t('desktop.enabled')"
      :disabled="disabled"
      color="primary"
      :hint="t('desktop.enabledHint')"
      persistent-hint
      :data-testid="idPrefix + '-enabled'"
      @update:model-value="setEnabled"
    />
    <v-text-field
      :id="idPrefix + '-idle-lock'"
      :model-value="modelValue.idle_lock_minutes ?? ''"
      type="number"
      :min="idleLockRange.min"
      :max="idleLockRange.max"
      :label="t('desktop.fields.idle_lock_minutes')"
      :suffix="t('common.units.minutes')"
      :aria-describedby="idPrefix + '-idle-lock-notice'"
      :disabled="disabled || !modelValue.enabled"
      :hide-details="idleError.length === 0"
      :error-messages="idleError"
      :data-testid="idPrefix + '-idle-lock'"
      @update:model-value="setIdle"
    />
    <p
      :id="idPrefix + '-idle-lock-notice'"
      class="pd-type-caption pd-muted mb-2"
    >
      {{ t('desktop.notices.idle_lock_minutes') }}
    </p>
    <template
      v-for="k in desktopSwitches"
      :key="k"
    >
      <v-switch
        :id="idPrefix + '-' + k"
        :model-value="modelValue[k]"
        :label="t('desktop.fields.' + k)"
        :aria-describedby="idPrefix + '-' + k + '-notice'"
        hide-details
        color="primary"
        :disabled="disabled || !modelValue.enabled"
        :data-testid="idPrefix + '-' + k"
        @update:model-value="setSwitch(k, $event)"
      />
      <p
        :id="idPrefix + '-' + k + '-notice'"
        class="pd-type-caption pd-muted"
      >
        {{ t('desktop.notices.' + k) }}
      </p>
    </template>
  </div>
</template>
