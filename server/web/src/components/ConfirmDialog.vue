<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, useId, useSlots, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { ComponentPublicInstance } from 'vue'
import type { ConfirmReason, ConfirmReference } from '../composables/useConfirm'
import { useFocusReturn } from '../composables/useFocusReturn'
import { reducedMotion } from '../lib/pageContext'

/**
 * Modal confirmation (ADR 0018, plan M7c decision 23): title, consequence in one sentence, an optional reason
 * field, focus on Cancel, Esc cancels, destructive button in the danger colour; high-risk actions require typing a
 * text. Enter in the fields never submits. The default slot shows what the action does in detail (the plan of a
 * revert); a dialog with it is wider.
 */
const props = defineProps<{
  modelValue: boolean
  title: string
  message: string
  confirmLabel: string
  destructive?: boolean
  requireTypedText?: string
  reason?: ConfirmReason
  reference?: ConfirmReference
  warning?: string
}>()

const emit = defineEmits<{
  confirm: [answer: { reason: string; reference?: string }]
  cancel: []
}>()

const { t } = useI18n()
const slots = useSlots()
const id = useId()
const typed = ref('')
const reasonText = ref('')
const referenceText = ref('')
const cancelButton = ref<ComponentPublicInstance | null>(null)
const card = ref<ComponentPublicInstance | null>(null)
const canConfirm = computed(
  () =>
    (!props.requireTypedText || typed.value === props.requireTypedText) &&
    (!props.reason?.required || [...reasonText.value.trim()].length >= (props.reason.minLength ?? 1)),
)

/**
 * Focuses Cancel without scrolling to it: in a long dialog (the plan of a revert) the browser would scroll the card to
 * the buttons and hide the title and the consequence.
 */
function focusCancel(): void {
  ;(cancelButton.value?.$el as HTMLElement | undefined)?.focus({ preventScroll: true })
  const el = card.value?.$el as HTMLElement | undefined
  if (el) el.scrollTop = 0
}

// The control that opened the dialog gets the focus back once the dialog closes after an answer (Cancel, Esc,
// confirm), also for dialogs a page mounts only while open. A dialog replaced by another request without an answer
// leaves the focus to the new one.
const focusReturn = useFocusReturn()
let answered = false
watch(
  () => props.modelValue,
  (open) => {
    if (open) {
      answered = false
      focusReturn.remember()
    } else if (answered) {
      focusReturn.restore()
    }
  },
  { immediate: true },
)
onBeforeUnmount(() => {
  if (answered && props.modelValue) focusReturn.restore()
})

function cancel(): void {
  answered = true
  emit('cancel')
}

/**
 * After the transition Vuetify would move focus to the dialog container, so Cancel is focused again, unless focus is
 * already inside the dialog: someone may be typing into a field already, and taking focus there loses their input.
 */
function focusCancelAfterEnter(): void {
  if ((card.value?.$el as HTMLElement | undefined)?.contains(document.activeElement)) return
  focusCancel()
}

// Focus on Cancel as soon as the dialog renders. A new confirmation (other target, other question) starts with empty
// fields, also when it replaces an open one without closing the dialog: a typed name must never confirm a different
// request.
watch(
  () => [props.modelValue, props.title, props.message, props.requireTypedText, props.reason, props.reference] as const,
  ([open]) => {
    typed.value = ''
    reasonText.value = ''
    referenceText.value = ''
    if (open) void nextTick(focusCancel)
  },
  { immediate: true },
)

function onConfirm(): void {
  if (!canConfirm.value) return
  answered = true
  emit('confirm', props.reference
    ? { reason: reasonText.value.trim(), reference: referenceText.value.trim() }
    : { reason: reasonText.value.trim() })
}
</script>

<template>
  <v-dialog
    :model-value="modelValue"
    :max-width="slots.default ? '64rem' : 480"
    :transition="reducedMotion() ? false : 'dialog-transition'"
    :aria-labelledby="id + '-title'"
    :aria-describedby="id + '-message'"
    @update:model-value="(open: boolean) => !open && cancel()"
    @after-enter="focusCancelAfterEnter"
  >
    <v-card
      ref="card"
      data-testid="confirm-dialog"
      @keydown.esc.stop="cancel()"
    >
      <v-card-title
        :id="id + '-title'"
        tag="h2"
        class="confirm-title"
      >
        {{ title }}
      </v-card-title>
      <v-card-text>
        <p :id="id + '-message'">
          {{ message }}
        </p>
        <slot />
        <v-alert
          v-if="warning"
          type="warning"
          variant="tonal"
          class="conflict"
          data-testid="confirm-warning"
        >
          {{ warning }}
        </v-alert>
        <v-textarea
          v-if="reason"
          v-model="reasonText"
          :label="reason.label"
          :hint="reason.hint"
          :persistent-hint="!!reason.hint"
          :counter="reason.maxLength"
          :maxlength="reason.maxLength"
          rows="2"
          auto-grow
          autocomplete="off"
          data-testid="confirm-reason"
          @keydown.enter.stop
        />
        <v-text-field
          v-if="reference"
          v-model="referenceText"
          :label="reference.label"
          :hint="reference.hint"
          :persistent-hint="!!reference.hint"
          :counter="reference.maxLength"
          :maxlength="reference.maxLength"
          autocomplete="off"
          data-testid="confirm-reference"
          @keydown.enter.prevent
        />
        <v-text-field
          v-if="requireTypedText"
          v-model="typed"
          class="confirm-typed"
          :label="t('confirm.typeToConfirm', { text: requireTypedText })"
          autocomplete="off"
          spellcheck="false"
          data-testid="confirm-typed"
          @keydown.enter.prevent
        />
        <div class="form-actions">
          <v-btn
            ref="cancelButton"
            variant="tonal"
            data-testid="confirm-cancel"
            @click="cancel()"
          >
            {{ t('common.cancel') }}
          </v-btn>
          <v-btn
            :color="destructive ? 'error' : 'primary'"
            variant="flat"
            :disabled="!canConfirm"
            class="confirm-accept"
            data-testid="confirm-accept"
            @click="onConfirm"
          >
            {{ confirmLabel }}
          </v-btn>
        </div>
      </v-card-text>
    </v-card>
  </v-dialog>
</template>

<style scoped>
/*
 * Titles and confirm labels can carry a user-supplied name, e.g. a pre-release version such as
 * 0.9.1792783862-alpha.1792944510667. Vuetify clips the title with an ellipsis and keeps the button to one line, so at
 * 375 px the name was cut off or overflowed the button (PDK-447). Both wrap, also inside unbreakable strings, and the
 * button grows in height instead.
 */
.confirm-title {
  white-space: normal;
  overflow-wrap: anywhere;
}

.confirm-accept {
  height: auto;
  min-height: var(--v-btn-height);
  padding-block: var(--pd-space-1);
}

.confirm-accept :deep(.v-btn__content) {
  min-width: 0;
  white-space: normal;
  overflow-wrap: anywhere;
  text-align: center;
}
</style>
