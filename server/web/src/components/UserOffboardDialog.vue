<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import ConfirmDialog from './ConfirmDialog.vue'
import UserOffboardingSteps from './UserOffboardingSteps.vue'
import type { OffboardingPlan, OffboardingStep, UserOffboarding } from '../api/client'
import { useProblemText } from '../lib/problems'
import {
  getOffboardingPlan, hasFailedStep, offboardUser, retryUserOffboarding, selectedSteps, uncheckedByDefault,
} from '../lib/userOffboardings'

/**
 * Offboards a user (plan M20 decision 29): the plan with one checkbox per step, the devices the user owns, the notice
 * about portal roles, the typed user name and the reason; afterwards the result per step with a retry of the failed ones.
 * The server runs the steps in its fixed order and records the workflow; this dialog only chooses and shows.
 */
const props = defineProps<{ userId: string; username: string }>()
const emit = defineEmits<{ close: []; changed: [] }>()
const { t } = useI18n()
const problemText = useProblemText()

const plan = ref<OffboardingPlan | null>(null)
const record = ref<UserOffboarding | null>(null)
const problem = ref('')
const running = ref(false)
const checked = ref<Set<OffboardingStep>>(new Set())

// A stable object: ConfirmDialog clears the typed fields when the identity of this prop changes.
const reasonField = computed(() => ({
  label: t('userOffboarding.reason'), hint: t('userOffboarding.reasonHint'), required: true, minLength: 2, maxLength: 500,
}))
const loading = computed(() => plan.value === null && !problem.value)
const planCounts = computed(() => ({
  groups: plan.value?.group_memberships.length ?? 0,
  logins: plan.value?.login_assignments_count ?? 0,
  profiles: plan.value?.profile_assignments_count ?? 0,
  owned: plan.value?.owned_devices_count ?? 0,
  seen: plan.value?.seen_devices_count ?? 0,
  tokens: plan.value?.api_tokens_count ?? 0,
}))

onMounted(async () => {
  const res = await getOffboardingPlan(props.userId)
  if (typeof res === 'string') {
    problem.value = res
    return
  }
  plan.value = res
  checked.value = new Set(res.steps.filter((s) => s.available && s.step !== uncheckedByDefault).map((s) => s.step))
})

function toggle(step: OffboardingStep, on: boolean | null): void {
  const next = new Set(checked.value)
  if (on) next.add(step)
  else next.delete(step)
  checked.value = next
}

async function confirm(answer: { reason: string }): Promise<void> {
  if (!plan.value) return
  const steps = selectedSteps(plan.value, checked.value)
  if (steps.length === 0) {
    problem.value = 'offboarding_no_steps'
    return
  }
  problem.value = ''
  running.value = true
  const res = await offboardUser(props.userId, { steps, reason: answer.reason, confirm_username: props.username })
  running.value = false
  if (typeof res === 'string') problem.value = res
  else record.value = res
  emit('changed')
}

async function retry(): Promise<void> {
  if (!record.value) return
  problem.value = ''
  running.value = true
  const res = await retryUserOffboarding(record.value.id)
  running.value = false
  if (typeof res === 'string') problem.value = res
  else record.value = res
  emit('changed')
}

function problemMessage(code: string): string {
  return code === 'offboarding_no_steps' ? t('userOffboarding.noSteps') : problemText(code)
}
</script>

<template>
  <v-dialog
    v-if="!plan"
    :model-value="true"
    max-width="32rem"
    :aria-label="t('userOffboarding.title', { username })"
    @update:model-value="emit('close')"
  >
    <v-card :title="t('userOffboarding.title', { username })">
      <v-card-text>
        <v-progress-linear
          v-if="loading"
          indeterminate
          :aria-label="t('app.loading')"
        />
        <p
          v-if="problem"
          class="form-error"
          role="alert"
        >
          {{ problemMessage(problem) }}
        </p>
        <div class="form-actions">
          <v-btn
            variant="tonal"
            data-testid="offboard-close"
            @click="emit('close')"
          >
            {{ t('userOffboarding.close') }}
          </v-btn>
        </div>
      </v-card-text>
    </v-card>
  </v-dialog>

  <ConfirmDialog
    v-else-if="plan && !record"
    :model-value="true"
    :title="t('userOffboarding.title', { username })"
    :message="t('userOffboarding.message', { username })"
    :confirm-label="t('userOffboarding.confirm')"
    destructive
    :require-typed-text="username"
    :reason="reasonField"
    @confirm="confirm"
    @cancel="emit('close')"
  >
    <fieldset
      class="offboard-steps"
      data-testid="offboard-plan"
    >
      <legend>{{ t('userOffboarding.planSteps') }}</legend>
      <div
        v-for="s in plan.steps"
        :key="s.step"
        :data-testid="'offboard-step-' + s.step"
      >
        <v-checkbox
          :model-value="checked.has(s.step)"
          :label="t('userOffboarding.steps.' + s.step)"
          :disabled="!s.available"
          :hint="s.available ? t('userOffboarding.stepHints.' + s.step, planCounts) : t('userOffboarding.detail.' + (s.reason ?? 'nothing_attached'))"
          persistent-hint
          density="compact"
          @update:model-value="(on: boolean | null) => toggle(s.step, on)"
        />
      </div>
    </fieldset>
    <section data-testid="offboard-devices">
      <h3>{{ t('userOffboarding.ownedDevices') }}</h3>
      <p v-if="plan.owned_devices.length === 0">
        {{ t('userOffboarding.noOwnedDevices') }}
      </p>
      <ul v-else>
        <li
          v-for="d in plan.owned_devices"
          :key="d.id"
        >
          <RouterLink :to="{ name: 'device', params: { id: d.id } }">
            {{ d.hostname }}
          </RouterLink>
        </li>
      </ul>
      <p
        v-if="plan.owned_devices_count > plan.owned_devices.length"
        class="pd-muted"
      >
        {{ t('userOffboarding.moreDevices', { count: plan.owned_devices_count - plan.owned_devices.length }) }}
      </p>
      <p class="pd-muted">
        {{ t('userOffboarding.devicesUntouched') }}
      </p>
    </section>
    <v-alert
      v-if="plan.portal_roles.length > 0"
      type="info"
      variant="tonal"
      class="conflict"
      data-testid="offboard-portal-roles"
    >
      {{ t('userOffboarding.portalRoles', { roles: plan.portal_roles.join(', ') }) }}
    </v-alert>
    <p
      v-if="problem"
      class="form-error"
      role="alert"
    >
      {{ problemMessage(problem) }}
    </p>
  </ConfirmDialog>

  <v-dialog
    :model-value="running && !record"
    max-width="24rem"
    persistent
    :aria-label="t('userOffboarding.running')"
  >
    <v-card :title="t('userOffboarding.running')">
      <v-card-text>
        <v-progress-linear
          indeterminate
          :aria-label="t('userOffboarding.running')"
        />
      </v-card-text>
    </v-card>
  </v-dialog>

  <v-dialog
    v-if="record"
    :model-value="true"
    max-width="48rem"
    persistent
    :aria-label="t('userOffboarding.resultTitle', { username })"
  >
    <v-card :title="t('userOffboarding.resultTitle', { username })">
      <v-card-text>
        <v-progress-linear
          v-if="running"
          indeterminate
          :aria-label="t('userOffboarding.running')"
        />
        <template v-if="record">
          <p data-testid="offboard-state">
            {{ t('userOffboarding.states.' + record.state) }}
          </p>
          <UserOffboardingSteps :record="record" />
        </template>
        <p
          v-if="problem"
          class="form-error"
          role="alert"
        >
          {{ problemMessage(problem) }}
        </p>
        <div class="form-actions">
          <v-btn
            v-if="record && hasFailedStep(record)"
            variant="tonal"
            color="primary"
            data-testid="offboard-retry"
            :loading="running"
            :disabled="running"
            @click="retry"
          >
            {{ t('userOffboarding.retry') }}
          </v-btn>
          <v-btn
            color="primary"
            data-testid="offboard-done"
            :disabled="running"
            @click="emit('close')"
          >
            {{ t('tokens.done') }}
          </v-btn>
        </div>
      </v-card-text>
    </v-card>
  </v-dialog>
</template>

<style scoped>
.offboard-steps {
  border: 0;
  padding: 0;
  margin-block: var(--pd-space-2);
}
</style>
