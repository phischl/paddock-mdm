<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import StatusChip from './StatusChip.vue'
import type { UserOffboarding, UserOffboardingStepResult } from '../api/client'
import { useProblemText } from '../lib/problems'
import { stepStatus } from '../lib/userOffboardings'

/** The result of an offboarding per step: done, failed or skipped with the reason and what the step changed. */
defineProps<{ record: UserOffboarding }>()
const { t, te } = useI18n()
const problemText = useProblemText()

/** Reasons the workflow names; anything else is the problem code of the failed action. */
function detailText(step: UserOffboardingStepResult): string {
  if (!step.detail) return ''
  return te('userOffboarding.detail.' + step.detail) ? t('userOffboarding.detail.' + step.detail) : problemText(step.detail)
}
</script>

<template>
  <v-table
    class="table"
    data-testid="offboarding-steps"
  >
    <thead>
      <tr>
        <th scope="col">
          {{ t('userOffboarding.step') }}
        </th>
        <th scope="col">
          {{ t('userOffboarding.result') }}
        </th>
        <th scope="col">
          {{ t('userOffboarding.changed') }}
        </th>
      </tr>
    </thead>
    <tbody>
      <tr
        v-for="s in record.steps"
        :key="s.step"
        :data-testid="'offboarding-step-' + s.step"
      >
        <th scope="row">
          {{ t('userOffboarding.steps.' + s.step) }}
        </th>
        <td>
          <StatusChip
            :status="stepStatus(s.status)"
            :label="t('userOffboarding.status.' + s.status)"
          />
          <span
            v-if="s.detail"
            class="pd-muted"
          > {{ detailText(s) }}</span>
        </td>
        <td>
          {{ s.count }}
          <span
            v-if="s.skipped"
            class="pd-muted"
          >{{ t('userOffboarding.skippedDevices', { count: s.skipped }) }}</span>
        </td>
      </tr>
    </tbody>
  </v-table>
</template>
