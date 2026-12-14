<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import StatusChip from '../components/StatusChip.vue'
import TimeCell from '../components/TimeCell.vue'
import UserOffboardingSteps from '../components/UserOffboardingSteps.vue'
import type { UserOffboarding } from '../api/client'
import { usePending } from '../composables/usePending'
import { useProblemText } from '../lib/problems'
import { getUserOffboarding, hasFailedStep, offboardingStateStatus, retryUserOffboarding } from '../lib/userOffboardings'
import { useSessionStore } from '../stores/session'

/** One offboarding record: who asked, why, and the result per step; administrators can retry the failed steps. */
const { t } = useI18n()
const { pending, run } = usePending()
const route = useRoute()
const problemText = useProblemText()
const session = useSessionStore()
const id = computed(() => String(route.params.id))
const record = ref<UserOffboarding | null>(null)
const problem = ref('')

async function load(): Promise<void> {
  const res = await getUserOffboarding(id.value)
  if (typeof res === 'string') problem.value = res
  else record.value = res
}

async function retry(): Promise<void> {
  problem.value = ''
  const res = await retryUserOffboarding(id.value)
  if (typeof res === 'string') problem.value = res
  else record.value = res
}

onMounted(load)
</script>

<template>
  <section class="page">
    <p>
      <RouterLink :to="{ name: 'user-offboardings' }">
        {{ t('userOffboarding.back') }}
      </RouterLink>
    </p>
    <p
      v-if="problem"
      class="form-error"
      role="alert"
    >
      {{ problemText(problem) }}
    </p>
    <template v-if="record">
      <div class="page-header">
        <h1>{{ t('userOffboarding.detailTitle', { username: record.username }) }}</h1>
        <div class="row-actions">
          <v-btn
            v-if="session.canDelete && hasFailedStep(record)"
            color="primary"
            data-testid="offboard-retry"
            :loading="pending"
            :disabled="pending"
            @click="run(retry)"
          >
            {{ t('userOffboarding.retry') }}
          </v-btn>
        </div>
      </div>
      <v-table class="table facts">
        <tbody>
          <tr>
            <th scope="row">
              {{ t('userOffboarding.state') }}
            </th>
            <td>
              <StatusChip
                :status="offboardingStateStatus(record.state)"
                :label="t('userOffboarding.states.' + record.state)"
              />
            </td>
          </tr>
          <tr>
            <th scope="row">
              {{ t('userOffboarding.requestedBy') }}
            </th>
            <td>{{ record.requested_by_name }}</td>
          </tr>
          <tr>
            <th scope="row">
              {{ t('userOffboarding.reason') }}
            </th>
            <td>{{ record.reason }}</td>
          </tr>
          <tr>
            <th scope="row">
              {{ t('common.createdAt') }}
            </th>
            <td><TimeCell :iso="record.created_at" /></td>
          </tr>
        </tbody>
      </v-table>
      <h2>{{ t('userOffboarding.result') }}</h2>
      <UserOffboardingSteps :record="record" />
    </template>
  </section>
</template>
