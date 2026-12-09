<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import DataList from '../components/DataList.vue'
import StatusChip from '../components/StatusChip.vue'
import TimeCell from '../components/TimeCell.vue'
import type { UserOffboarding } from '../api/client'
import type { ListColumn } from '../lib/listQuery'
import { listUserOffboardings, offboardingFilters, offboardingStateStatus } from '../lib/userOffboardings'

/** The user offboardings of the organization; read-only for auditors, who see the list without the actions. */
const { t } = useI18n()
const columns: ListColumn[] = [
  { key: 'username', title: 'users.username', role: 'primary' },
  { key: 'state', title: 'userOffboarding.state' },
  { key: 'requested_by_name', title: 'userOffboarding.requestedBy', hideBelow: 'md' },
  { key: 'created_at', title: 'common.createdAt', sortable: true },
]
</script>

<template>
  <section class="page">
    <div class="page-header">
      <h1>{{ t('userOffboarding.listTitle') }}</h1>
    </div>
    <p class="summary">
      {{ t('userOffboarding.listSummary') }}
    </p>
    <DataList
      :columns="columns"
      :fetch="listUserOffboardings"
      :filters="offboardingFilters"
      searchable
      default-sort="-created_at"
      item-value="id"
      empty-icon="user"
      empty-title="userOffboarding.empty.title"
      empty-description="userOffboarding.empty.description"
      data-testid="user-offboardings"
    >
      <template #[`item.username`]="{ item }: { item: UserOffboarding }">
        <RouterLink :to="{ name: 'user-offboarding', params: { id: item.id } }">
          {{ item.username }}
        </RouterLink>
      </template>
      <template #[`item.state`]="{ item }: { item: UserOffboarding }">
        <StatusChip
          :status="offboardingStateStatus(item.state)"
          :label="t('userOffboarding.states.' + item.state)"
        />
      </template>
      <template #[`item.created_at`]="{ item }: { item: UserOffboarding }">
        <TimeCell :iso="item.created_at" />
      </template>
    </DataList>
  </section>
</template>
