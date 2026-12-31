<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import DataList from '../components/DataList.vue'
import StatusChip from '../components/StatusChip.vue'
import TimeCell from '../components/TimeCell.vue'
import type { ChangeRequest } from '../api/client'
import { approvalFilters, approvalView, approvalViews, changeRequestStatus, listApprovals, type ApprovalView } from '../lib/approvals'
import type { ListColumn } from '../lib/listQuery'
import { useSessionStore } from '../stores/session'

/**
 * The organization's change requests under four-eyes approval (plan M21 decision 38): the requests waiting for the
 * signed-in administrator, their own and all of them. An auditor reads all of them and decides none.
 */
const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const session = useSessionStore()

const views = computed<readonly ApprovalView[]>(() => (session.canDelete ? approvalViews : ['all']))
const view = computed<ApprovalView>(() => {
  const asked = approvalView(route.query.view)
  return views.value.includes(asked) ? asked : views.value[0]
})
const fetch = computed(() => listApprovals(view.value, session.me?.id))

const columns: ListColumn[] = [
  { key: 'operation', title: 'approvals.operation' },
  { key: 'state', title: 'approvals.state' },
  { key: 'requested_by_name', title: 'approvals.requestedBy' },
  { key: 'requested_at', title: 'approvals.requestedAt', sortable: true },
  { key: 'reason', title: 'approvals.reason' },
]

function setView(value: unknown): void {
  const next = approvalView(value)
  void router.replace({ query: next === views.value[0] ? {} : { view: next } })
}
</script>

<template>
  <section class="page">
    <h1>{{ t('approvals.title') }}</h1>
    <p class="summary">
      {{ t('approvals.hint') }}
    </p>
    <v-tabs
      v-if="views.length > 1"
      :model-value="view"
      data-testid="approval-tabs"
      @update:model-value="setView"
    >
      <v-tab
        v-for="name in views"
        :key="name"
        :value="name"
        :data-testid="'approval-tab-' + name"
      >
        {{ t('approvals.tabs.' + name) }}
      </v-tab>
    </v-tabs>
    <DataList
      :key="view"
      :columns="columns"
      :fetch="fetch"
      :filters="view === 'waiting' ? [] : approvalFilters"
      searchable
      default-sort="-requested_at"
      item-value="id"
      empty-icon="inbox"
      :empty-title="'approvals.empty.' + view + '.title'"
      :empty-description="'approvals.empty.' + view + '.description'"
      data-testid="approval-list"
    >
      <template #[`item.operation`]="{ item }: { item: ChangeRequest }">
        <RouterLink :to="{ name: 'approval', params: { id: item.id } }">
          {{ t('approvals.operations.' + item.operation) }}
        </RouterLink>
      </template>
      <template #[`item.state`]="{ item }: { item: ChangeRequest }">
        <StatusChip
          :status="changeRequestStatus(item.state, item.result_code).status"
          :label="t(changeRequestStatus(item.state, item.result_code).label)"
        />
      </template>
      <template #[`item.requested_at`]="{ item }: { item: ChangeRequest }">
        <TimeCell :iso="item.requested_at" />
      </template>
    </DataList>
  </section>
</template>
