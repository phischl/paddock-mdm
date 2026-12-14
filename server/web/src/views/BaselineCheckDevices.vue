<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import DataList from '../components/DataList.vue'
import TimeCell from '../components/TimeCell.vue'
import { baselineResultFilter, listBaselineCheckDevices, type BaselineDevice } from '../lib/baseline'
import type { ListColumn } from '../lib/listQuery'

/** The devices of one baseline check by result (plan M21 §3.3); failing unless the result filter says otherwise. */
const { t, te } = useI18n()
const route = useRoute()
const key = computed(() => String(route.params.key))
const fetch = computed(() => listBaselineCheckDevices(key.value))
const heading = computed(() => (te('baseline.' + key.value + '.title') ? t('baseline.' + key.value + '.title') : key.value))
const help = computed(() => (te('baseline.' + key.value + '.help') ? t('baseline.' + key.value + '.help') : ''))
const columns: ListColumn[] = [
  { key: 'hostname', title: 'devices.hostname', sortable: true, role: 'primary' },
  { key: 'result', title: 'baseline.result' },
  { key: 'failing_since', title: 'baseline.failingSince', sortable: true },
]
</script>

<template>
  <section class="page">
    <p>
      <RouterLink :to="{ name: 'baseline' }">
        {{ t('baseline.backToBaseline') }}
      </RouterLink>
    </p>
    <h1>{{ heading }}</h1>
    <p class="summary">
      {{ help }}
    </p>
    <DataList
      :columns="columns"
      :fetch="fetch"
      :filters="[baselineResultFilter]"
      searchable
      default-sort="hostname"
      item-value="device_id"
      empty-icon="shield-check"
      empty-title="baseline.empty.devices.title"
      empty-description="baseline.empty.devices.description"
      data-testid="baseline-device-list"
    >
      <template #[`item.hostname`]="{ item }: { item: BaselineDevice }">
        <RouterLink :to="{ name: 'device-baseline', params: { id: item.device_id } }">
          {{ item.hostname }}
        </RouterLink>
      </template>
      <template #[`item.result`]="{ item }: { item: BaselineDevice }">
        {{ t('baseline.results.' + item.result) }}
      </template>
      <template #[`item.failing_since`]="{ item }: { item: BaselineDevice }">
        <TimeCell
          v-if="item.failing_since"
          :iso="item.failing_since"
        />
        <template v-else>
          –
        </template>
      </template>
    </DataList>
  </section>
</template>
