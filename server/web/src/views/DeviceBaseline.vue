<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import DataList from '../components/DataList.vue'
import SeverityChip from '../components/SeverityChip.vue'
import TimeCell from '../components/TimeCell.vue'
import { listDeviceBaseline, type DeviceBaselineResult } from '../lib/baseline'
import type { ListColumn } from '../lib/listQuery'

/** The device tab Baseline (plan M21 §3.3): every check that applies to the organization with this device's result. */
const { t, te } = useI18n()
const route = useRoute()
const id = computed(() => String(route.params.id))
const fetch = computed(() => listDeviceBaseline(id.value))
const columns: ListColumn[] = [
  { key: 'key', title: 'baseline.columns.check', sortable: true, role: 'primary' },
  { key: 'severity', title: 'baseline.columns.severity', sortable: true },
  { key: 'result', title: 'baseline.result' },
  { key: 'failing_since', title: 'baseline.failingSince', sortable: true },
]
const title = (r: DeviceBaselineResult): string => (te('baseline.' + r.key + '.title') ? t('baseline.' + r.key + '.title') : r.title)
</script>

<template>
  <div class="pd-device-tab">
    <p class="summary">
      {{ t('baseline.disclaimer') }}
    </p>
    <DataList
      :columns="columns"
      :fetch="fetch"
      searchable
      default-sort="key"
      item-value="key"
      empty-icon="shield-check"
      empty-title="baseline.empty.device.title"
      empty-description="baseline.empty.device.description"
      data-testid="device-baseline-list"
    >
      <template #[`item.key`]="{ item }: { item: DeviceBaselineResult }">
        {{ title(item) }}
      </template>
      <template #[`item.severity`]="{ item }: { item: DeviceBaselineResult }">
        <SeverityChip :severity="item.severity" />
      </template>
      <template #[`item.result`]="{ item }: { item: DeviceBaselineResult }">
        {{ t('baseline.results.' + item.result) }}
      </template>
      <template #[`item.failing_since`]="{ item }: { item: DeviceBaselineResult }">
        <TimeCell
          v-if="item.failing_since"
          :iso="item.failing_since"
        />
        <template v-else>
          –
        </template>
      </template>
    </DataList>
  </div>
</template>
