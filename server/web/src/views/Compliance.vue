<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import DataList from '../components/DataList.vue'
import EmptyState from '../components/EmptyState.vue'
import KpiStrip from '../components/KpiStrip.vue'
import TimeCell from '../components/TimeCell.vue'
import {
  complianceCells, complianceExportUrl, countText, dayMinus, getComplianceCurrent, getComplianceSnapshot, getComplianceTrend, pageOfDayChecks,
  sealingEventLink, trendRanges, trends, utcToday, type ComplianceBaselineCheck, type ComplianceMetrics, type ComplianceSnapshot,
  type TrendRange,
} from '../lib/compliance'
import type { ListColumn, ListParams } from '../lib/listQuery'
import { useProblemText } from '../lib/problems'
import { useSessionStore } from '../stores/session'

/**
 * The compliance dashboard (plan M21 §3.5, ADR 0060): the numbers of a day, live for today and as stored for a past
 * day, one trend per headline number, the baseline checks of the day, the seal of a stored day and the export. The
 * day and the trend range live in the route query.
 */
const { t, te, locale } = useI18n()
const route = useRoute()
const router = useRouter()
const problemText = useProblemText()
const session = useSessionStore()

const today = utcToday()
const day = computed(() => {
  const d = route.query.day
  return typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d) && d < today ? d : today
})
const live = computed(() => day.value === today)
const range = computed<TrendRange>(() => {
  const r = Number(route.query.range)
  return (trendRanges as readonly number[]).includes(r) ? (r as TrendRange) : 30
})

const metrics = ref<ComplianceMetrics | null>(null)
const snapshot = ref<ComplianceSnapshot | null>(null)
const snapshots = ref<ComplianceSnapshot[]>([])
const problem = ref('')
const trendProblem = ref('')
const loading = ref(false)
let dayRequest = 0
let trendRequest = 0

const cells = computed(() => (metrics.value ? complianceCells(metrics.value, locale.value, live.value) : []))
const trendRows = computed(() => trends(snapshots.value))
const checks = computed(() => metrics.value?.baseline.checks ?? [])
const exportFrom = computed(() => dayMinus(today, range.value - 1))
const canReadAudit = computed(() => session.canReadAudit)

async function loadDay(): Promise<void> {
  const current = ++dayRequest
  loading.value = true
  problem.value = ''
  metrics.value = null
  snapshot.value = null
  if (live.value) {
    const result = await getComplianceCurrent()
    if (current !== dayRequest) return
    if (typeof result === 'string') problem.value = result
    else metrics.value = result
  } else {
    const result = await getComplianceSnapshot(day.value)
    if (current !== dayRequest) return
    if (typeof result === 'string') {
      problem.value = result
    } else {
      snapshot.value = result
      metrics.value = result.metrics
    }
  }
  loading.value = false
}

async function loadTrend(): Promise<void> {
  const current = ++trendRequest
  trendProblem.value = ''
  const result = await getComplianceTrend(today, range.value)
  if (current !== trendRequest) return
  if (typeof result === 'string') {
    trendProblem.value = result
    snapshots.value = []
  } else {
    snapshots.value = result
  }
}

watch(day, () => void loadDay(), { immediate: true })
watch(range, () => void loadTrend(), { immediate: true })

function setQuery(patch: Record<string, string | undefined>): void {
  const query = { ...route.query, ...patch }
  for (const key of Object.keys(query)) if (query[key] === undefined) delete query[key]
  void router.push({ query })
}

function chooseDay(value: string | null): void {
  setQuery({ day: value && value < today ? value : undefined, page: undefined, q: undefined, sort: undefined })
}

function chooseRange(value: number | null): void {
  setQuery({ range: value && value !== 30 ? String(value) : undefined })
}

const titleOf = (key: string): string => (te('baseline.' + key + '.title') ? t('baseline.' + key + '.title') : key)

const columns: ListColumn[] = [
  { key: 'title', title: 'compliance.checks.check', sortable: true, role: 'primary' },
  { key: 'failing', title: 'compliance.checks.failing', sortable: true, align: 'end' },
  { key: 'passing', title: 'compliance.checks.passing', sortable: true, align: 'end', hideBelow: 'sm' },
  { key: 'unanswered', title: 'compliance.checks.unanswered', sortable: true, align: 'end', hideBelow: 'sm' },
]

async function fetchChecks(p: ListParams) {
  return pageOfDayChecks(checks.value, titleOf, p)
}

const exportItems = [{ format: 'json' as const, label: 'accessReview.exportJson' }, { format: 'csv' as const, label: 'accessReview.exportCsv' }]
</script>

<template>
  <section class="page">
    <h1>{{ t('compliance.title') }}</h1>
    <p
      class="summary"
      data-testid="compliance-statement"
    >
      {{ t('compliance.statement') }}
    </p>

    <div class="controls">
      <div class="day-field">
        <v-text-field
          :model-value="live ? '' : day"
          type="date"
          :label="t('compliance.day')"
          :max="dayMinus(today, 1)"
          hide-details
          aria-describedby="compliance-day-hint"
          data-testid="compliance-day"
          @update:model-value="chooseDay"
        />
        <p
          id="compliance-day-hint"
          class="pd-type-caption pd-muted day-hint"
          data-testid="compliance-day-hint"
        >
          {{ t('compliance.dayHint') }}
        </p>
      </div>
      <v-btn
        v-if="!live"
        variant="tonal"
        data-testid="compliance-live"
        @click="chooseDay(null)"
      >
        {{ t('compliance.backToLive') }}
      </v-btn>
    </div>

    <EmptyState
      v-if="problem === 'forbidden'"
      icon="lock"
      :title="t('compliance.forbidden.title')"
      :description="t('compliance.forbidden.description')"
      data-testid="compliance-forbidden"
    />
    <EmptyState
      v-else-if="problem === 'not_found'"
      icon="inbox"
      :title="t('compliance.noSnapshot.title')"
      :description="t('compliance.noSnapshot.description', { day })"
      data-testid="compliance-no-snapshot"
    />
    <p
      v-else-if="problem"
      class="form-error"
      role="alert"
    >
      {{ problemText(problem) }}
    </p>
    <template v-else-if="metrics">
      <p
        v-if="live"
        class="pd-muted"
        data-testid="compliance-live-note"
      >
        {{ t('compliance.liveNote') }}
      </p>
      <div
        v-else-if="snapshot"
        class="seal"
        data-testid="compliance-seal"
      >
        <span class="pd-muted">
          {{ t('compliance.storedNote', { day }) }}
          <TimeCell :iso="snapshot.taken_at" />
        </span>
        <span>
          {{ t('compliance.hash') }}
          <code
            class="pd-mono"
            data-testid="compliance-hash"
          >{{ snapshot.metrics_sha256 }}</code>
        </span>
        <span>
          <RouterLink
            v-if="canReadAudit"
            :to="sealingEventLink(snapshot)"
            data-testid="compliance-seal-link"
          >
            {{ t('compliance.sealLink') }}
          </RouterLink>
          <span class="pd-muted">
            {{ t('compliance.sealEvent') }}
            <code
              class="pd-mono"
              data-testid="compliance-seal-event"
            >{{ snapshot.sealed_event_id }}</code>
          </span>
        </span>
      </div>
      <KpiStrip :cells="cells" />
      <p
        class="pd-type-caption pd-muted"
        data-testid="compliance-cves"
      >
        {{ t('compliance.cves', { critical: countText(metrics.vulnerabilities.cves_critical, locale), high: countText(metrics.vulnerabilities.cves_high, locale) }) }}
      </p>

      <h2>{{ t('compliance.trends.title') }}</h2>
      <v-btn-toggle
        :model-value="range"
        mandatory
        divided
        density="compact"
        :aria-label="t('compliance.trends.range')"
        data-testid="compliance-range"
        @update:model-value="chooseRange"
      >
        <v-btn
          v-for="r in trendRanges"
          :key="r"
          :value="r"
          :data-testid="'compliance-range-' + r"
        >
          {{ t('compliance.trends.days', { days: r }) }}
        </v-btn>
      </v-btn-toggle>
      <p
        v-if="trendProblem"
        class="form-error"
        role="alert"
      >
        {{ problemText(trendProblem) }}
      </p>
      <p
        v-else
        class="pd-type-caption pd-muted"
        data-testid="compliance-trend-count"
      >
        {{ t('compliance.trends.stored', { count: snapshots.length }) }}
      </p>
      <div
        v-if="!trendProblem"
        class="trends"
      >
        <div
          v-for="tr in trendRows"
          :key="tr.key"
          class="trend pd-panel"
          :data-testid="'trend-' + tr.key"
        >
          <span class="pd-type-label">{{ t(tr.label) }}</span>
          <v-sparkline
            v-if="tr.values.length >= 2"
            :model-value="tr.values"
            :height="48"
            :line-width="2"
            smooth
            color="primary"
            role="img"
            :aria-label="t('compliance.trends.series', { label: t(tr.label), first: tr.first, last: tr.last, min: tr.min, max: tr.max })"
          />
          <span
            v-else
            class="pd-muted pd-type-caption"
          >{{ t('compliance.trends.notEnough') }}</span>
          <span class="pd-type-caption pd-muted pd-tabular">
            {{ t('compliance.trends.summary', { first: tr.first, last: tr.last, min: tr.min, max: tr.max }) }}
          </span>
        </div>
      </div>

      <h2>{{ t('compliance.checks.title') }}</h2>
      <p
        v-if="metrics.baseline.enabled === 0"
        class="pd-muted"
        data-testid="compliance-baseline-off"
      >
        {{ t('compliance.checks.off') }}
      </p>
      <DataList
        :key="day"
        :columns="columns"
        :fetch="fetchChecks"
        searchable
        default-sort="title"
        item-value="key"
        empty-icon="shield-check"
        empty-title="compliance.checks.empty.title"
        empty-description="compliance.checks.empty.description"
        data-testid="compliance-checks"
      >
        <template #[`item.title`]="{ item }: { item: ComplianceBaselineCheck }">
          <strong>{{ titleOf(item.key) }}</strong>
          <span
            v-if="item.excepted"
            class="pd-chip pd-chip--neutral"
            :data-testid="'compliance-excepted-' + item.key"
          >{{ t('compliance.checks.excepted') }}</span>
        </template>
        <template #[`item.failing`]="{ item }: { item: ComplianceBaselineCheck }">
          <span v-if="item.excepted">–</span>
          <span v-else>{{ item.failing }}</span>
        </template>
        <template #[`item.passing`]="{ item }: { item: ComplianceBaselineCheck }">
          <span v-if="item.excepted">–</span>
          <span v-else>{{ item.passing }}</span>
        </template>
        <template #[`item.unanswered`]="{ item }: { item: ComplianceBaselineCheck }">
          <span v-if="item.excepted">–</span>
          <span v-else>{{ item.unanswered }}</span>
        </template>
      </DataList>
    </template>

    <h2>{{ t('compliance.export.title') }}</h2>
    <p class="pd-muted">
      {{ t('compliance.export.description', { from: exportFrom, to: today }) }}
    </p>
    <span class="exports">
      <v-btn
        v-for="e in exportItems"
        :key="e.format"
        variant="tonal"
        :href="complianceExportUrl(exportFrom, today, e.format)"
        download
        :data-testid="'compliance-export-' + e.format"
      >
        {{ t(e.label) }}
      </v-btn>
    </span>
  </section>
</template>

<style scoped>
.controls {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem;
  align-items: flex-start;
  margin: 1rem 0 0.5rem;
}
.day-field {
  min-width: 13rem;
  max-width: 16rem;
}
.day-hint {
  margin: 0.25rem 0 0 1rem;
}
.seal {
  display: flex;
  flex-wrap: wrap;
  gap: 0.25rem 1.5rem;
  margin: 0.5rem 0 1rem;
  overflow-wrap: anywhere;
}
.trends {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(15rem, 1fr));
  gap: 0.75rem;
  margin: 0.75rem 0 1.5rem;
}
.trend {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
  padding: 0.75rem;
}
.exports {
  display: flex;
  gap: 0.5rem;
}
</style>
