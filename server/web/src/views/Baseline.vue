<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import DataList from '../components/DataList.vue'
import SeverityChip from '../components/SeverityChip.vue'
import { useConfirm } from '../composables/useConfirm'
import { usePending } from '../composables/usePending'
import {
  baselineSeverityFilter, exceptionsOf, getBaseline, pageOfChecks, reasonMax, reasonMin, saveBaselineSettings, type Baseline, type BaselineCheck,
} from '../lib/baseline'
import type { ListColumn, ListParams } from '../lib/listQuery'
import { useProblemText } from '../lib/problems'
import { useSessionStore } from '../stores/session'

/**
 * The compliance baseline (plan M21 §3.3, ADR 0060): the switch and the checks with their counts. Only organization
 * administrators switch the baseline and record exceptions; the other roles read.
 */
const { t, te } = useI18n()
const confirm = useConfirm()
const { run } = usePending()
const problemText = useProblemText()
const session = useSessionStore()

const baseline = ref<Baseline | null>(null)
const problem = ref('')
const list = ref<{ reload: () => Promise<void> } | null>(null)
const checks = computed(() => baseline.value?.checks ?? [])
const admin = computed(() => session.canDelete)

/** The catalog title in the user's language; a check the portal has no message for shows the server's title. */
function titleOf(key: string): string {
  return te('baseline.' + key + '.title') ? t('baseline.' + key + '.title') : (checks.value.find((c) => c.key === key)?.title ?? key)
}
const title = (c: BaselineCheck): string => titleOf(c.key)
const helpOf = (key: string): string => (te('baseline.' + key + '.help') ? t('baseline.' + key + '.help') : '')

const columns = computed<ListColumn[]>(() => [
  { key: 'title', title: 'baseline.columns.check', sortable: true, role: 'primary' },
  { key: 'severity', title: 'baseline.columns.severity', sortable: true },
  { key: 'references', title: 'baseline.columns.references', hideBelow: 'md' },
  { key: 'sets', title: 'baseline.columns.sets', hideBelow: 'md' },
  { key: 'failing', title: 'baseline.columns.failing', sortable: true, align: 'end' },
  { key: 'passing', title: 'baseline.columns.passing', sortable: true, align: 'end', hideBelow: 'sm' },
  { key: 'unanswered', title: 'baseline.columns.unanswered', sortable: true, align: 'end', hideBelow: 'sm' },
  ...(admin.value ? [{ key: 'actions', title: 'baseline.columns.actions', role: 'actions' as const }] : []),
])

async function fetch(p: ListParams) {
  if (baseline.value === null) {
    const result = await getBaseline()
    if (typeof result === 'string') {
      problem.value = result
      baseline.value = { enabled: false, checks: [] }
    } else {
      baseline.value = result
    }
  }
  return pageOfChecks(checks.value, titleOf, p)
}

async function reload(): Promise<void> {
  baseline.value = null
  await list.value?.reload()
}

async function save(enabled: boolean, exceptions: { check_key: string; reason: string }[]): Promise<void> {
  problem.value = await saveBaselineSettings(enabled, exceptions)
  await reload()
}

async function toggle(on: boolean | null): Promise<void> {
  if (!baseline.value) return
  const enabled = on === true
  if (enabled === baseline.value.enabled) return
  if (!enabled) {
    const ok = await confirm({
      title: t('baseline.off.title'),
      message: t('baseline.off.confirm'),
      confirmLabel: t('baseline.off.label'),
      destructive: true,
    })
    if (!ok) {
      await reload()
      return
    }
  }
  await run(() => save(enabled, exceptionsOf(checks.value)))
}

async function addException(c: BaselineCheck): Promise<void> {
  const answer = await confirm({
    title: t('baseline.exception.add.title', { check: title(c) }),
    message: t('baseline.exception.add.confirm'),
    confirmLabel: t('baseline.exception.add.label'),
    reason: { label: t('baseline.exception.reason'), hint: t('baseline.exception.reasonHint'), required: true, minLength: reasonMin, maxLength: reasonMax },
  })
  if (!answer) return
  await run(() =>
    save(baseline.value?.enabled ?? false, [...exceptionsOf(checks.value), { check_key: c.key, reason: answer.reason }]),
  )
}

async function removeException(c: BaselineCheck): Promise<void> {
  const ok = await confirm({
    title: t('baseline.exception.remove.title', { check: title(c) }),
    message: t('baseline.exception.remove.confirm'),
    confirmLabel: t('baseline.exception.remove.label'),
  })
  if (!ok) return
  await run(() =>
    save(baseline.value?.enabled ?? false, exceptionsOf(checks.value).filter((e) => e.check_key !== c.key)),
  )
}

const reference = (v: string): string => (v === '-' ? '–' : v)
</script>

<template>
  <section class="page">
    <h1>{{ t('baseline.title') }}</h1>
    <p
      class="summary"
      data-testid="baseline-disclaimer"
    >
      {{ t('baseline.disclaimer') }}
    </p>
    <p
      v-if="problem"
      class="form-error"
      role="alert"
    >
      {{ problemText(problem) }}
    </p>
    <v-switch
      v-if="admin && baseline"
      :model-value="baseline.enabled"
      :label="t('baseline.switch')"
      color="primary"
      hide-details
      data-testid="baseline-switch"
      @update:model-value="toggle"
    />
    <p
      v-else-if="baseline"
      class="pd-type-caption pd-muted"
      data-testid="baseline-state"
    >
      {{ baseline.enabled ? t('baseline.stateOn') : t('baseline.stateOff') }}
    </p>
    <p
      v-if="baseline && !baseline.enabled"
      class="pd-muted"
      data-testid="baseline-off"
    >
      {{ t('baseline.offHint') }}
    </p>
    <DataList
      ref="list"
      :columns="columns"
      :fetch="fetch"
      :filters="[baselineSeverityFilter]"
      searchable
      default-sort="title"
      item-value="key"
      empty-icon="shield-check"
      empty-title="baseline.empty.title"
      empty-description="baseline.empty.description"
      data-testid="baseline-list"
    >
      <template #[`item.title`]="{ item }: { item: BaselineCheck }">
        <strong>{{ title(item) }}</strong>
        <span
          v-if="item.excepted"
          class="pd-chip pd-chip--neutral"
          :data-testid="'baseline-excepted-' + item.key"
        >{{ t('baseline.excepted') }}</span>
        <details>
          <summary>{{ t('baseline.help') }}</summary>
          <p class="pd-type-caption">
            {{ helpOf(item.key) }}
          </p>
          <p
            v-if="item.excepted"
            class="pd-type-caption"
          >
            {{ t('baseline.exceptionReason', { reason: item.exception_reason }) }}
          </p>
        </details>
      </template>
      <template #[`item.severity`]="{ item }: { item: BaselineCheck }">
        <SeverityChip :severity="item.severity" />
      </template>
      <template #[`item.references`]="{ item }: { item: BaselineCheck }">
        {{ t('baseline.references', { iso: item.iso, cis: reference(item.cis), bsi: reference(item.bsi) }) }}
      </template>
      <template #[`item.sets`]="{ item }: { item: BaselineCheck }">
        {{ reference(item.sets) }}
      </template>
      <template #[`item.failing`]="{ item }: { item: BaselineCheck }">
        <RouterLink
          v-if="item.failing > 0"
          :to="{ name: 'baseline-check', params: { key: item.key }, query: { result: 'failing' } }"
          :data-testid="'baseline-failing-' + item.key"
        >
          {{ item.failing }}
        </RouterLink>
        <span v-else>{{ item.failing }}</span>
      </template>
      <template #[`item.actions`]="{ item }: { item: BaselineCheck }">
        <v-btn
          v-if="item.excepted"
          variant="text"
          :data-testid="'baseline-remove-' + item.key"
          @click="removeException(item)"
        >
          {{ t('baseline.exception.remove.action') }}
        </v-btn>
        <v-btn
          v-else
          variant="text"
          :data-testid="'baseline-add-' + item.key"
          @click="addException(item)"
        >
          {{ t('baseline.exception.add.action') }}
        </v-btn>
      </template>
    </DataList>
  </section>
</template>
