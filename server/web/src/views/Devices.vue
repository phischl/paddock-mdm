<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import DataList from '../components/DataList.vue'
import StatusChip from '../components/StatusChip.vue'
import TimeCell from '../components/TimeCell.vue'
import type { Device } from '../api/client'
import {
  allGroups, componentFilter, configModeFilter, contactFilter, enrollmentMethodFilter, groupFilter, listDevices, ownerFilter, ownerNames,
  rebootPendingFilter, securityFilter, stateFilter,
} from '../lib/devices'
import { allConfigSecrets } from '../lib/configSecrets'
import { allCACertificates } from '../lib/network'
import { paneQuery } from '../lib/deviceHealth'
import { diskStateFilter } from '../lib/disk'
import type { ListColumn, ListParams } from '../lib/listQuery'
import { deviceStatus, encryptionStatus } from '../lib/status'
import { allUsers } from '../lib/users'
import { useSessionStore } from '../stores/session'

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const session = useSessionStore()
const groups = ref<{ id: string; name: string }[]>([])
const users = ref<{ id: string; username: string }[]>([])
const secrets = ref<{ id: string; name: string }[]>([])
const caCertificates = ref<{ id: string; name: string }[]>([])
onMounted(async () => {
  // Only organization administrators may list the secrets; the others never get the in-use link to that filter.
  const [g, u, s, c] = await Promise.all([
    allGroups(), allUsers(), session.canDelete ? allConfigSecrets().catch(() => []) : Promise.resolve([]), allCACertificates().catch(() => []),
  ])
  groups.value = g
  users.value = u
  secrets.value = s
  caCertificates.value = c
})

/**
 * The device whose "Name pending" tooltip is open. Hover, focus and a tap or click all only open it, and it closes on
 * leaving without focus, blur, Escape or a click elsewhere: Vuetify's own open-on-click toggled it shut on the same tap
 * that hover and focus had just opened it with (browser check of PDK-332, defect 2).
 */
const nameTip = ref<string | null>(null)
function showNameTip(id: string): void {
  nameTip.value = id
}
function hideNameTip(id: string): void {
  if (nameTip.value === id) nameTip.value = null
}
function leaveNameTip(id: string, e: MouseEvent): void {
  if (e.currentTarget !== document.activeElement) hideNameTip(id)
}

const filters = computed(() => [
  stateFilter, contactFilter, groupFilter(groups.value), diskStateFilter, securityFilter, ownerFilter(users.value), componentFilter,
  enrollmentMethodFilter, configModeFilter, rebootPendingFilter,
])
/**
 * The devices that keep a configuration secret or a CA certificate from being deleted (plan M22 decisions 89 and 89a):
 * the in-use alert links here with the item's ID in the query. One closable chip names the item; it is not one of the
 * list's filters, whose selection would show the ID.
 */
const carriedKeys = ['config_secret_id', 'ca_certificate_id'] as const
const carriedQuery = computed(() => {
  const out: Partial<Record<(typeof carriedKeys)[number], string>> = {}
  for (const k of carriedKeys) if (typeof route.query[k] === 'string') out[k] = route.query[k] as string
  return out
})
const carried = computed(() => {
  const q = carriedQuery.value
  if (q.config_secret_id) {
    const name = secrets.value.find((x) => x.id === q.config_secret_id)?.name ?? q.config_secret_id
    return { key: 'config_secret_id', label: t('devices.carriesSecret', { name }) }
  }
  if (q.ca_certificate_id) {
    const name = caCertificates.value.find((x) => x.id === q.ca_certificate_id)?.name ?? q.ca_certificate_id
    return { key: 'ca_certificate_id', label: t('devices.carriesCA', { name }) }
  }
  return null
})
function fetchDevices(p: ListParams) {
  const q = carriedQuery.value
  return listDevices({
    ...p, ...(q.config_secret_id ? { config_secret_id: [q.config_secret_id] } : {}), ...(q.ca_certificate_id ? { ca_certificate_id: [q.ca_certificate_id] } : {}),
  })
}
function clearCarried(key: string): void {
  const query = { ...route.query }
  delete query[key]
  void router.replace({ query })
}

const columns: ListColumn[] = [
  { key: 'hostname', title: 'devices.hostname', sortable: true },
  { key: 'state', title: 'devices.state', sortable: true, role: 'status' },
  { key: 'last_contact_at', title: 'devices.lastContact', sortable: true },
  { key: 'bundle_version', title: 'devices.bundleVersion' },
  { key: 'agent_version', title: 'devices.agentVersion' },
  { key: 'disk_state', title: 'devices.disk.state', role: 'status' },
  { key: 'owners', title: 'devices.owners.column' },
  { key: 'components', title: 'devices.components.column' },
  { key: 'reboot_pending_since', title: 'devices.reboot.pendingSince', sortable: true },
  { key: 'enrolled_at', title: 'devices.enrolledAt', sortable: true },
]


</script>

<template>
  <section class="page">
    <h1>{{ t('devices.title') }}</h1>
    <v-chip
      v-if="carried"
      closable
      :close-label="t('list.clearFilters')"
      data-testid="device-carried-filter"
      @click:close="clearCarried(carried.key)"
    >
      {{ carried.label }}
    </v-chip>
    <DataList
      :key="JSON.stringify(carriedQuery)"
      :columns="columns"
      :fetch="fetchDevices"
      :filters="filters"
      searchable
      default-sort="hostname"
      item-value="id"
      empty-icon="laptop"
      empty-title="devices.empty.title"
      empty-description="devices.empty.description"
      data-testid="device-list"
    >
      <template #empty-action>
        <v-btn
          v-if="session.canDelete"
          color="primary"
          @click="router.push({ name: 'enrollment-tokens' })"
        >
          {{ t('devices.empty.action') }}
        </v-btn>
      </template>
      <template #[`item.hostname`]="{ item }: { item: Device }">
        <RouterLink :to="{ name: 'device', params: { id: item.id }, query: paneQuery(route.query) }">
          {{ item.hostname }}
        </RouterLink>
        <!-- Eager like the org-name tooltip: named so axe accepts it while hidden (aria-tooltip-name). -->
        <v-tooltip
          v-if="item.name_state === 'pending'"
          :model-value="nameTip === item.id"
          :text="t('devices.name.pendingTooltip', { name: item.name ?? '' })"
          :aria-label="t('devices.name.pendingTooltip', { name: item.name ?? '' })"
          location="top"
          :open-on-click="false"
          :open-on-focus="false"
          :open-on-hover="false"
          @update:model-value="(open: boolean) => open || hideNameTip(item.id)"
        >
          <template #activator="{ props: tip }">
            <span
              v-bind="tip"
              class="pd-name-pending"
              tabindex="0"
              data-testid="device-name-pending"
              @mouseenter="showNameTip(item.id)"
              @mouseleave="leaveNameTip(item.id, $event)"
              @focus="showNameTip(item.id)"
              @blur="hideNameTip(item.id)"
              @click="showNameTip(item.id)"
            >
              <StatusChip
                status="warn"
                :label="t('devices.name.pendingChip')"
              >
                {{ t('devices.name.pendingChip') }}
                <span class="visually-hidden">{{ t('devices.name.pendingTooltip', { name: item.name ?? '' }) }}</span>
              </StatusChip>
            </span>
          </template>
        </v-tooltip>
      </template>
      <template #[`item.state`]="{ item }: { item: Device }">
        <StatusChip
          :status="deviceStatus(item).status"
          :label="t(deviceStatus(item).label)"
        />
      </template>
      <template #[`item.last_contact_at`]="{ item }: { item: Device }">
        <TimeCell
          v-if="item.last_contact_at"
          :iso="item.last_contact_at"
          mode="relative"
        />
        <span
          v-else
          class="pd-muted"
        >{{ t('devices.never') }}</span>
      </template>
      <template #[`item.bundle_version`]="{ item }: { item: Device }">
        {{ t('devices.versions', { applied: item.applied_bundle_version ?? 0, latest: item.bundle_version }) }}
      </template>
      <template #[`item.agent_version`]="{ item }: { item: Device }">
        {{ item.agent_version ?? '–' }}
      </template>
      <template #[`item.disk_state`]="{ item }: { item: Device }">
        <StatusChip
          :status="encryptionStatus(item.disk_state).status"
          :label="t(encryptionStatus(item.disk_state).label)"
        />
      </template>
      <template #[`item.owners`]="{ item }: { item: Device }">
        <span :class="item.owners.length === 0 ? 'pd-muted' : ''">{{ ownerNames(item) || '–' }}</span>
      </template>
      <template #[`item.components`]="{ item }: { item: Device }">
        <span
          v-if="item.components_outdated.length > 0"
          data-testid="device-components-outdated"
        >{{ t('devices.components.outdatedCount', { count: item.components_outdated.length }) }}</span>
        <span v-else>{{ t('devices.components.status.ok') }}</span>
      </template>
      <template #[`item.reboot_pending_since`]="{ item }: { item: Device }">
        <TimeCell
          v-if="item.reboot_pending_since"
          :iso="item.reboot_pending_since"
          mode="relative"
          data-testid="device-reboot-pending"
        />
        <span
          v-else
          class="pd-muted"
        >–</span>
      </template>
      <template #[`item.enrolled_at`]="{ item }: { item: Device }">
        <TimeCell :iso="item.enrolled_at" />
      </template>
    </DataList>
  </section>
</template>

<style scoped>
.pd-name-pending { margin-inline-start: var(--pd-space-2); cursor: help; }
</style>
