<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import DataList from '../components/DataList.vue'
import StatusChip from '../components/StatusChip.vue'
import TimeCell from '../components/TimeCell.vue'
import type { NetworkWireGuardDevicePeer, NetworkWireGuardPeerStatus, NetworkWireGuardProfile, RevocationRequest } from '../api/client'
import { useConfirm } from '../composables/useConfirm'
import { formatDateTime } from '../lib/format'
import type { ListColumn, ListParams, Page } from '../lib/listQuery'
import {
  deviceRevocations, getWireGuardProfile, listWireGuardPeers, peersExportPath, peerStatusFilter, reinstateBlockedReason, rotateAllKeys,
  runPeerAction, type PeerAction,
} from '../lib/network'
import { useProblemText } from '../lib/problems'
import type { Status } from '../lib/status'
import { resumeStepUp, startStepUp, stepUpRequired, withoutStepUpParam } from '../lib/stepUp'
import { useSessionStore } from '../stores/session'

/**
 * A WireGuard profile (plan M22 decision 43, ADR 0066): whether the gateway fetched the current list of peers, where it
 * fetches it, and the peers with Revoke, Reinstate and New key. Paddock sees the gateway's download, never its
 * configuration, so the page says "fetched", not "applied".
 */
type Operation = { deviceID: string; hostname: string; action: PeerAction } | { deviceID: null; hostname: ''; action: { verb: 'rotate-all' } }
const stepUpAction = 'wireguard-peer'

const { t, locale } = useI18n()
const route = useRoute()
const router = useRouter()
const confirm = useConfirm()
const problemText = useProblemText()
const session = useSessionStore()
const id = computed(() => String(route.params.id))
const profile = ref<NetworkWireGuardProfile | null>(null)
const loadProblem = ref('')
const pageProblem = ref('')
const notice = ref('')
const list = ref<{ reload: () => Promise<void> } | null>(null)
/** The blocking Lock or Destroy requests of revoked peers, by request ID, to say why Reinstate waits. */
const blocking = ref<Record<string, Pick<RevocationRequest, 'action' | 'status'>>>({})
const rotating = ref<NetworkWireGuardDevicePeer | null>(null)
const immediate = ref(false)

const pullURL = computed(() => window.location.origin + peersExportPath(id.value))
const lastFetch = computed(() => (profile.value?.exported_at ? formatDateTime(profile.value.exported_at, locale.value) : t('network.gateway.never')))

const statusView: Record<NetworkWireGuardPeerStatus, Status> = {
  revoked: 'critical', lock_requested: 'critical', device_inactive: 'neutral', outside_audience: 'neutral', awaiting_key: 'warn', active: 'ok',
}

const columns = computed<ListColumn[]>(() => [
  { key: 'hostname', title: 'devices.hostname', sortable: true, role: 'primary' },
  { key: 'address', title: 'network.peers.address', sortable: true, role: 'meta' },
  { key: 'public_key', title: 'network.peers.fingerprint', role: 'meta', hideBelow: 'md' },
  { key: 'status', title: 'network.peers.status', role: 'status' },
  { key: 'key_updated_at', title: 'network.peers.keyUpdatedAt', sortable: true, role: 'meta' },
  ...(session.canDelete ? [{ key: 'actions', title: 'common.actions', role: 'actions' as const }] : []),
])

async function load(): Promise<void> {
  const p = await getWireGuardProfile(id.value)
  if (typeof p === 'string') loadProblem.value = p
  else profile.value = p
}

/** The page of peers; for an administrator also the requests that hold a revoked peer's Reinstate. */
async function fetchPeers(p: ListParams): Promise<Page<NetworkWireGuardDevicePeer>> {
  const page = await listWireGuardPeers(id.value)(p)
  if (session.canDelete) {
    const wanted = page.items.filter((x) => x.status === 'revoked' && x.blocking_revocation_id && !blocking.value[x.blocking_revocation_id])
    const found = await Promise.all(wanted.map((x) => deviceRevocations(x.device_id)))
    const next = { ...blocking.value }
    for (const reqs of found) for (const r of reqs) next[r.id] = { action: r.action, status: r.status }
    blocking.value = next
  }
  return page
}

function reinstateReason(peer: NetworkWireGuardDevicePeer): string {
  return peer.blocking_revocation_id ? reinstateBlockedReason(blocking.value[peer.blocking_revocation_id]) : ''
}

function fingerprint(key: string | null): string {
  return key ? key.slice(0, 12) + '…' : t('network.peers.noKey')
}

async function perform(op: Operation): Promise<void> {
  pageProblem.value = ''
  notice.value = ''
  let res
  if (op.action.verb === 'rotate-all') {
    const n = await rotateAllKeys(id.value)
    res = typeof n === 'number' ? null : n
    if (typeof n === 'number') notice.value = t('network.peers.rotatedAll', { count: n })
  } else {
    res = await runPeerAction(id.value, op.deviceID as string, op.action)
    if (!res) notice.value = t('network.peers.done.' + op.action.verb, { hostname: op.hostname })
  }
  if (res?.problem === stepUpRequired) {
    pageProblem.value = stepUpRequired
    startStepUp(stepUpAction, id.value, op)
    return
  }
  if (res) pageProblem.value = res.problem
  await Promise.all([load(), list.value?.reload()])
}

async function revoke(peer: NetworkWireGuardDevicePeer): Promise<void> {
  const answer = await confirm({
    title: t('network.peers.revoke.title', { hostname: peer.hostname }),
    message: t('network.peers.revoke.message'),
    warning: t('network.peers.interruption'),
    confirmLabel: t('network.peers.revoke.label'),
    destructive: true,
    requireTypedText: peer.hostname,
    reason: { label: t('network.peers.revoke.reason'), required: true, maxLength: 500 },
  })
  if (answer) await perform({ deviceID: peer.device_id, hostname: peer.hostname, action: { verb: 'revoke', reason: answer.reason } })
}

async function reinstate(peer: NetworkWireGuardDevicePeer): Promise<void> {
  const ok = await confirm({
    title: t('network.peers.reinstate.title', { hostname: peer.hostname }),
    message: t('network.peers.reinstate.message'),
    warning: t('network.peers.interruption'),
    confirmLabel: t('network.peers.reinstate.label'),
  })
  if (ok) await perform({ deviceID: peer.device_id, hostname: peer.hostname, action: { verb: 'reinstate' } })
}

function askRotate(peer: NetworkWireGuardDevicePeer): void {
  immediate.value = false
  rotating.value = peer
}

async function confirmRotate(): Promise<void> {
  const peer = rotating.value
  rotating.value = null
  if (peer) await perform({ deviceID: peer.device_id, hostname: peer.hostname, action: { verb: 'rotate-key', immediate: immediate.value } })
}

async function rotateAll(): Promise<void> {
  const name = profile.value?.name ?? ''
  const ok = await confirm({
    title: t('network.peers.rotateAll.title', { name }),
    message: t('network.peers.rotateAll.message'),
    warning: t('network.peers.interruption'),
    confirmLabel: t('network.peers.rotateAll.label'),
    destructive: true,
    requireTypedText: name,
  })
  if (ok) await perform({ deviceID: null, hostname: '', action: { verb: 'rotate-all' } })
}

onMounted(async () => {
  await load()
  const resumed = resumeStepUp<Operation>(stepUpAction, id.value)
  if (!resumed) return
  await router.replace(withoutStepUpParam())
  if (resumed.failed) pageProblem.value = 'step_up_failed'
  else await perform(resumed.payload)
})
</script>

<template>
  <section class="page">
    <nav
      class="pd-breadcrumb pd-type-caption"
      :aria-label="t('network.title')"
    >
      <RouterLink :to="{ name: 'network', query: { tab: 'wireguard' } }">
        {{ t('network.title') }}
      </RouterLink>
      <span aria-hidden="true">/</span>
      <span aria-current="page">{{ profile?.name ?? '' }}</span>
    </nav>
    <p
      v-if="loadProblem"
      class="form-error"
      role="alert"
    >
      {{ problemText(loadProblem) }}
    </p>
    <template v-if="profile">
      <div class="page-header">
        <h1>{{ profile.name }}</h1>
        <v-btn
          v-if="session.canDelete"
          color="error"
          variant="tonal"
          data-testid="rotate-all"
          @click="rotateAll"
        >
          {{ t('network.peers.rotateAll.label') }}
        </v-btn>
      </div>
      <v-alert
        v-if="!profile.gateway_current"
        type="warning"
        variant="tonal"
        data-testid="gateway-behind"
      >
        {{ t('network.gateway.behind', { at: lastFetch }) }}
        {{ t('network.gateway.seen') }}
      </v-alert>
      <v-alert
        v-else
        type="info"
        variant="tonal"
        data-testid="gateway-current"
      >
        {{ t('network.gateway.current', { at: lastFetch }) }}
        {{ t('network.gateway.seen') }}
      </v-alert>
      <section
        class="pd-panel"
        data-testid="gateway-export"
      >
        <h2 class="pd-type-subtitle">
          {{ t('network.gateway.title') }}
        </h2>
        <p>
          <a
            :href="peersExportPath(profile.id)"
            download
            data-testid="export-link"
          >{{ t('network.gateway.export') }}</a>
        </p>
        <p class="pd-type-caption">
          {{ t('network.gateway.pull') }}
        </p>
        <code
          class="mono"
          data-testid="pull-url"
        >{{ pullURL }}</code>
      </section>
      <p
        v-if="pageProblem"
        class="form-error"
        role="alert"
        data-testid="peer-problem"
      >
        {{ pageProblem === 'invalid_state' ? t('network.peers.invalidState') : problemText(pageProblem) }}
      </p>
      <h2 class="pd-type-subtitle">
        {{ t('network.peers.title') }}
      </h2>
      <DataList
        ref="list"
        :columns="columns"
        :fetch="fetchPeers"
        :filters="[peerStatusFilter]"
        searchable
        default-sort="address"
        item-value="device_id"
        empty-icon="laptop"
        empty-title="network.peers.empty.title"
        empty-description="network.peers.empty.description"
        data-testid="peer-list"
      >
        <template #[`item.hostname`]="{ item }: { item: NetworkWireGuardDevicePeer }">
          <RouterLink
            :to="{ name: 'device', params: { id: item.device_id } }"
            class="mono"
          >
            {{ item.hostname }}
          </RouterLink>
        </template>
        <template #[`item.address`]="{ item }: { item: NetworkWireGuardDevicePeer }">
          <span class="mono">{{ item.address }}</span>
        </template>
        <template #[`item.public_key`]="{ item }: { item: NetworkWireGuardDevicePeer }">
          <span
            class="mono"
            :title="item.public_key ?? undefined"
          >{{ fingerprint(item.public_key) }}</span>
        </template>
        <template #[`item.status`]="{ item }: { item: NetworkWireGuardDevicePeer }">
          <StatusChip
            :status="statusView[item.status]"
            :label="t('network.peers.statuses.' + item.status)"
            :title="item.admin_revoked_reason ?? undefined"
          />
          <span
            v-if="item.status === 'lock_requested'"
            class="pd-type-caption"
            data-testid="peer-lock-requested"
          >
            {{ t('network.peers.lockRequested') }}
            <RouterLink :to="{ name: 'revocations', query: { q: item.hostname } }">
              {{ t('network.peers.openRequest') }}
            </RouterLink>
          </span>
        </template>
        <template #[`item.key_updated_at`]="{ item }: { item: NetworkWireGuardDevicePeer }">
          <TimeCell
            v-if="item.key_updated_at"
            :iso="item.key_updated_at"
          />
          <span v-else>–</span>
        </template>
        <template #[`item.actions`]="{ item }: { item: NetworkWireGuardDevicePeer }">
          <div class="row-actions">
            <template v-if="item.status === 'revoked'">
              <v-btn
                :aria-label="t('network.peers.reinstate.aria', { hostname: item.hostname })"
                variant="tonal"
                size="small"
                :disabled="!!reinstateReason(item)"
                :title="reinstateReason(item) ? t(reinstateReason(item)) : undefined"
                @click="reinstate(item)"
              >
                {{ t('network.peers.reinstate.label') }}
              </v-btn>
              <span
                v-if="reinstateReason(item)"
                class="pd-type-caption"
                data-testid="reinstate-blocked"
              >{{ t(reinstateReason(item)) }}</span>
            </template>
            <template v-else>
              <RouterLink
                v-if="item.status === 'lock_requested'"
                :to="{ name: 'device', params: { id: item.device_id } }"
                data-testid="peer-device-reinstate"
              >
                {{ t('network.peers.deviceReinstate') }}
              </RouterLink>
              <v-btn
                :aria-label="t('network.peers.rotate.aria', { hostname: item.hostname })"
                variant="tonal"
                size="small"
                @click="askRotate(item)"
              >
                {{ t('network.peers.rotate.label') }}
              </v-btn>
              <v-btn
                :aria-label="t('network.peers.revoke.aria', { hostname: item.hostname })"
                color="error"
                size="small"
                @click="revoke(item)"
              >
                {{ t('network.peers.revoke.label') }}
              </v-btn>
            </template>
          </div>
        </template>
      </DataList>
    </template>
    <ConfirmDialog
      v-if="rotating"
      :model-value="true"
      :title="t('network.peers.rotate.title', { hostname: rotating.hostname })"
      :message="t('network.peers.rotate.message')"
      :warning="t('network.peers.interruption')"
      :confirm-label="t('network.peers.rotate.label')"
      @confirm="confirmRotate"
      @cancel="rotating = null"
    >
      <v-checkbox
        v-model="immediate"
        :label="t('network.peers.rotate.immediate')"
        :hint="t('network.peers.rotate.immediateHint')"
        persistent-hint
        data-testid="rotate-immediate"
      />
    </ConfirmDialog>
    <v-snackbar
      :model-value="!!notice"
      color="success"
      data-testid="peer-notice"
      @update:model-value="notice = ''"
    >
      {{ notice }}
    </v-snackbar>
  </section>
</template>
