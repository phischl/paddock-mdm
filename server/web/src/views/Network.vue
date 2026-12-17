<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import DataList from '../components/DataList.vue'
import InUseAlert from '../components/InUseAlert.vue'
import NetworkCAForm from '../components/NetworkCAForm.vue'
import NetworkWiFiForm from '../components/NetworkWiFiForm.vue'
import NetworkWireGuardForm from '../components/NetworkWireGuardForm.vue'
import TimeCell from '../components/TimeCell.vue'
import type {
  ConfigSecret, NetworkCACertificate, NetworkCACertificateWrite, NetworkWiFiProfile, NetworkWiFiProfileWrite, NetworkWireGuardProfile,
  NetworkWireGuardProfileWrite,
} from '../api/client'
import { useConfirm } from '../composables/useConfirm'
import { usePending } from '../composables/usePending'
import { allConfigSecrets, createConfigSecret, type RequestProblem } from '../lib/configSecrets'
import { allGroups, groupFilter } from '../lib/devices'
import type { ListColumn, ListParams, Page } from '../lib/listQuery'
import {
  allCACertificates, deleteNetworkItem, listCACertificates, listWiFiProfiles, listWireGuardProfiles, saveCACertificate, saveWiFiProfile,
  saveWireGuardProfile, type NetworkKind, type ProfileDraft,
} from '../lib/network'
import { useProblemText } from '../lib/problems'
import { resumeStepUp, startStepUp, stepUpRequired, withoutStepUpParam } from '../lib/stepUp'
import { useSessionStore } from '../stores/session'

/**
 * The Network page (plan M22 decision 43): CA certificates, Wi-Fi and VPN profiles in three lists. Only organization
 * administrators change them, each change with a step-up; a step-up never carries a secret's value, so the form opens
 * again with what was typed and asks for the value once more.
 */
type Body = NetworkCACertificateWrite | NetworkWiFiProfileWrite | NetworkWireGuardProfileWrite
type Item = NetworkCACertificate | NetworkWiFiProfile | NetworkWireGuardProfile
/** newSecretName: the name of an inline secret the step-up interrupted; never its value. */
interface PendingSave { kind: NetworkKind; id: string | null; body: Body; newSecretName?: string }
interface PendingDelete { kind: NetworkKind; id: string; name: string }
const saveAction = 'network.save'
const deleteAction = 'network.delete'
const kinds: NetworkKind[] = ['ca', 'wifi', 'wireguard']

const { t } = useI18n()
const { pending, run } = usePending()
const problemText = useProblemText()
const confirm = useConfirm()
const route = useRoute()
const router = useRouter()
const session = useSessionStore()
const list = ref<{ reload: () => Promise<void> } | null>(null)
const groups = ref<{ id: string; name: string }[]>([])
const secrets = ref<ConfigSecret[]>([])
const caCertificates = ref<NetworkCACertificate[]>([])

const kind = computed<NetworkKind>(() => (kinds.includes(route.query.tab as NetworkKind) ? (route.query.tab as NetworkKind) : 'ca'))
function setKind(next: unknown): void {
  void router.replace({ query: next === 'ca' ? {} : { tab: next as string } })
}

const open = ref(false)
const dialogKind = ref<NetworkKind>('ca')
const editID = ref<string | null>(null)
const initial = ref<Body | null>(null)
const problem = ref<RequestProblem | null>(null)
const reenter = ref(false)
const newSecretName = ref('')
const formKey = ref(0)
const pageProblem = ref('')
const inUse = ref<{ id: string; name: string } | null>(null)

const filters = computed(() => (kind.value === 'wireguard' ? [] : [{ ...groupFilter(groups.value), label: 'managed.scope' }]))
const actions = computed<ListColumn[]>(() => (session.canDelete ? [{ key: 'actions', title: 'common.actions', role: 'actions' }] : []))
const columns = computed<ListColumn[]>(() => {
  switch (kind.value) {
    case 'ca':
      return [
        { key: 'name', title: 'common.name', sortable: true, role: 'primary' },
        { key: 'device_group_id', title: 'managed.scope', role: 'meta' },
        { key: 'fingerprint_sha256', title: 'network.ca.fingerprint', role: 'meta', hideBelow: 'md' },
        { key: 'not_after', title: 'network.ca.notAfter', sortable: true, role: 'meta' },
        { key: 'updated_at', title: 'common.updatedAt', sortable: true, role: 'meta' },
        ...actions.value,
      ]
    case 'wifi':
      return [
        { key: 'name', title: 'common.name', sortable: true, role: 'primary' },
        { key: 'device_group_id', title: 'managed.scope', role: 'meta' },
        { key: 'ssid', title: 'network.wifi.ssid', sortable: true, role: 'meta' },
        { key: 'security', title: 'network.wifi.security', role: 'meta' },
        { key: 'updated_at', title: 'common.updatedAt', sortable: true, role: 'meta' },
        ...actions.value,
      ]
    default:
      return [
        { key: 'name', title: 'common.name', sortable: true, role: 'primary' },
        { key: 'device_group_id', title: 'managed.scope', role: 'meta' },
        { key: 'address_pool', title: 'network.wireguard.addressPool', role: 'meta' },
        { key: 'updated_at', title: 'common.updatedAt', sortable: true, role: 'meta' },
        ...actions.value,
      ]
  }
})
const fetchers: Record<NetworkKind, (p: ListParams) => Promise<Page<Item>>> = { ca: listCACertificates, wifi: listWiFiProfiles, wireguard: listWireGuardProfiles }
const fetch = computed(() => fetchers[kind.value])

function groupName(id: string | null | undefined): string {
  if (!id) return t('managed.allDevices')
  return groups.value.find((g) => g.id === id)?.name ?? id
}

/** The write body of a stored item: every field the form edits. */
function bodyOf(k: NetworkKind, item: Item): Body {
  if (k === 'ca') {
    const c = item as NetworkCACertificate
    return { name: c.name, device_group_id: c.device_group_id, pem: c.pem }
  }
  if (k === 'wifi') {
    const w = item as NetworkWiFiProfile
    return {
      name: w.name, device_group_id: w.device_group_id, ssid: w.ssid, hidden: w.hidden, autoconnect: w.autoconnect, security: w.security,
      ...(w.psk_secret_id ? { psk_secret_id: w.psk_secret_id } : {}), ...(w.eap ? { eap: w.eap } : {}),
    }
  }
  const g = item as NetworkWireGuardProfile
  return { name: g.name, device_group_id: g.device_group_id, address_pool: g.address_pool, dns: g.dns, autoconnect: g.autoconnect, peer: g.peer }
}

async function loadChoices(k: NetworkKind): Promise<void> {
  if (k === 'ca') return
  const [s, c] = await Promise.all([allConfigSecrets(), k === 'wifi' ? allCACertificates() : Promise.resolve([])])
  secrets.value = s
  caCertificates.value = c
}

async function openDialog(k: NetworkKind, id: string | null, body: Body | null, again = false, secretName = ''): Promise<void> {
  pageProblem.value = ''
  inUse.value = null
  await loadChoices(k)
  dialogKind.value = k
  editID.value = id
  initial.value = body
  problem.value = null
  reenter.value = again
  newSecretName.value = secretName
  formKey.value++
  open.value = true
}

async function save(draft: ProfileDraft<Body> | { body: Body; newSecret?: undefined }): Promise<void> {
  const k = dialogKind.value
  const id = editID.value
  const body = draft.body
  if (draft.newSecret) {
    const created = await createConfigSecret(draft.newSecret.name, draft.newSecret.value)
    if ('problem' in created) {
      if (created.problem === stepUpRequired) {
        startStepUp(saveAction, 'list', { kind: k, id, body, newSecretName: draft.newSecret.name } satisfies PendingSave)
        return
      }
      problem.value = created.problem === 'name_taken' ? { problem: 'secret_name_taken' } : created
      return
    }
    if (k === 'wifi') (body as NetworkWiFiProfileWrite).psk_secret_id = created.id
    else (body as NetworkWireGuardProfileWrite).peer.preshared_key_secret_id = created.id
    secrets.value = [...secrets.value, created]
  }
  let res: RequestProblem | null
  if (k === 'ca') res = await saveCACertificate(id, body as NetworkCACertificateWrite)
  else if (k === 'wifi') res = await saveWiFiProfile(id, body as NetworkWiFiProfileWrite)
  else res = await saveWireGuardProfile(id, body as NetworkWireGuardProfileWrite)
  if (res?.problem === stepUpRequired) {
    startStepUp(saveAction, 'list', { kind: k, id, body } satisfies PendingSave)
    return
  }
  if (res) {
    problem.value = res
    if (draft.newSecret) {
      // The secret exists now: the form names it, so a second save does not create it again.
      initial.value = body
      newSecretName.value = ''
      formKey.value++
    }
    return
  }
  open.value = false
  await list.value?.reload()
}

async function remove(k: NetworkKind, item: Item): Promise<void> {
  pageProblem.value = ''
  inUse.value = null
  const confirmed = await confirm({
    title: t(`network.${k}.deleteTitle`),
    message: t(`network.${k}.deleteConfirm`, { name: item.name }),
    confirmLabel: t('common.delete'),
    destructive: true,
    requireTypedText: item.name,
  })
  if (confirmed) await runDelete({ kind: k, id: item.id, name: item.name })
}

async function runDelete(p: PendingDelete): Promise<void> {
  const res = await deleteNetworkItem(p.kind, p.id)
  if (res?.problem === stepUpRequired) {
    startStepUp(deleteAction, 'list', p satisfies PendingDelete)
    return
  }
  if (res?.problem === 'in_use' && p.kind === 'ca') inUse.value = { id: p.id, name: p.name }
  else pageProblem.value = res?.problem ?? ''
  await list.value?.reload()
}

onMounted(async () => {
  groups.value = await allGroups()
  const saved = resumeStepUp<PendingSave>(saveAction, 'list')
  const del = resumeStepUp<PendingDelete>(deleteAction, 'list')
  if (!saved && !del) return
  await router.replace(withoutStepUpParam())
  if (saved) {
    if (saved.failed) pageProblem.value = 'step_up_failed'
    else await openDialog(saved.payload.kind, saved.payload.id, saved.payload.body, true, saved.payload.newSecretName ?? '')
  } else if (del) {
    if (del.failed) pageProblem.value = 'step_up_failed'
    else await runDelete(del.payload)
  }
})

// The dialog shows one form at a time; initial holds that form's body.
const caInitial = computed(() => initial.value as NetworkCACertificateWrite | null)
const wifiInitial = computed(() => initial.value as NetworkWiFiProfileWrite | null)
const wgInitial = computed(() => initial.value as NetworkWireGuardProfileWrite | null)
const dialogTitle = computed(() => t(`network.${dialogKind.value}.${editID.value ? 'editTitle' : 'createTitle'}`))
</script>

<template>
  <section class="page">
    <div class="page-header">
      <h1>{{ t('network.title') }}</h1>
      <v-btn
        v-if="session.canDelete"
        color="primary"
        data-testid="create-network"
        @click="openDialog(kind, null, null)"
      >
        {{ t(`network.${kind}.create`) }}
      </v-btn>
    </div>
    <p class="summary">
      {{ t('network.intro') }}
    </p>
    <v-tabs
      :model-value="kind"
      data-testid="network-tabs"
      @update:model-value="setKind"
    >
      <v-tab
        v-for="k in kinds"
        :key="k"
        :value="k"
        :data-testid="'network-tab-' + k"
      >
        {{ t(`network.tabs.${k}`) }}
      </v-tab>
    </v-tabs>
    <p
      v-if="pageProblem"
      class="form-error"
      role="alert"
    >
      {{ problemText(pageProblem) }}
    </p>
    <InUseAlert
      v-if="inUse"
      :key="inUse.id"
      :filter="{ ca_certificate_id: inUse.id }"
      :name="inUse.name"
      :profile-message="t('network.ca.inUseProfile', { name: inUse.name })"
    />
    <DataList
      ref="list"
      :key="kind"
      :columns="columns"
      :fetch="fetch"
      :filters="filters"
      searchable
      default-sort="name"
      item-value="id"
      empty-icon="globe-lock"
      :empty-title="`network.${kind}.empty.title`"
      :empty-description="`network.${kind}.empty.description`"
      data-testid="network-list"
    >
      <template #[`item.name`]="{ item }: { item: Item }">
        <RouterLink
          v-if="kind === 'wireguard'"
          :to="{ name: 'network-wireguard', params: { id: item.id } }"
        >
          {{ item.name }}
        </RouterLink>
        <span v-else>{{ item.name }}</span>
      </template>
      <template #[`item.device_group_id`]="{ item }: { item: Item }">
        {{ groupName(item.device_group_id) }}
      </template>
      <template #[`item.fingerprint_sha256`]="{ item }: { item: Item }">
        <span
          class="mono"
          :title="(item as NetworkCACertificate).fingerprint_sha256"
        >{{ (item as NetworkCACertificate).fingerprint_sha256.slice(0, 16) }}…</span>
      </template>
      <template #[`item.not_after`]="{ item }: { item: Item }">
        <TimeCell :iso="(item as NetworkCACertificate).not_after" />
      </template>
      <template #[`item.security`]="{ item }: { item: Item }">
        {{ t('network.wifi.securities.' + (item as NetworkWiFiProfile).security) }}
      </template>
      <template #[`item.address_pool`]="{ item }: { item: Item }">
        <span class="mono">{{ (item as NetworkWireGuardProfile).address_pool }}</span>
      </template>
      <template #[`item.updated_at`]="{ item }: { item: Item }">
        <TimeCell :iso="item.updated_at" />
      </template>
      <template #[`item.actions`]="{ item }: { item: Item }">
        <div class="row-actions">
          <v-btn
            :aria-label="t('managed.editLabel', { name: item.name })"
            variant="tonal"
            size="small"
            @click="openDialog(kind, item.id, bodyOf(kind, item))"
          >
            {{ t('common.edit') }}
          </v-btn>
          <v-btn
            :aria-label="t('managed.deleteLabel', { name: item.name })"
            color="error"
            size="small"
            @click="remove(kind, item)"
          >
            {{ t('common.delete') }}
          </v-btn>
        </div>
      </template>
    </DataList>

    <v-dialog
      v-model="open"
      max-width="44rem"
      :aria-label="dialogTitle"
    >
      <v-card :title="dialogTitle">
        <v-card-text>
          <v-alert
            v-if="reenter"
            type="info"
            variant="tonal"
            data-testid="network-reenter"
          >
            {{ t('network.reenter') }}
          </v-alert>
          <v-alert
            v-if="problem?.problem === 'secret_name_taken'"
            type="error"
            variant="tonal"
            role="alert"
            data-testid="secret-name-taken"
          >
            {{ t('secrets.nameTaken') }}
          </v-alert>
          <NetworkCAForm
            v-if="dialogKind === 'ca'"
            :key="'ca' + formKey"
            :groups="groups"
            :initial="caInitial"
            :existing="editID !== null"
            :problem="problem"
            :pending="pending"
            @submit="run(() => save({ body: $event }))"
            @cancel="open = false"
          />
          <NetworkWiFiForm
            v-else-if="dialogKind === 'wifi'"
            :key="'wifi' + formKey"
            :groups="groups"
            :secrets="secrets"
            :ca-certificates="caCertificates"
            :initial="wifiInitial"
            :new-secret-name="newSecretName"
            :existing="editID !== null"
            :problem="problem?.problem === 'secret_name_taken' ? null : problem"
            :pending="pending"
            @submit="run(() => save($event))"
            @cancel="open = false"
          />
          <NetworkWireGuardForm
            v-else
            :key="'wg' + formKey"
            :groups="groups"
            :secrets="secrets"
            :initial="wgInitial"
            :new-secret-name="newSecretName"
            :existing="editID !== null"
            :problem="problem?.problem === 'secret_name_taken' ? null : problem"
            :pending="pending"
            @submit="run(() => save($event))"
            @cancel="open = false"
          />
        </v-card-text>
      </v-card>
    </v-dialog>
  </section>
</template>
