<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { DeviceHandover, User } from '../api/client'
import { handOverDevice, listHandovers, setHandoverChecklist } from '../lib/handovers'
import type { ListColumn } from '../lib/listQuery'
import { useProblemText } from '../lib/problems'
import { allUsers } from '../lib/users'
import ConfirmDialog from './ConfirmDialog.vue'
import DataList from './DataList.vue'
import TimeCell from './TimeCell.vue'

/**
 * The Hand-overs section of a device (plan M20 decisions 30 to 33): the Hand over action with its dialog (new owners,
 * the three switches, the notice that nothing on the device is deleted, the reason and the typed hostname) and the
 * records with the checklist of what Paddock cannot do.
 */
const props = defineProps<{ deviceId: string; hostname: string; active: boolean; canWrite: boolean }>()
const emit = defineEmits<{ changed: [] }>()
const { t } = useI18n()
const problemText = useProblemText()
const open = ref(false)
const users = ref<User[]>([])
const owners = ref<string[]>([])
const moveLogins = ref(true)
const rotateAdmin = ref(true)
const rotateVpn = ref(true)
const problem = ref('')
const list = ref<{ reload: () => Promise<void> } | null>(null)
const fetch = computed(() => listHandovers(props.deviceId))
const columns: ListColumn[] = [
  { key: 'created_at', title: 'devices.handover.when', sortable: true, role: 'primary' },
  { key: 'previous_owners', title: 'devices.handover.from', role: 'meta' },
  { key: 'new_owners', title: 'devices.handover.to', role: 'meta' },
  { key: 'checklist', title: 'devices.handover.checklist', role: 'meta' },
]

onMounted(async () => {
  if (props.canWrite) users.value = await allUsers().catch(() => [])
})

function begin(): void {
  owners.value = []
  moveLogins.value = true
  rotateAdmin.value = true
  rotateVpn.value = true
  problem.value = ''
  open.value = true
}

async function confirmed(answer: { reason: string }): Promise<void> {
  open.value = false
  problem.value =
    (await handOverDevice(props.deviceId, {
      newOwnerIDs: owners.value, reason: answer.reason, confirmHostname: props.hostname,
      moveLoginAssignments: moveLogins.value, rotateLocalAdmin: rotateAdmin.value, rotateVpnKeys: rotateVpn.value,
    })) ?? ''
  await list.value?.reload()
  if (!problem.value) emit('changed')
}

async function tick(h: DeviceHandover, key: 'boot_pin_changed' | 'previous_user_data_handled', value: boolean): Promise<void> {
  problem.value =
    (await setHandoverChecklist(props.deviceId, h.id, {
      boot_pin_changed: key === 'boot_pin_changed' ? value : h.boot_pin_changed,
      previous_user_data_handled: key === 'previous_user_data_handled' ? value : h.previous_user_data_handled,
    })) ?? ''
  await list.value?.reload()
}

function names(users: { username: string }[]): string {
  return users.map((u) => u.username).join(', ') || t('devices.handover.nobody')
}
</script>

<template>
  <section
    class="pd-panel"
    aria-labelledby="device-handovers-title"
    data-testid="device-handovers"
  >
    <header class="pd-panel-header">
      <h2
        id="device-handovers-title"
        class="pd-type-section"
      >
        {{ t('devices.handover.title') }}
      </h2>
    </header>
    <div class="pd-panel-body">
      <p class="pd-type-caption pd-muted">
        {{ t('devices.handover.notice') }}
      </p>
      <p
        v-if="problem"
        class="form-error"
        role="alert"
      >
        {{ problemText(problem) }}
      </p>
      <div
        v-if="canWrite"
        class="form-actions"
      >
        <v-btn
          color="primary"
          variant="outlined"
          :disabled="!active"
          data-testid="hand-over-device"
          @click="begin"
        >
          {{ t('devices.handover.action') }}
        </v-btn>
      </div>
      <DataList
        ref="list"
        :columns="columns"
        :fetch="fetch"
        searchable
        default-sort="-created_at"
        item-value="id"
        empty-icon="inbox"
        empty-title="devices.handover.empty.title"
        empty-description="devices.handover.empty.description"
        query-prefix="handover"
        data-testid="handover-list"
      >
        <template #[`item.created_at`]="{ item }: { item: DeviceHandover }">
          <TimeCell :iso="item.created_at" />
          <span class="pd-muted"> · {{ item.created_by_name }}</span>
        </template>
        <template #[`item.previous_owners`]="{ item }: { item: DeviceHandover }">
          {{ names(item.previous_owners) }}
        </template>
        <template #[`item.new_owners`]="{ item }: { item: DeviceHandover }">
          {{ names(item.new_owners) }}
        </template>
        <template #[`item.checklist`]="{ item }: { item: DeviceHandover }">
          <v-checkbox
            :model-value="item.boot_pin_changed"
            :label="t('devices.handover.bootPin')"
            :disabled="!canWrite"
            hide-details
            density="compact"
            data-testid="handover-boot-pin"
            @update:model-value="(v: boolean | null) => tick(item, 'boot_pin_changed', !!v)"
          />
          <v-checkbox
            :model-value="item.previous_user_data_handled"
            :label="t('devices.handover.userData')"
            :disabled="!canWrite"
            hide-details
            density="compact"
            data-testid="handover-user-data"
            @update:model-value="(v: boolean | null) => tick(item, 'previous_user_data_handled', !!v)"
          />
        </template>
      </DataList>
    </div>
    <ConfirmDialog
      :model-value="open"
      :title="t('devices.handover.dialog.title', { hostname })"
      :message="t('devices.handover.notice')"
      :confirm-label="t('devices.handover.action')"
      :require-typed-text="hostname"
      :reason="{ label: t('devices.handover.reason'), hint: t('devices.revocation.reasonHint'), required: true, maxLength: 500, minLength: 2 }"
      @confirm="confirmed"
      @cancel="open = false"
    >
      <v-autocomplete
        v-model="owners"
        :items="users.map((u) => ({ value: u.id, title: u.username }))"
        :label="t('devices.handover.newOwners')"
        multiple
        chips
        closable-chips
        class="pd-chip-field"
        data-testid="handover-new-owners"
      />
      <v-switch
        v-model="moveLogins"
        :label="t('devices.handover.moveLogins')"
        color="primary"
        hide-details
        data-testid="handover-move-logins"
      />
      <v-switch
        v-model="rotateAdmin"
        :label="t('devices.handover.rotateAdmin')"
        color="primary"
        hide-details
        data-testid="handover-rotate-admin"
      />
      <v-switch
        v-model="rotateVpn"
        :label="t('devices.handover.rotateVpn')"
        :hint="t('devices.handover.rotateVpnHint')"
        persistent-hint
        color="primary"
        data-testid="handover-rotate-vpn"
      />
    </ConfirmDialog>
  </section>
</template>
