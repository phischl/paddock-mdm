<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import DataList from '../components/DataList.vue'
import EffectiveProfileView from '../components/EffectiveProfileView.vue'
import UserOffboardDialog from '../components/UserOffboardDialog.vue'
import StatusChip from '../components/StatusChip.vue'
import TimeCell from '../components/TimeCell.vue'
import type { Device, UserDetail, UserEffectiveProfile, UserEnrolmentLink, UserGroup, UserSoftware } from '../api/client'
import { useConfirm } from '../composables/useConfirm'
import { allDevices } from '../lib/devices'
import { formatDateTime } from '../lib/format'
import { useProblemText } from '../lib/problems'
import { listUserSoftware, softwareIntentFilter } from '../lib/software'
import { userLockStatus } from '../lib/status'
import { allUserGroups } from '../lib/userGroups'
import type { ListColumn } from '../lib/listQuery'
import { createEnrolmentLink, deleteUser, getEffectiveProfile, getUser, listOwnedDevices, setLocked, updateUser } from '../lib/users'
import { resumeStepUp, startStepUp, stepUpRequired, withoutStepUpParam } from '../lib/stepUp'
import { useSessionStore } from '../stores/session'
import { usePending } from '../composables/usePending'

const { t, locale } = useI18n()
const { pending, run } = usePending()
const route = useRoute()
const router = useRouter()
const confirm = useConfirm()
const problemText = useProblemText()
const session = useSessionStore()
const id = computed(() => String(route.params.id))

const user = ref<UserDetail | null>(null)
const problem = ref('')
const devices = ref<{ id: string; hostname: string }[]>([])
const groups = ref<UserGroup[]>([])
const deviceID = ref<string | null>(null)
const effective = ref<UserEffectiveProfile | null>(null)
const editOpen = ref(false)
const offboardOpen = ref(false)
const editName = ref('')
const editEmail = ref('')
const editProblem = ref('')
const fetchOwned = computed(() => listOwnedDevices(id.value))
const ownedColumns: ListColumn[] = [
  { key: 'hostname', title: 'devices.hostname', sortable: true },
  { key: 'last_contact_at', title: 'devices.lastContact', sortable: true },
]
const fetchSoftware = computed(() => listUserSoftware(id.value))
const softwareColumns: ListColumn[] = [
  { key: 'name', title: 'software.catalog.name', sortable: true, role: 'primary' },
  { key: 'intent', title: 'software.assignments.intent', sortable: true, role: 'status' },
  { key: 'via', title: 'users.software.via', role: 'meta' },
  { key: 'reason', title: 'software.assignments.reason', role: 'meta', hideBelow: 'md' },
]

async function load(): Promise<void> {
  const u = await getUser(id.value)
  if (typeof u === 'string') {
    problem.value = u
    return
  }
  user.value = u
}

async function loadEffective(): Promise<void> {
  const e = await getEffectiveProfile(id.value, deviceID.value)
  effective.value = typeof e === 'string' ? null : e
}

// The sign-in setup link (ADR 0053 decision 1) is shown once in its dialog and dropped when the dialog closes.
const enrolmentLinkAction = 'user-enrolment-link'
const enrolmentLink = ref<UserEnrolmentLink | null>(null)
const linkCopied = ref(false)
const linkCopyFailed = ref(false)

async function onEnrolmentLink(): Promise<void> {
  if (!user.value) return
  const confirmed = await confirm({
    title: t('users.enrolmentLink.title'), message: t('users.enrolmentLink.confirm', { username: user.value.username }),
    confirmLabel: t('users.enrolmentLink.create'),
  })
  if (!confirmed) return
  await requestEnrolmentLink(false)
}

// A request repeated after the step-up never starts another one: the problem is shown instead (lib/stepUp.ts contract).
async function requestEnrolmentLink(resumed: boolean): Promise<void> {
  problem.value = ''
  const res = await createEnrolmentLink(id.value)
  if (res === stepUpRequired && !resumed) {
    startStepUp(enrolmentLinkAction, id.value)
    return
  }
  if (typeof res === 'string') {
    problem.value = res
    return
  }
  linkCopied.value = false
  linkCopyFailed.value = false
  enrolmentLink.value = res
}

function closeEnrolmentLink(): void {
  enrolmentLink.value = null
}

async function copyEnrolmentLink(): Promise<void> {
  if (!enrolmentLink.value) return
  // The Clipboard API rejects on a non-secure origin or without permission; the link stays in the read-only field.
  try {
    await navigator.clipboard.writeText(enrolmentLink.value.link)
    linkCopied.value = true
    linkCopyFailed.value = false
  } catch {
    linkCopied.value = false
    linkCopyFailed.value = true
  }
}

onMounted(async () => {
  await load()
  const resumed = resumeStepUp<null>(enrolmentLinkAction, id.value)
  if (resumed) {
    await router.replace(withoutStepUpParam())
    if (resumed.failed) problem.value = 'step_up_failed'
    else await requestEnrolmentLink(true)
  }
  const [d, g] = await Promise.all([allDevices(), allUserGroups()])
  devices.value = d
  groups.value = g
  await loadEffective()
})
watch(deviceID, () => void loadEffective())

function subjectName(type: string, subject: string | null): string {
  if (type === 'global') return t('profiles.subjectTypes.global')
  if (type === 'user') return user.value?.username ?? subject ?? ''
  return groups.value.find((g) => g.id === subject)?.name ?? subject ?? ''
}

async function toggleLock(): Promise<void> {
  if (!user.value) return
  const u = user.value
  const lock = !u.locked
  const confirmed = await confirm(
    lock
      ? {
          title: t('users.lockTitle'), message: t('users.lockConfirm', { username: u.username }),
          confirmLabel: t('users.lock'), destructive: true, requireTypedText: u.username,
        }
      : { title: t('users.unlockTitle'), message: t('users.unlockConfirm', { username: u.username }), confirmLabel: t('users.unlock') },
  )
  if (!confirmed) return
  problem.value = (await setLocked(u.id, lock)) ?? ''
  await load()
}

// A retry repeats the confirmed lock; the user is locked for the devices already, so no second confirmation.
async function retryLock(): Promise<void> {
  if (!user.value) return
  problem.value = (await setLocked(user.value.id, true)) ?? ''
  await load()
}

async function onDelete(): Promise<void> {
  if (!user.value) return
  const u = user.value
  const confirmed = await confirm({
    title: t('users.deleteTitle'), message: t('users.deleteConfirm', { username: u.username }),
    confirmLabel: t('common.delete'), destructive: true, requireTypedText: u.username,
  })
  if (!confirmed) return
  problem.value = (await deleteUser(u.id)) ?? ''
  if (!problem.value) await router.push({ name: 'users' })
}

function openEdit(): void {
  if (!user.value) return
  editName.value = user.value.display_name
  editEmail.value = user.value.email
  editProblem.value = ''
  editOpen.value = true
}

async function saveEdit(): Promise<void> {
  editProblem.value = (await updateUser(id.value, editName.value, editEmail.value)) ?? ''
  if (!editProblem.value) {
    editOpen.value = false
    await load()
  }
}
</script>

<template>
  <section class="page">
    <p>
      <RouterLink :to="{ name: 'users' }">
        {{ t('users.back') }}
      </RouterLink>
    </p>
    <p
      v-if="problem"
      class="form-error"
      role="alert"
    >
      {{ problemText(problem) }}
    </p>
    <template v-if="user">
      <div class="page-header">
        <h1>{{ user.username }}</h1>
        <div class="row-actions">
          <v-btn
            v-if="session.canWrite && user.source === 'local'"
            variant="tonal"
            data-testid="edit-user"
            @click="openEdit"
          >
            {{ t('common.edit') }}
          </v-btn>
          <v-btn
            v-if="session.canDelete && !user.locked"
            variant="tonal"
            data-testid="enrolment-link"
            :loading="pending"
            :disabled="pending"
            @click="run(onEnrolmentLink)"
          >
            {{ t('users.enrolmentLink.create') }}
          </v-btn>
          <v-btn
            v-if="session.canDelete"
            :color="user.locked ? 'primary' : 'error'"
            data-testid="lock-user"
            :loading="pending"
            :disabled="pending"
            @click="run(toggleLock)"
          >
            {{ t(user.locked ? 'users.unlock' : 'users.lock') }}
          </v-btn>
          <v-btn
            v-if="session.canDelete"
            color="error"
            variant="tonal"
            data-testid="offboard-user"
            :disabled="pending"
            @click="offboardOpen = true"
          >
            {{ t('userOffboarding.action') }}
          </v-btn>
          <v-btn
            v-if="session.canDelete && user.source === 'local'"
            color="error"
            variant="outlined"
            data-testid="delete-user"
            :loading="pending"
            :disabled="pending"
            @click="run(onDelete)"
          >
            {{ t('common.delete') }}
          </v-btn>
        </div>
      </div>
      <v-alert
        v-if="user.locked && user.lock_incomplete"
        type="warning"
        variant="tonal"
        class="conflict"
        data-testid="lock-incomplete"
      >
        {{ t('users.lockIncomplete') }}
        <template
          v-if="session.canDelete"
          #append
        >
          <v-btn
            variant="tonal"
            data-testid="retry-lock"
            :loading="pending"
            :disabled="pending"
            @click="run(retryLock)"
          >
            {{ t('users.retryLock') }}
          </v-btn>
        </template>
      </v-alert>
      <v-alert
        v-if="!user.domain_match"
        type="warning"
        variant="tonal"
        class="conflict"
        data-testid="no-domain-detail"
      >
        {{ t('users.noDomainDetail', { username: user.username, domains: (session.me?.organization?.domains ?? []).join(', ') }) }}
      </v-alert>
      <v-alert
        v-if="user.source === 'synced'"
        type="info"
        variant="tonal"
        class="conflict"
      >
        {{ t('users.syncedHint') }}
      </v-alert>
      <p
        v-if="session.canDelete"
        class="summary"
        data-testid="enrolment-link-help"
      >
        {{ t('users.enrolmentLink.help') }}
      </p>
      <v-table class="table facts">
        <tbody>
          <tr>
            <th scope="row">
              {{ t('users.displayName') }}
            </th>
            <td>{{ user.display_name || '–' }}</td>
          </tr>
          <tr>
            <th scope="row">
              {{ t('users.email') }}
            </th>
            <td>{{ user.email || '–' }}</td>
          </tr>
          <tr>
            <th scope="row">
              {{ t('users.source') }}
            </th>
            <td>{{ t('users.sources.' + user.source) }}</td>
          </tr>
          <tr>
            <th scope="row">
              {{ t('users.lockState') }}
            </th>
            <td>
              <StatusChip
                :status="userLockStatus(user.locked).status"
                :label="t('users.notLocked')"
              >
                <span data-testid="user-lock-state">{{ user.locked && user.locked_at ? t('users.lockedSince', { at: formatDateTime(user.locked_at, locale) }) : t('users.notLocked') }}</span>
              </StatusChip>
            </td>
          </tr>
          <tr>
            <th scope="row">
              {{ t('users.groups') }}
            </th>
            <td>
              <template v-if="user.groups.length === 0">
                –
              </template>
              <RouterLink
                v-for="g in user.groups"
                :key="g.id"
                :to="{ name: 'user-group', params: { id: g.id } }"
                class="chip-link"
              >
                {{ g.name }}
              </RouterLink>
            </td>
          </tr>
        </tbody>
      </v-table>

      <h2>{{ t('users.ownedDevices.title') }}</h2>
      <DataList
        :columns="ownedColumns"
        :fetch="fetchOwned"
        searchable
        default-sort="hostname"
        item-value="id"
        data-testid="user-owned-devices"
      >
        <template #[`item.hostname`]="{ item }: { item: Device }">
          <RouterLink :to="{ name: 'device', params: { id: item.id } }">
            {{ item.hostname }}
          </RouterLink>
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
      </DataList>

      <h2>{{ t('users.software.title') }}</h2>
      <p class="summary">
        {{ t('users.software.summary') }}
      </p>
      <DataList
        query-prefix="s"
        :columns="softwareColumns"
        :fetch="fetchSoftware"
        :filters="[softwareIntentFilter]"
        searchable
        default-sort="name"
        item-value="assignment_id"
        empty-icon="package"
        empty-title="users.software.empty.title"
        empty-description="users.software.empty.description"
        data-testid="user-software"
      >
        <template #[`item.name`]="{ item }: { item: UserSoftware }">
          <RouterLink :to="{ name: 'software-catalog-entry', params: { id: item.catalog_entry_id } }">
            {{ item.name }}
          </RouterLink>
        </template>
        <template #[`item.intent`]="{ item }: { item: UserSoftware }">
          {{ t('software.intent.' + item.intent) }}
        </template>
        <template #[`item.via`]="{ item }: { item: UserSoftware }">
          <RouterLink
            v-if="item.user_group_id"
            :to="{ name: 'user-group', params: { id: item.user_group_id } }"
          >
            {{ item.user_group_name }}
          </RouterLink>
          <template v-else>
            {{ t('users.software.direct') }}
          </template>
        </template>
        <template #[`item.reason`]="{ item }: { item: UserSoftware }">
          {{ item.reason || '–' }}
        </template>
      </DataList>

      <h2>{{ t('profiles.effectiveTitle') }}</h2>
      <v-autocomplete
        v-model="deviceID"
        :items="[{ value: null, title: t('profiles.noDevice') }, ...devices.map((d) => ({ value: d.id, title: d.hostname }))]"
        :label="t('profiles.onDevice')"
        data-testid="effective-device"
      />
      <EffectiveProfileView
        v-if="effective"
        :profile="effective"
        :subject-name="subjectName"
      />
    </template>

    <UserOffboardDialog
      v-if="offboardOpen && user"
      :user-id="user.id"
      :username="user.username"
      @close="offboardOpen = false"
      @changed="load"
    />
    <v-dialog
      v-model="editOpen"
      max-width="32rem"
      :aria-label="t('users.editTitle')"
    >
      <v-card :title="t('users.editTitle')">
        <v-card-text>
          <form
            class="form"
            novalidate
            @submit.prevent="run(saveEdit)"
          >
            <v-text-field
              id="edit-user-name"
              v-model="editName"
              :label="t('users.displayName')"
              autocomplete="off"
            />
            <v-text-field
              id="edit-user-email"
              v-model="editEmail"
              :label="t('users.email')"
              type="email"
              autocomplete="off"
            />
            <p
              v-if="editProblem"
              class="form-error"
              role="alert"
            >
              {{ problemText(editProblem) }}
            </p>
            <div class="form-actions">
              <v-btn
                type="button"
                variant="tonal"
                @click="editOpen = false"
              >
                {{ t('common.cancel') }}
              </v-btn>
              <v-btn
                type="submit"
                :loading="pending"
                :disabled="pending"
                color="primary"
              >
                {{ t('common.save') }}
              </v-btn>
            </div>
          </form>
        </v-card-text>
      </v-card>
    </v-dialog>
    <v-dialog
      :model-value="enrolmentLink !== null"
      max-width="36rem"
      persistent
      :aria-label="t('users.enrolmentLink.title')"
    >
      <v-card
        v-if="enrolmentLink && user"
        :title="t('users.enrolmentLink.title')"
      >
        <v-card-text>
          <v-alert
            type="warning"
            variant="tonal"
          >
            {{ t('users.enrolmentLink.shownOnce', { username: user.username, at: formatDateTime(enrolmentLink.expires_at, locale) }) }}
          </v-alert>
          <v-text-field
            :model-value="enrolmentLink.link"
            :label="t('users.enrolmentLink.link')"
            readonly
            data-testid="enrolment-link-value"
          />
          <div class="form-actions">
            <span
              v-if="linkCopied"
              role="status"
            >{{ t('tokens.copied') }}</span>
            <span
              v-if="linkCopyFailed"
              role="alert"
            >{{ t('users.enrolmentLink.copyFailed') }}</span>
            <v-btn
              variant="tonal"
              data-testid="copy-enrolment-link"
              @click="copyEnrolmentLink"
            >
              {{ t('tokens.copy') }}
            </v-btn>
            <v-btn
              color="primary"
              data-testid="close-enrolment-link"
              @click="closeEnrolmentLink"
            >
              {{ t('tokens.done') }}
            </v-btn>
          </div>
        </v-card-text>
      </v-card>
    </v-dialog>
  </section>
</template>
