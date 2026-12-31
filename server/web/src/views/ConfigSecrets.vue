<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import DataList from '../components/DataList.vue'
import InUseAlert from '../components/InUseAlert.vue'
import TimeCell from '../components/TimeCell.vue'
import type { ConfigSecret } from '../api/client'
import { useConfirm } from '../composables/useConfirm'
import { usePending } from '../composables/usePending'
import {
  createConfigSecret, deleteConfigSecret, listConfigSecrets, replaceConfigSecretValue, resourceNamePattern, secretValueError,
  type RequestProblem,
} from '../lib/configSecrets'
import type { ListColumn } from '../lib/listQuery'
import { useProblemText } from '../lib/problems'
import { resumeStepUp, startStepUp, stepUpRequired, withoutStepUpParam } from '../lib/stepUp'
import { useSessionStore } from '../stores/session'

/**
 * The organization's configuration secrets (plan M22 decision 43, ADR 0063): a value is entered and replaced, never
 * read. A step-up never carries the value: the dialog opens again and asks for it once more.
 */
interface PendingSave { id: string | null; name: string }
interface PendingDelete { id: string; name: string }
const saveAction = 'config-secret.save'
const deleteAction = 'config-secret.delete'

const { t } = useI18n()
const { pending, run } = usePending()
const problemText = useProblemText()
const confirm = useConfirm()
const router = useRouter()
const session = useSessionStore()
const list = ref<{ reload: () => Promise<void> } | null>(null)

const open = ref(false)
const target = ref<{ id: string; name: string } | null>(null)
const name = ref('')
const value = ref('')
const touched = ref(false)
const problem = ref<RequestProblem | null>(null)
const reenter = ref(false)
const pageProblem = ref('')
const inUse = ref<{ id: string; name: string } | null>(null)
const saved = ref('')

const columns = computed<ListColumn[]>(() => [
  { key: 'name', title: 'common.name', sortable: true, role: 'primary' },
  { key: 'version', title: 'secrets.version', role: 'meta' },
  { key: 'created_at', title: 'common.createdAt', sortable: true, role: 'meta' },
  { key: 'updated_at', title: 'secrets.replacedAt', sortable: true, role: 'meta' },
  ...(session.canDelete ? [{ key: 'actions', title: 'common.actions', role: 'actions' as const }] : []),
])

const nameError = computed(() => (touched.value && !target.value && !resourceNamePattern.test(name.value.trim()) ? [t('validation.resourceName')] : []))
const valueError = computed(() => {
  const key = secretValueError(value.value)
  return touched.value && key ? [t(key)] : []
})

function openDialog(item: { id: string; name: string } | null, again = false): void {
  pageProblem.value = ''
  inUse.value = null
  target.value = item
  name.value = item?.name ?? ''
  value.value = ''
  touched.value = false
  problem.value = null
  reenter.value = again
  open.value = true
}

async function submit(): Promise<void> {
  touched.value = true
  if (nameError.value.length || valueError.value.length) return
  const id = target.value?.id ?? null
  const res = id ? await replaceConfigSecretValue(id, value.value) : await createConfigSecret(name.value, value.value)
  value.value = ''
  if (res && 'problem' in res) {
    if (res.problem === stepUpRequired) {
      startStepUp(saveAction, 'list', { id, name: name.value.trim() } satisfies PendingSave)
      return
    }
    problem.value = res
    return
  }
  open.value = false
  saved.value = t(id ? 'secrets.replaced' : 'secrets.created', { name: name.value.trim() })
  await list.value?.reload()
}

async function remove(item: ConfigSecret): Promise<void> {
  pageProblem.value = ''
  inUse.value = null
  const confirmed = await confirm({
    title: t('secrets.deleteTitle'),
    message: t('secrets.deleteConfirm', { name: item.name }),
    confirmLabel: t('common.delete'),
    destructive: true,
    requireTypedText: item.name,
  })
  if (confirmed) await runDelete({ id: item.id, name: item.name })
}

async function runDelete(item: PendingDelete): Promise<void> {
  const res = await deleteConfigSecret(item.id)
  if (res?.problem === stepUpRequired) {
    startStepUp(deleteAction, 'list', item)
    return
  }
  if (res?.problem === 'in_use') inUse.value = item
  else pageProblem.value = res?.problem ?? ''
  await list.value?.reload()
}

onMounted(async () => {
  const save = resumeStepUp<PendingSave>(saveAction, 'list')
  const del = resumeStepUp<PendingDelete>(deleteAction, 'list')
  if (!save && !del) return
  await router.replace(withoutStepUpParam())
  if (save) {
    if (save.failed) pageProblem.value = 'step_up_failed'
    else openDialog(save.payload.id ? { id: save.payload.id, name: save.payload.name } : null, true)
    if (!save.failed && !save.payload.id) name.value = save.payload.name
  } else if (del) {
    if (del.failed) pageProblem.value = 'step_up_failed'
    else await runDelete(del.payload)
  }
})
</script>

<template>
  <section class="page">
    <div class="page-header">
      <h1>{{ t('secrets.title') }}</h1>
      <v-btn
        v-if="session.canDelete"
        color="primary"
        data-testid="create-secret"
        @click="openDialog(null)"
      >
        {{ t('secrets.create') }}
      </v-btn>
    </div>
    <p class="summary">
      {{ t('secrets.intro') }}
    </p>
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
      :filter="{ config_secret_id: inUse.id }"
      :name="inUse.name"
      :profile-message="t('secrets.inUseProfile', { name: inUse.name })"
    />
    <DataList
      ref="list"
      :columns="columns"
      :fetch="listConfigSecrets"
      searchable
      default-sort="name"
      item-value="id"
      empty-icon="key"
      empty-title="secrets.empty.title"
      empty-description="secrets.empty.description"
      data-testid="secret-list"
    >
      <template #[`item.created_at`]="{ item }: { item: ConfigSecret }">
        <TimeCell :iso="item.created_at" />
      </template>
      <template #[`item.updated_at`]="{ item }: { item: ConfigSecret }">
        <TimeCell :iso="item.updated_at" />
      </template>
      <template #[`item.actions`]="{ item }: { item: ConfigSecret }">
        <div class="row-actions">
          <v-btn
            :aria-label="t('secrets.replaceLabel', { name: item.name })"
            variant="tonal"
            size="small"
            @click="openDialog(item)"
          >
            {{ t('secrets.replace') }}
          </v-btn>
          <v-btn
            :aria-label="t('managed.deleteLabel', { name: item.name })"
            color="error"
            size="small"
            @click="remove(item)"
          >
            {{ t('common.delete') }}
          </v-btn>
        </div>
      </template>
    </DataList>

    <v-dialog
      v-model="open"
      max-width="32rem"
      :aria-label="target ? t('secrets.replaceTitle', { name: target.name }) : t('secrets.createTitle')"
    >
      <v-card :title="target ? t('secrets.replaceTitle', { name: target.name }) : t('secrets.createTitle')">
        <v-card-text>
          <form
            class="form"
            novalidate
            @submit.prevent="run(submit)"
          >
            <v-alert
              v-if="reenter"
              type="info"
              variant="tonal"
              data-testid="secret-reenter"
            >
              {{ t('secrets.reenter') }}
            </v-alert>
            <v-text-field
              id="secret-name"
              v-model="name"
              :label="t('common.name')"
              :hint="t('secrets.nameHint')"
              persistent-hint
              autocomplete="off"
              spellcheck="false"
              :disabled="target !== null"
              :error-messages="nameError"
            />
            <v-text-field
              id="secret-value"
              v-model="value"
              type="password"
              :label="t('secrets.value')"
              :hint="t('secrets.valueHint')"
              persistent-hint
              autocomplete="new-password"
              :error-messages="valueError"
            />
            <p
              v-if="problem"
              class="form-error"
              role="alert"
            >
              {{ problem.problem === 'name_taken' ? t('secrets.nameTaken') : problemText(problem.problem) }}
            </p>
            <div class="form-actions">
              <v-btn
                type="button"
                variant="tonal"
                @click="open = false"
              >
                {{ t('common.cancel') }}
              </v-btn>
              <v-btn
                type="submit"
                :loading="pending"
                :disabled="pending"
                color="primary"
              >
                {{ target ? t('secrets.replace') : t('common.create') }}
              </v-btn>
            </div>
          </form>
        </v-card-text>
      </v-card>
    </v-dialog>
    <v-snackbar
      :model-value="!!saved"
      color="success"
      data-testid="secret-saved"
      @update:model-value="saved = ''"
    >
      {{ saved }}
    </v-snackbar>
  </section>
</template>
