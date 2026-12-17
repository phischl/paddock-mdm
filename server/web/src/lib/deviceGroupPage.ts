import { ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type {
  AgentUpdatePolicy, DesktopSettingsInput, DeviceGroup, DeviceGroupStaleness, DiskUnlockMode, GroupDesktopPolicy, GroupRebootPolicy,
  RebootSettingsInput,
} from '../api/client'
import { useConfirm } from '../composables/useConfirm'
import { deleteGroupDesktopPolicy, getGroupDesktopPolicy, setGroupDesktopPolicy } from './desktop'
import { createDeviceGroup, deleteDeviceGroup, updateDeviceGroup } from './deviceGroups'
import { deleteGroupRebootPolicy, getGroupRebootPolicy, setGroupRebootPolicy, useEnforceConfirm } from './reboot'

export interface DeviceGroupInput {
  name: string
  description: string
  /** The group's contact thresholds; null inherits the organization's (plan M8d decision 11). */
  staleness: DeviceGroupStaleness | null
  /** The group's agent update policy; null inherits the organization's (plan M8d decision 24). */
  agent_update_policy: AgentUpdatePolicy | null
  /** The group's disk unlock mode for new installations; null inherits the organization's (plan M8d decision 49). */
  disk_unlock_mode: DiskUnlockMode | null
  /** The group's restart policy override (plan M20 decision 22); null removes it, absent leaves it alone. */
  reboot_policy?: RebootSettingsInput | null
  /** The group's desktop policy override (plan M22 decision 44); null removes it, absent leaves it alone. */
  desktop_policy?: DesktopSettingsInput | null
}

/** Dialog state and handlers of the device group page; reload refreshes the list after a change. */
export function useDeviceGroupPage(reload: () => void) {
  const { t } = useI18n()
  const confirm = useConfirm()
  const confirmEnforce = useEnforceConfirm()
  const createOpen = ref(false)
  const createProblem = ref('')
  const editTarget = ref<DeviceGroup | null>(null)
  const editProblem = ref('')
  /** The override of the group being edited; undefined until it is loaded, null when the group has none. */
  const editReboot = ref<GroupRebootPolicy | null | undefined>(undefined)
  /** The desktop override of the group being edited; undefined until it is loaded, null when the group has none. */
  const editDesktop = ref<GroupDesktopPolicy | null | undefined>(undefined)
  const pageProblem = ref('')

  function openCreate(): void {
    createProblem.value = ''
    createOpen.value = true
  }

  async function onCreate(form: DeviceGroupInput): Promise<void> {
    createProblem.value = (await createDeviceGroup(form)) ?? ''
    if (createProblem.value) return
    createOpen.value = false
    reload()
  }

  async function openEdit(group: DeviceGroup): Promise<void> {
    editProblem.value = ''
    pageProblem.value = ''
    editReboot.value = undefined
    editDesktop.value = undefined
    editTarget.value = group
    const [policy, desktop] = await Promise.all([getGroupRebootPolicy(group.id), getGroupDesktopPolicy(group.id)])
    if (editTarget.value?.id !== group.id) return
    if (typeof policy === 'string' || typeof desktop === 'string') {
      pageProblem.value = typeof policy === 'string' ? policy : (desktop as string)
      closeEdit()
      return
    }
    editReboot.value = policy
    editDesktop.value = desktop
  }

  function closeEdit(): void {
    editTarget.value = null
    editReboot.value = undefined
    editDesktop.value = undefined
  }

  /** Saves the group, then its restart policy; switching the policy to enforce is confirmed before anything is saved. */
  async function onEdit(form: DeviceGroupInput): Promise<void> {
    const group = editTarget.value
    if (!group) return
    const policy = form.reboot_policy
    if (policy && !(await confirmEnforce(editReboot.value?.mode ?? null, policy.mode, group.id))) return
    editProblem.value = (await updateDeviceGroup(group.id, form)) ?? ''
    if (!editProblem.value && policy) editProblem.value = (await setGroupRebootPolicy(group.id, policy)) ?? ''
    if (!editProblem.value && policy === null && editReboot.value) editProblem.value = (await deleteGroupRebootPolicy(group.id)) ?? ''
    const desktop = form.desktop_policy
    if (!editProblem.value && desktop) editProblem.value = (await setGroupDesktopPolicy(group.id, desktop)) ?? ''
    if (!editProblem.value && desktop === null && editDesktop.value) editProblem.value = (await deleteGroupDesktopPolicy(group.id)) ?? ''
    if (editProblem.value) return
    closeEdit()
    reload()
  }

  /** Deletes after confirmation in the modal; a failure is shown on the page. */
  async function onDelete(group: DeviceGroup): Promise<void> {
    pageProblem.value = ''
    const confirmed = await confirm({
      title: t('deviceGroups.deleteTitle'),
      message: t('deviceGroups.deleteConfirm', { name: group.name }),
      confirmLabel: t('common.delete'),
      destructive: true,
    })
    if (!confirmed) return
    pageProblem.value = (await deleteDeviceGroup(group.id)) ?? ''
    reload()
  }

  return {
    createOpen, createProblem, editTarget, editProblem, editReboot, editDesktop, pageProblem,
    openCreate, onCreate, openEdit, closeEdit, onEdit, onDelete,
  }
}
