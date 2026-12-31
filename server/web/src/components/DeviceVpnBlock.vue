<script setup lang="ts">
import { computed, inject, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import { useConfirm } from '../composables/useConfirm'
import { deviceDetailKey } from '../lib/deviceDetailPage'
import { reinstateDeviceVPN } from '../lib/network'
import { useProblemText } from '../lib/problems'
import { resumeStepUp, startStepUp, stepUpRequired, withoutStepUpParam } from '../lib/stepUp'
import { useSessionStore } from '../stores/session'

/**
 * A device whose VPN access a Lock or Destroy request blocks (plan M22 decision 98): the alert with the link to the
 * request for everyone, and for an organization administrator Reinstate VPN access, confirmed with the typed hostname
 * and a step-up.
 */
const page = inject(deviceDetailKey)
if (!page) throw new Error('DeviceVpnBlock outside the device frame')
const { device } = page
const stepUpAction = 'device-vpn-reinstate'

const { t } = useI18n()
const confirm = useConfirm()
const problemText = useProblemText()
const router = useRouter()
const session = useSessionStore()
const problem = ref('')
const notice = ref('')
const d = computed(() => device.value!)

async function perform(): Promise<void> {
  problem.value = ''
  const res = await reinstateDeviceVPN(d.value.id)
  if ('problem' in res) {
    problem.value = res.problem
    if (res.problem === stepUpRequired) startStepUp(stepUpAction, d.value.id)
    return
  }
  notice.value = t('devices.vpnBlock.done', { peers: res.peers })
  await page!.changed()
}

async function reinstate(): Promise<void> {
  const ok = await confirm({
    title: t('devices.vpnBlock.title', { hostname: d.value.hostname }),
    message: t('devices.vpnBlock.confirm'),
    warning: t('network.peers.interruption'),
    confirmLabel: t('devices.vpnBlock.action'),
    requireTypedText: d.value.hostname,
  })
  if (ok) await perform()
}

onMounted(async () => {
  const resumed = resumeStepUp(stepUpAction, d.value.id)
  if (!resumed) return
  await router.replace(withoutStepUpParam())
  if (resumed.failed) problem.value = 'step_up_failed'
  else await perform()
})
</script>

<template>
  <div>
    <v-alert
      v-if="d.vpn_blocking_revocation_id"
      type="warning"
      variant="tonal"
      data-testid="vpn-blocked"
    >
      {{ t('devices.vpnBlock.blocked') }}
      <RouterLink :to="{ name: 'revocations', query: { q: d.hostname } }">
        {{ t('network.peers.openRequest') }}
      </RouterLink>
      <div
        v-if="session.canDelete"
        class="form-actions"
      >
        <v-btn
          color="primary"
          variant="tonal"
          data-testid="vpn-reinstate"
          @click="reinstate"
        >
          {{ t('devices.vpnBlock.action') }}
        </v-btn>
      </div>
    </v-alert>
    <p
      v-if="problem"
      class="form-error"
      role="alert"
      data-testid="vpn-problem"
    >
      {{ problem === 'invalid_state' ? t('devices.vpnBlock.invalidState') : problemText(problem) }}
    </p>
    <v-snackbar
      :model-value="!!notice"
      color="success"
      data-testid="vpn-notice"
      @update:model-value="notice = ''"
    >
      {{ notice }}
    </v-snackbar>
  </div>
</template>
