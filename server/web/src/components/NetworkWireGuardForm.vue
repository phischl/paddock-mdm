<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { ConfigSecret, NetworkWireGuardProfileWrite } from '../api/client'
import { resourceNamePattern, secretChoiceErrors, type RequestProblem, type SecretChoice } from '../lib/configSecrets'
import { coversDefaultRoute, networkRunbook, splitList, type ProfileDraft } from '../lib/network'
import { useProblemText } from '../lib/problems'
import SecretPicker from './SecretPicker.vue'

/**
 * The form of a WireGuard profile (plan M22 decision 43, ADR 0066): device group and address pool never change after
 * creation; Connect automatically is refused while the routes cover every address; the create form says that Paddock's
 * server must stay reachable without this VPN (ADR 0066 decision 11).
 */
const props = withDefaults(
  defineProps<{
    groups: { id: string; name: string }[]
    secrets: ConfigSecret[]
    initial?: NetworkWireGuardProfileWrite | null
    existing?: boolean
    /** The name of a new secret typed before a step-up; its value is never kept, so it is asked again. */
    newSecretName?: string
    problem?: RequestProblem | null
    pending?: boolean
  }>(),
  { initial: null, existing: false, newSecretName: '', problem: null, pending: false },
)
const emit = defineEmits<{ submit: [draft: ProfileDraft<NetworkWireGuardProfileWrite>]; cancel: [] }>()
const { t } = useI18n()
const problemText = useProblemText()

const name = ref(props.initial?.name ?? '')
const groupID = ref<string | null>(props.initial?.device_group_id ?? null)
const pool = ref(props.initial?.address_pool ?? '')
const dns = ref((props.initial?.dns ?? []).join('\n'))
const autoconnect = ref(props.initial?.autoconnect ?? false)
const publicKey = ref(props.initial?.peer.public_key ?? '')
const endpoint = ref(props.initial?.peer.endpoint ?? '')
const allowedIPs = ref((props.initial?.peer.allowed_ips ?? []).join('\n'))
const keepalive = ref<number | string>(props.initial?.peer.persistent_keepalive ?? 0)
const psk = ref<SecretChoice>(
  props.newSecretName
    ? { mode: 'new', name: props.newSecretName, value: '' }
    : { mode: 'existing', id: props.initial?.peer.preshared_key_secret_id ?? null },
)
const touched = ref(false)

const defaultRoute = computed(() => coversDefaultRoute(splitList(allowedIPs.value)))
watch(defaultRoute, (covers) => {
  if (covers) autoconnect.value = false
}, { immediate: true })

const errors = computed(() => {
  const out: Record<string, string> = {}
  if (!resourceNamePattern.test(name.value.trim())) out.name = 'validation.resourceName'
  if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(pool.value.trim())) out.pool = 'network.wireguard.poolInvalid'
  if (!/^[A-Za-z0-9+/]{43}=$/.test(publicKey.value.trim())) out.publicKey = 'network.wireguard.publicKeyInvalid'
  if (!/^.+:\d{1,5}$/.test(endpoint.value.trim())) out.endpoint = 'network.wireguard.endpointInvalid'
  const ips = splitList(allowedIPs.value)
  if (ips.length < 1 || ips.length > 32) out.allowedIPs = 'network.wireguard.allowedIpsInvalid'
  if (splitList(dns.value).length > 8) out.dns = 'network.wireguard.dnsTooMany'
  const k = Number(keepalive.value)
  if (!Number.isInteger(k) || k < 0 || k > 600) out.keepalive = 'network.wireguard.keepaliveRange'
  return out
})
const pskInvalid = computed(() => Object.keys(secretChoiceErrors(psk.value, false)).length > 0)
function msg(key: string): string[] {
  return touched.value && errors.value[key] ? [t(errors.value[key])] : []
}

function submit(): void {
  touched.value = true
  if (Object.keys(errors.value).length || pskInvalid.value) return
  const body: NetworkWireGuardProfileWrite = {
    name: name.value.trim(), device_group_id: groupID.value, address_pool: pool.value.trim(), dns: splitList(dns.value),
    autoconnect: autoconnect.value && !defaultRoute.value,
    peer: {
      public_key: publicKey.value.trim(), endpoint: endpoint.value.trim(), allowed_ips: splitList(allowedIPs.value),
      persistent_keepalive: Number(keepalive.value),
    },
  }
  const draft: ProfileDraft<NetworkWireGuardProfileWrite> = { body }
  if (psk.value.mode === 'existing') {
    if (psk.value.id) body.peer.preshared_key_secret_id = psk.value.id
  } else {
    draft.newSecret = { name: psk.value.name.trim(), value: psk.value.value }
  }
  emit('submit', draft)
}
</script>

<template>
  <form
    class="form"
    novalidate
    @submit.prevent="submit"
  >
    <v-alert
      v-if="!existing"
      type="info"
      variant="tonal"
      data-testid="wireguard-topology"
    >
      {{ t('network.wireguard.topology') }}
      <a
        :href="networkRunbook"
        target="_blank"
        rel="noopener"
      >{{ t('network.wireguard.runbook') }}</a>
    </v-alert>
    <v-text-field
      id="wg-name"
      v-model="name"
      :label="t('common.name')"
      :hint="t('secrets.nameHint')"
      persistent-hint
      autocomplete="off"
      spellcheck="false"
      :error-messages="msg('name')"
    />
    <v-alert
      v-if="problem?.problem === 'name_taken'"
      type="error"
      variant="tonal"
      role="alert"
      data-testid="name-taken"
    >
      {{ t('network.wireguard.nameTaken') }}
    </v-alert>
    <v-autocomplete
      id="wg-scope"
      v-model="groupID"
      :label="t('managed.scope')"
      :items="[{ value: null, title: t('managed.allDevices') }, ...groups.map((g) => ({ value: g.id, title: g.name }))]"
      :disabled="existing"
      :hint="existing ? t('network.wireguard.fixed') : ''"
      :persistent-hint="existing"
    />
    <v-text-field
      id="wg-pool"
      v-model="pool"
      :label="t('network.wireguard.addressPool')"
      :hint="existing ? t('network.wireguard.fixed') : t('network.wireguard.addressPoolHint')"
      persistent-hint
      autocomplete="off"
      spellcheck="false"
      :disabled="existing"
      :error-messages="msg('pool')"
    />
    <v-textarea
      id="wg-dns"
      v-model="dns"
      :label="t('network.wireguard.dns')"
      :hint="t('network.wireguard.dnsHint')"
      persistent-hint
      rows="2"
      spellcheck="false"
      :error-messages="msg('dns')"
    />
    <fieldset class="pd-group-staleness">
      <legend>{{ t('network.wireguard.gateway') }}</legend>
      <v-text-field
        id="wg-public-key"
        v-model="publicKey"
        :label="t('network.wireguard.publicKey')"
        autocomplete="off"
        spellcheck="false"
        class="mono"
        :error-messages="msg('publicKey')"
      />
      <v-text-field
        id="wg-endpoint"
        v-model="endpoint"
        :label="t('network.wireguard.endpoint')"
        :hint="t('network.wireguard.endpointHint')"
        persistent-hint
        autocomplete="off"
        spellcheck="false"
        :error-messages="msg('endpoint')"
      />
      <v-textarea
        id="wg-allowed-ips"
        v-model="allowedIPs"
        :label="t('network.wireguard.allowedIps')"
        :hint="t('network.wireguard.allowedIpsHint')"
        persistent-hint
        rows="3"
        spellcheck="false"
        :error-messages="msg('allowedIPs')"
      />
      <v-text-field
        id="wg-keepalive"
        v-model="keepalive"
        type="number"
        min="0"
        max="600"
        :label="t('network.wireguard.keepalive')"
        :suffix="t('network.wireguard.seconds')"
        :hint="t('network.wireguard.keepaliveHint')"
        persistent-hint
        :error-messages="msg('keepalive')"
      />
    </fieldset>
    <v-checkbox
      id="wg-autoconnect"
      v-model="autoconnect"
      :label="t('network.autoconnect')"
      :disabled="defaultRoute"
      :hint="defaultRoute ? t('network.wireguard.autoconnectDefaultRoute') : ''"
      :persistent-hint="defaultRoute"
      data-testid="wg-autoconnect"
    />
    <SecretPicker
      v-model="psk"
      :secrets="secrets"
      id-prefix="wg-psk"
      :label="t('network.wireguard.presharedKey')"
      :show-errors="touched"
    />
    <v-alert
      v-if="problem && problem.problem !== 'name_taken'"
      type="error"
      variant="tonal"
      role="alert"
      data-testid="form-problem"
    >
      {{ problemText(problem.problem) }}
      <span v-if="problem.problem === 'invalid_request' && problem.detail"> {{ problem.detail }}</span>
    </v-alert>
    <div class="form-actions">
      <v-btn
        type="button"
        variant="tonal"
        @click="emit('cancel')"
      >
        {{ t('common.cancel') }}
      </v-btn>
      <v-btn
        type="submit"
        :loading="pending"
        :disabled="pending"
        color="primary"
      >
        {{ existing ? t('common.save') : t('common.create') }}
      </v-btn>
    </div>
  </form>
</template>
