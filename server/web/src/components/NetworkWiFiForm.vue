<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { ConfigSecret, NetworkCACertificate, NetworkEAP, NetworkWiFiProfileWrite } from '../api/client'
import { resourceNamePattern, secretChoiceErrors, type RequestProblem, type SecretChoice } from '../lib/configSecrets'
import type { ProfileDraft } from '../lib/network'
import { useProblemText } from '../lib/problems'
import SecretPicker from './SecretPicker.vue'

/**
 * The form of a Wi-Fi profile (plan M22 decisions 25 and 43): WPA-Personal names a configuration secret, chosen or
 * created here; WPA-Enterprise names a CA certificate, and each user enters their own identity.
 */
const props = withDefaults(
  defineProps<{
    groups: { id: string; name: string }[]
    secrets: ConfigSecret[]
    caCertificates: NetworkCACertificate[]
    initial?: NetworkWiFiProfileWrite | null
    existing?: boolean
    /** The name of a new secret typed before a step-up; its value is never kept, so it is asked again. */
    newSecretName?: string
    problem?: RequestProblem | null
    pending?: boolean
  }>(),
  { initial: null, existing: false, newSecretName: '', problem: null, pending: false },
)
const emit = defineEmits<{ submit: [draft: ProfileDraft<NetworkWiFiProfileWrite>]; cancel: [] }>()
const { t } = useI18n()
const problemText = useProblemText()

const name = ref(props.initial?.name ?? '')
const groupID = ref<string | null>(props.initial?.device_group_id ?? null)
const ssid = ref(props.initial?.ssid ?? '')
const hidden = ref(props.initial?.hidden ?? false)
const autoconnect = ref(props.initial?.autoconnect ?? true)
const security = ref<'wpa_psk' | 'wpa_eap'>(props.initial?.security ?? 'wpa_psk')
const psk = ref<SecretChoice>(
  props.newSecretName ? { mode: 'new', name: props.newSecretName, value: '' } : { mode: 'existing', id: props.initial?.psk_secret_id ?? null },
)
const eap = ref<NetworkEAP>({
  method: props.initial?.eap?.method ?? 'peap',
  ca_certificate_id: props.initial?.eap?.ca_certificate_id ?? '',
  domain_suffix_match: props.initial?.eap?.domain_suffix_match ?? '',
  anonymous_identity: props.initial?.eap?.anonymous_identity ?? '',
})
const touched = ref(false)

const securityItems = computed(() => [
  { value: 'wpa_psk', title: t('network.wifi.securities.wpa_psk') },
  { value: 'wpa_eap', title: t('network.wifi.securities.wpa_eap') },
])
const methodItems = computed(() => [
  { value: 'peap', title: 'PEAP' },
  { value: 'ttls', title: 'TTLS' },
])

const errors = computed(() => {
  const out: Record<string, string> = {}
  if (!resourceNamePattern.test(name.value.trim())) out.name = 'validation.resourceName'
  const bytes = new TextEncoder().encode(ssid.value).length
  if (bytes < 1 || bytes > 32 || /\p{Cc}/u.test(ssid.value)) out.ssid = 'network.wifi.ssidInvalid'
  if (security.value === 'wpa_eap') {
    if (!eap.value.ca_certificate_id) out.ca = 'network.wifi.caRequired'
    if (!eap.value.domain_suffix_match.trim()) out.domain = 'network.wifi.domainRequired'
  }
  return out
})
const pskInvalid = computed(() => security.value === 'wpa_psk' && Object.keys(secretChoiceErrors(psk.value, true)).length > 0)
function msg(key: string): string[] {
  return touched.value && errors.value[key] ? [t(errors.value[key])] : []
}

function submit(): void {
  touched.value = true
  if (Object.keys(errors.value).length || pskInvalid.value) return
  const body: NetworkWiFiProfileWrite = {
    name: name.value.trim(), device_group_id: groupID.value, ssid: ssid.value, hidden: hidden.value, autoconnect: autoconnect.value,
    security: security.value,
  }
  const draft: ProfileDraft<NetworkWiFiProfileWrite> = { body }
  if (security.value === 'wpa_psk') {
    if (psk.value.mode === 'existing') body.psk_secret_id = psk.value.id ?? undefined
    else draft.newSecret = { name: psk.value.name.trim(), value: psk.value.value }
  } else {
    const anonymous = eap.value.anonymous_identity?.trim()
    body.eap = {
      method: eap.value.method, ca_certificate_id: eap.value.ca_certificate_id, domain_suffix_match: eap.value.domain_suffix_match.trim(),
      ...(anonymous ? { anonymous_identity: anonymous } : {}),
    }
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
    <v-text-field
      id="wifi-name"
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
      {{ t('network.wifi.nameTaken') }}
    </v-alert>
    <v-autocomplete
      id="wifi-scope"
      v-model="groupID"
      :label="t('managed.scope')"
      :items="[{ value: null, title: t('managed.allDevices') }, ...groups.map((g) => ({ value: g.id, title: g.name }))]"
    />
    <v-text-field
      id="wifi-ssid"
      v-model="ssid"
      :label="t('network.wifi.ssid')"
      autocomplete="off"
      spellcheck="false"
      :error-messages="msg('ssid')"
    />
    <div class="form-row">
      <v-checkbox
        id="wifi-hidden"
        v-model="hidden"
        :label="t('network.wifi.hidden')"
        hide-details
      />
      <v-checkbox
        id="wifi-autoconnect"
        v-model="autoconnect"
        :label="t('network.autoconnect')"
        hide-details
      />
    </div>
    <v-select
      id="wifi-security"
      v-model="security"
      :items="securityItems"
      :label="t('network.wifi.security')"
    />
    <SecretPicker
      v-if="security === 'wpa_psk'"
      v-model="psk"
      :secrets="secrets"
      id-prefix="wifi-psk"
      :label="t('network.wifi.passphrase')"
      required
      :show-errors="touched"
    />
    <template v-else>
      <v-select
        id="wifi-eap-method"
        v-model="eap.method"
        :items="methodItems"
        :label="t('network.wifi.eapMethod')"
      />
      <v-autocomplete
        id="wifi-eap-ca"
        v-model="eap.ca_certificate_id"
        :items="caCertificates.map((c) => ({ value: c.id, title: c.name }))"
        :label="t('network.wifi.caCertificate')"
        :error-messages="msg('ca')"
      />
      <v-text-field
        id="wifi-eap-domain"
        v-model="eap.domain_suffix_match"
        :label="t('network.wifi.domainSuffix')"
        :hint="t('network.wifi.domainSuffixHint')"
        persistent-hint
        autocomplete="off"
        :error-messages="msg('domain')"
      />
      <v-text-field
        id="wifi-eap-anonymous"
        v-model="eap.anonymous_identity"
        :label="t('network.wifi.anonymousIdentity')"
        autocomplete="off"
      />
      <p class="pd-type-caption pd-muted">
        {{ t('network.wifi.eapHint') }}
      </p>
    </template>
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
