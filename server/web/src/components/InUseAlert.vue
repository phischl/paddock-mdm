<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { blockingDevices, type BlockingFilter } from '../lib/configSecrets'

/**
 * Why a configuration secret or a CA certificate cannot be deleted (plan M22 decisions 89 and 89a): the devices whose
 * published configuration still names it, their number with the first of them as links, and the way out; or, when no
 * device holds it, that a profile still names it.
 */
const props = defineProps<{ filter: BlockingFilter; name: string; profileMessage: string }>()
const { t } = useI18n()
const result = ref<{ total: number; devices: { id: string; hostname: string }[] } | null>(null)
const loaded = ref(false)

onMounted(async () => {
  result.value = await blockingDevices(props.filter)
  loaded.value = true
})
</script>

<template>
  <v-alert
    v-if="loaded"
    type="warning"
    variant="tonal"
    role="alert"
    data-testid="in-use"
  >
    <template v-if="result && result.total > 0">
      <p>{{ t('network.inUse.devices', { name, count: result.total }) }}</p>
      <p class="pd-chips">
        <RouterLink
          v-for="d in result.devices"
          :key="d.id"
          :to="{ name: 'device', params: { id: d.id } }"
          class="mono"
        >
          {{ d.hostname }}
        </RouterLink>
        <span v-if="result.total > result.devices.length">{{ t('network.inUse.more', { count: result.total - result.devices.length }) }}</span>
      </p>
      <p>
        <RouterLink
          :to="{ name: 'devices', query: filter }"
          data-testid="in-use-all"
        >
          {{ t('network.inUse.all', { count: result.total }) }}
        </RouterLink>
      </p>
      <p>{{ t('network.inUse.wayOut') }}</p>
    </template>
    <p v-else>
      {{ profileMessage }}
    </p>
  </v-alert>
</template>
