<script setup lang="ts">
// The message of the device's `network` apply status: one localized line per held profile or failed reactivation,
// with the profile's name where the portal can read it.
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { networkNames } from '../lib/network'
import { parseNetworkHealth } from '../lib/networkHealth'

const props = defineProps<{ message: string }>()
const { t } = useI18n()
const names = ref<Map<string, string>>(new Map())
const entries = computed(() => parseNetworkHealth(props.message))

onMounted(async () => {
  names.value = await networkNames().catch(() => new Map())
})
</script>

<template>
  <ul
    class="pd-network-health"
    data-testid="network-health"
  >
    <li
      v-for="(e, i) in entries"
      :key="i"
    >
      <template v-if="e.code">
        {{ t('configStatus.network.' + e.code, { profile: names.get(e.subject) ?? e.subject }) }}
      </template>
      <template v-else>
        {{ e.text }}
      </template>
    </li>
  </ul>
</template>

<style scoped>
.pd-network-health {
  margin: 0;
  padding-left: 1.2em;
}
</style>
