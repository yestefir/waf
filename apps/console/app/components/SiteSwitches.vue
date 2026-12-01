<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { TriangleAlert } from '@lucide/vue'

type ChallengeSite = { configured: boolean | null; enabled: boolean; override: boolean | null }
type MaintenanceSite = { active: boolean; enabled: boolean; managed: boolean; version: number }
type Maintenance = { enabled: boolean; version: number; sites?: Record<string, MaintenanceSite> }

const props = defineProps<{ site?: string }>()
const emit = defineEmits<{ changed: [] }>()

const challenge = ref<Record<string, ChallengeSite>>({})
const maintenance = ref<Maintenance | null>(null)
const busy = ref('')
const error = ref('')

async function call<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  try {
    return await $fetch<T>(`/api/manage/${path}`, { method: method as 'GET', body: body as Record<string, unknown> })
  } catch (reason) {
    const data = (reason as { data?: { error?: string; statusMessage?: string } }).data
    throw new Error(data?.error ?? data?.statusMessage ?? (reason as Error).message)
  }
}

async function load() {
  error.value = ''
  const [challengeState, maintenanceState] = await Promise.allSettled([
    call<{ sites: Record<string, ChallengeSite> }>('challenge/sites'),
    call<Maintenance>('maintenance'),
  ])
  if (challengeState.status === 'fulfilled') challenge.value = challengeState.value.sites ?? {}
  else error.value = `Challenge durumu alınamadı: ${challengeState.reason.message}`
  if (maintenanceState.status === 'fulfilled') maintenance.value = maintenanceState.value
}
onMounted(load)

const names = computed(() => [...new Set([...Object.keys(challenge.value), ...Object.keys(maintenance.value?.sites ?? {})])].sort())

async function act(key: string, action: () => Promise<unknown>) {
  busy.value = key
  error.value = ''
  try {
    await action()
    await load()
    emit('changed')
  } catch (reason) {
    error.value = (reason as Error).message
  } finally {
    busy.value = ''
  }
}

// override: true or false forces the switch, null goes back to the setting in the file.
const setChallenge = (site: string, enabled: boolean | null) =>
  act(`c-${site}`, () => call('challenge/sites', 'PUT', { site, enabled }))
const setMaintenance = (site: string | null, enabled: boolean) =>
  act(`m-${site ?? ''}`, () => call('maintenance', 'PUT', {
    enabled, version: (maintenance.value?.version ?? 0) + 1 + Math.max(0, ...Object.values(maintenance.value?.sites ?? {}).map((item) => item.version)),
    ...(site ? { site } : {}),
  }))

const challengeLabel = (item: ChallengeSite) =>
  item.override === null ? (item.enabled ? 'Açık (dosyadan)' : 'Kapalı (dosyadan)') : item.enabled ? 'Açık (elle)' : 'Kapalı (elle)'
</script>

<template>
  <section v-if="props.site" class="live">
    <p v-if="error" class="msg bad"><TriangleAlert :size="15" /> {{ error }}</p>
    <div class="line">
      <div><b>Doğrulama (challenge)</b><span class="sub">{{ challenge[props.site] ? challengeLabel(challenge[props.site]!) : 'Bu site için kullanılamıyor' }}</span></div>
      <span v-if="challenge[props.site]">
        <button v-if="challenge[props.site]!.override !== null" class="text-button" :disabled="busy !== ''" @click="setChallenge(props.site, null)">Dosyaya dön</button>
        <button class="toggle" :class="{ on: challenge[props.site]!.enabled }" :disabled="busy !== ''" :aria-pressed="challenge[props.site]!.enabled" @click="setChallenge(props.site, !challenge[props.site]!.enabled)"><span></span></button>
      </span>
    </div>
    <div class="line">
      <div><b>Bakım modu</b><span class="sub">{{ maintenance?.sites?.[props.site] ? (maintenance.sites[props.site]!.active ? 'Yayında: ziyaretçiler bakım sayfasını görür' : 'Kapalı') : 'Bu site için kullanılamıyor' }}</span></div>
      <button v-if="maintenance?.sites?.[props.site]" class="toggle" :class="{ on: maintenance.sites[props.site]!.enabled }" :disabled="busy !== '' || !maintenance.sites[props.site]!.managed" :aria-pressed="maintenance.sites[props.site]!.enabled" @click="setMaintenance(props.site, !maintenance.sites[props.site]!.enabled)"><span></span></button>
    </div>
  </section>
  <section v-else class="panel switches">
    <div class="panel-heading">
      <div>
        <h2>Site anahtarları</h2>
        <p class="sub">Challenge ve bakım modu yeniden başlatma gerekmeden hemen uygulanır.</p>
      </div>
    </div>
    <p v-if="error" class="msg bad"><TriangleAlert :size="15" /> {{ error }}</p>

    <div v-if="maintenance" class="global">
      <div>
        <b>Genel bakım modu</b>
        <span class="sub">Tüm siteler için geçerli.</span>
      </div>
      <button
        class="toggle" :class="{ on: maintenance.enabled }" :disabled="busy !== ''"
        :aria-pressed="maintenance.enabled" @click="setMaintenance(null, !maintenance.enabled)"
      ><span></span></button>
    </div>

    <table v-if="names.length">
      <thead><tr><th>Site</th><th>Challenge</th><th>Bakım modu</th></tr></thead>
      <tbody>
        <tr v-for="site in names" :key="site">
          <td><b>{{ site }}</b></td>
          <td>
            <template v-if="challenge[site]">
              <button
                class="toggle" :class="{ on: challenge[site].enabled }" :disabled="busy !== ''"
                :aria-pressed="challenge[site].enabled" @click="setChallenge(site, !challenge[site].enabled)"
              ><span></span></button>
              <span class="state">{{ challengeLabel(challenge[site]) }}</span>
              <button v-if="challenge[site].override !== null" class="text-button" :disabled="busy !== ''" @click="setChallenge(site, null)">Dosyaya dön</button>
            </template>
            <span v-else class="sub">—</span>
          </td>
          <td>
            <template v-if="maintenance?.sites?.[site]">
              <button
                class="toggle" :class="{ on: maintenance.sites[site].enabled }" :disabled="busy !== '' || !maintenance.sites[site].managed"
                :aria-pressed="maintenance.sites[site].enabled" @click="setMaintenance(site, !maintenance.sites[site].enabled)"
              ><span></span></button>
              <span class="state">{{ maintenance.sites[site].active ? 'Yayında' : 'Kapalı' }}</span>
            </template>
            <span v-else class="sub">—</span>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else class="sub">Gösterilecek site yok.</p>
  </section>
</template>

<style scoped>
.sub { color: var(--muted); font-size: 12px }
.live { display: grid }
.line { display: flex; justify-content: space-between; align-items: center; gap: 14px; padding: 12px 0; border-bottom: 1px solid var(--line) }
.line > div { display: grid; gap: 2px }
.switches { margin-top: 18px; padding: 20px 22px }
table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 13px }
th { text-align: left; color: var(--muted); font-weight: 500; font-size: 12px; padding: 8px 0; border-bottom: 1px solid var(--line) }
td { padding: 12px 0; border-bottom: 1px solid var(--line) }
td .state { margin: 0 10px; color: var(--muted); font-size: 12px }
.global { display: flex; justify-content: space-between; align-items: center; padding: 12px 0; border-bottom: 1px solid var(--line) }
.global div { display: grid; gap: 2px }
.toggle { position: relative; width: 38px; height: 22px; border-radius: 11px; border: 1px solid var(--line); background: var(--surface-2); vertical-align: middle; padding: 0 }
.toggle span { position: absolute; top: 2px; left: 2px; width: 16px; height: 16px; border-radius: 50%; background: var(--muted); transition: .15s }
.toggle.on { background: color-mix(in srgb, var(--green) 25%, transparent); border-color: var(--green) }
.toggle.on span { left: 18px; background: var(--green) }
.toggle:disabled { opacity: .5; cursor: not-allowed }
.msg { display: flex; gap: 8px; align-items: flex-start; padding: 10px 12px; border-radius: 6px; font-size: 12px; margin: 12px 0 }
.msg.bad { background: color-mix(in srgb, var(--red) 12%, transparent); color: var(--red); border: 1px solid color-mix(in srgb, var(--red) 30%, transparent) }
</style>
