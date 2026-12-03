<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'

type TlsMode = 'http' | 'automatic' | 'manual'
type ManualTls = { mode: 'manual'; cert_file?: string | null; key_file?: string | null }
type Site = { name?: string; automatic_https?: boolean; tls?: ManualTls | { mode: 'http' | 'automatic' } }
type CertStatus = {
  hosts: string[]
  state: 'active' | 'pending' | 'error' | 'expired' | 'not_yet_valid'
  expires_at: number | null
  last_error: { message: string; occurred_at: number } | null
}
type Status = {
  default_mode: TlsMode
  sites: Record<string, { mode: TlsMode; pending_restart: boolean; certificates: CertStatus[] }>
}

const { site } = defineProps<{ site: Site }>()
const emit = defineEmits<{ change: [] }>()
const labels = { http: 'HTTP', automatic: 'Otomatik HTTPS', manual: 'Manuel HTTPS' }
const stateLabels = {
  active: 'Geçerli', pending: 'Sertifika bekleniyor', error: 'Sertifika alınamadı',
  expired: 'Süresi doldu', not_yet_valid: 'Henüz geçerli değil',
}
const status = ref<Status | null>(null)
const unavailable = ref(false)
const mode = computed(() => site.tls?.mode ?? (site.automatic_https ? 'automatic' : status.value?.default_mode))
const manual = computed(() => site.tls?.mode === 'manual' ? site.tls : null)
const published = computed(() => status.value?.sites[site.name ?? ''])
const formatDate = (timestamp: number) => new Date(timestamp * 1000).toLocaleString('tr-TR')
let refresh: ReturnType<typeof setInterval> | undefined

async function loadStatus() {
  try {
    status.value = await $fetch<Status>('/api/manage/config/tls')
    unavailable.value = false
  } catch {
    unavailable.value = true
  }
}

onMounted(() => { void loadStatus(); refresh = setInterval(loadStatus, 5000) })
onUnmounted(() => clearInterval(refresh))

function changeMode(value: TlsMode) {
  site.tls = { mode: value }
  delete site.automatic_https
  emit('change')
}

function changePath(field: 'cert_file' | 'key_file', event: Event) {
  const path = (event.target as HTMLInputElement).value
  site.tls = { ...manual.value, mode: 'manual', [field]: path || null }
  delete site.automatic_https
  emit('change')
}
</script>

<template>
  <div class="tls-panel">
    <label for="site-tls-mode">Ziyaretçi bağlantısı</label>
    <select id="site-tls-mode" :value="mode ?? ''" @change="changeMode(($event.target as HTMLSelectElement).value as TlsMode)">
      <option value="" disabled>TLS modu seçin</option>
      <option value="http">HTTP</option>
      <option value="automatic">Otomatik HTTPS (Let’s Encrypt)</option>
      <option value="manual">Manuel HTTPS</option>
    </select>
    <p v-if="mode === 'automatic'" class="sub">Sunucuda ACME ayarları ve DNS’i Webxtra’ya yönlendirilmiş alan adları gerekir.</p>
    <div v-if="mode === 'manual'" class="paths">
      <label>PEM sertifika zinciri
        <input :value="manual?.cert_file ?? ''" placeholder="certs/site/fullchain.pem" @input="changePath('cert_file', $event)" />
      </label>
      <label>PEM özel anahtar
        <input :value="manual?.key_file ?? ''" placeholder="certs/site/privkey.pem" @input="changePath('key_file', $event)" />
      </label>
      <p class="sub">Webxtra sunucusundaki dosya yollarını girin.<template v-if="status?.default_mode === 'manual'"> Genel TLS sertifikasını kullanmak için ikisini de boş bırakın.</template></p>
    </div>

    <section class="certificates" aria-labelledby="certificate-status-title">
      <h4 id="certificate-status-title">Yayındaki sertifika durumu</h4>
      <p v-if="unavailable" class="sub">Sertifika durumu güncellenemedi.</p>
      <template v-if="published">
        <p v-if="published.pending_restart" class="sub">{{ labels[published.mode] }} yeniden başlatınca devreye girecek.</p>
        <p v-else-if="published.mode === 'http'" class="sub">Site HTTP üzerinden yayınlanıyor.</p>
        <article v-for="cert in published.certificates" :key="cert.hosts.join(',')" class="certificate">
          <div class="summary"><b>{{ cert.hosts.join(', ') || 'Varsayılan sertifika' }}</b><span>{{ stateLabels[cert.state] }}</span></div>
          <p v-if="cert.expires_at !== null" class="sub">Son kullanma tarihi {{ formatDate(cert.expires_at) }}</p>
          <div v-if="cert.last_error" class="last-error">
            <b>{{ cert.expires_at === null ? 'Son sertifika alma hatası' : 'Son yenileme hatası' }}</b><span>{{ formatDate(cert.last_error.occurred_at) }}</span>
            <p>{{ cert.last_error.message }}</p>
          </div>
        </article>
      </template>
      <p v-else-if="status" class="sub">Sertifika durumu site yayınlandıktan sonra görünür.</p>
      <p v-else-if="!unavailable" class="sub">Sertifika durumu yükleniyor…</p>
    </section>
  </div>
</template>

<style scoped>
.tls-panel, .paths, .certificates { display: grid; gap: 10px; min-width: 0 }
.tls-panel label, .sub { color: var(--muted); font-size: 12px }
.tls-panel input, .tls-panel select { border: 1px solid var(--line); background: var(--surface-2); color: var(--text); border-radius: 6px; padding: 9px 11px; font: 13px var(--mono); min-width: 0 }
.tls-panel select { width: min(100%, 340px) }
.paths { grid-template-columns: repeat(2, minmax(0, 1fr)) }
.paths label { display: grid; gap: 6px }
.paths p { grid-column: 1 / -1 }
.sub, .certificates h4, .last-error p { margin: 0 }
.certificates { border-top: 1px solid var(--line); padding-top: 14px; margin-top: 6px }
.certificates h4 { font-size: 13px }
.certificate { display: grid; gap: 6px; padding: 12px; border: 1px solid var(--line); border-radius: 6px; font-size: 13px; overflow-wrap: anywhere }
.summary { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px }
.last-error { color: var(--red); font-size: 12px; display: flex; flex-wrap: wrap; gap: 6px 12px }
.last-error p { flex-basis: 100% }
@media (max-width: 800px) { .paths { grid-template-columns: 1fr } }
</style>
