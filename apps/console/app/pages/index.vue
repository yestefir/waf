<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import {
  Activity, ArrowUpRight, Blocks, CircleHelp,
  Clock3, Eye, EyeOff, Fingerprint, Gauge, KeyRound, LayoutDashboard,
  LockKeyhole, LogOut, Menu, Moon, RefreshCw, Search, Server, Settings2, Sun,
  ShieldAlert, ShieldCheck, SlidersHorizontal, Waves, X,
} from '@lucide/vue'
import type { Overview } from '../../server/utils/waf'

type View = 'overview' | 'traffic' | 'sites' | 'protection' | 'settings'
const view = ref<View>('overview')
const accessKey = ref('')
const secretKey = ref('')
const showSecret = ref(false)
const busy = ref(false)
const error = ref('')
const sidebarOpen = ref(false)
const darkMode = ref(false)
const lastUpdated = ref<Date | null>(null)
const { data: sessionData } = await useFetch<{ authenticated: boolean }>('/api/auth/session', {
  default: () => ({ authenticated: false }),
})
const authenticated = ref(sessionData.value?.authenticated === true)
const data = ref<Overview | null>(null)
if (authenticated.value) {
  const { data: initialData } = await useFetch<Overview>('/api/overview', { default: () => null })
  data.value = initialData.value
}
let refreshTimer: number | undefined

const nav = [
  { id: 'overview' as const, label: 'Genel Bakış', icon: LayoutDashboard },
  { id: 'traffic' as const, label: 'Trafik', icon: Activity },
  { id: 'sites' as const, label: 'Siteler', icon: Server },
  { id: 'protection' as const, label: 'Koruma', icon: ShieldCheck },
  { id: 'settings' as const, label: 'Ayarlar', icon: SlidersHorizontal },
]
const pageTitle = computed(() => nav.find((item) => item.id === view.value)?.label ?? 'Genel Bakış')
const readiness = computed(() => data.value?.readiness.ready === true)
const requestTotal = computed(() => numberAt(data.value?.stats, 'stats.total_requests', 'total_requests'))
const eventTotal = computed(() => numberAt(data.value?.stats, 'stats.total_events', 'total_events'))
const mode = computed(() => String(data.value?.stats.mode ?? '—'))
const connectionName = 'Private WAF API'

function numberAt(value: unknown, ...paths: string[]) {
  for (const path of paths) {
    const found = path.split('.').reduce<unknown>((current, part) =>
      current && typeof current === 'object' ? (current as Record<string, unknown>)[part] : undefined, value)
    if (typeof found === 'number') return new Intl.NumberFormat('tr-TR').format(found)
  }
  return '—'
}
function textValue(value: unknown, fallback = '—') {
  return typeof value === 'string' || typeof value === 'number' ? String(value) : fallback
}
function errorMessage(reason: unknown) {
  if (reason && typeof reason === 'object') {
    const data = (reason as { data?: { statusMessage?: string } }).data
    if (data?.statusMessage === 'Invalid credentials or WAF API unavailable') return 'Bilgiler doğrulanamadı veya WAF API erişilemiyor.'
    if (data?.statusMessage === 'Invalid credentials') return 'Access Key veya Secret Key geçersiz.'
    if (data?.statusMessage) return data.statusMessage
  }
  return reason instanceof Error ? reason.message : 'Bağlantı kurulamadı.'
}
async function connect() {
  error.value = ''
  busy.value = true
  try {
    await $fetch('/api/auth/login', {
      method: 'POST',
      body: { accessKey: accessKey.value, secretKey: secretKey.value },
    })
    authenticated.value = true
    secretKey.value = ''
    accessKey.value = ''
    await refresh()
    if (refreshTimer) window.clearInterval(refreshTimer)
    refreshTimer = window.setInterval(() => void refresh(), 15000)
  } catch (reason) {
    error.value = errorMessage(reason)
  } finally {
    busy.value = false
  }
}
async function refresh() {
  if (!authenticated.value || busy.value) return
  busy.value = true
  try {
    data.value = await $fetch<Overview>('/api/overview')
    lastUpdated.value = new Date()
    error.value = ''
  } catch (reason) {
    const status = reason && typeof reason === 'object' ? (reason as { statusCode?: number }).statusCode : undefined
    if (status === 401) {
      authenticated.value = false
      data.value = null
    }
    error.value = errorMessage(reason)
  } finally {
    busy.value = false
  }
}
async function disconnect() {
  if (refreshTimer) window.clearInterval(refreshTimer)
  refreshTimer = undefined
  try { await $fetch('/api/auth/logout', { method: 'POST' }) } catch { /* cookie expires at session end */ }
  authenticated.value = false
  data.value = null
  accessKey.value = ''
  secretKey.value = ''
  error.value = ''
}
function eventField(event: unknown, field: string) {
  return event && typeof event === 'object' ? (event as Record<string, unknown>)[field] : undefined
}
onMounted(() => {
  const savedTheme = localStorage.getItem('webxtra-theme') ?? localStorage.getItem('o3-theme') ?? localStorage.getItem('waf-console-theme')
  darkMode.value = savedTheme === 'dark'
  document.documentElement.classList.toggle('dark-mode', darkMode.value)
  if (authenticated.value) {
    lastUpdated.value = new Date()
    refreshTimer = window.setInterval(() => void refresh(), 15000)
  }
})
function toggleTheme() {
  darkMode.value = !darkMode.value
  localStorage.setItem('webxtra-theme', darkMode.value ? 'dark' : 'light')
  document.documentElement.classList.toggle('dark-mode', darkMode.value)
}
onBeforeUnmount(() => {
  if (refreshTimer) window.clearInterval(refreshTimer)
})
</script>

<template>
  <main v-if="!authenticated" class="login-shell">
    <section class="login-visual">
      <div class="brand brand-large"><span class="brand-mark"><img class="brand-symbol" src="/brand/webxtra-mark.svg" alt="" /></span><span>Webxtra<span class="brand-muted">/</span>WAF</span></div>
      <div class="visual-copy">
        <h1>Görünürlük.<br /><span>Kontrol.</span><br />Güven.</h1>
        <p>Altyapınızı tek bir yerden izleyin ve yönetin.</p>
      </div>
      <div class="login-art" aria-hidden="true"><div class="login-art-core"><ShieldCheck :size="38" /></div><span></span><i></i><b></b></div>
    </section>
    <section class="login-panel">
      <div class="login-top"><span class="brand brand-small"><span class="brand-mark"><img class="brand-symbol" src="/brand/webxtra-mark.svg" alt="" /></span>Webxtra<span class="brand-muted">/</span>WAF</span><button class="theme-button" :aria-label="darkMode ? 'Açık moda geç' : 'Koyu moda geç'" :title="darkMode ? 'Açık mod' : 'Koyu mod'" @click="toggleTheme"><Sun v-if="darkMode" :size="17"/><Moon v-else :size="17"/></button></div>
      <div class="login-card">
        <h2>Tekrar hoş geldin</h2>
        <p class="form-subtitle">WAF servisine bağlanmak için kimlik bilgilerini gir.</p>
        <form @submit.prevent="connect">
          <label class="field-label" for="access-key">Access Key</label>
          <div class="input-wrap"><KeyRound :size="17" /><input id="access-key" v-model="accessKey" autocomplete="username" placeholder="WAF erişim anahtarı" required /></div>
          <label class="field-label" for="secret-key">Secret Key</label>
          <div class="input-wrap"><Fingerprint :size="17" /><input id="secret-key" v-model="secretKey" :type="showSecret ? 'text' : 'password'" autocomplete="current-password" placeholder="••••••••••••••••••••••••" required /><button class="reveal-button" type="button" :aria-label="showSecret ? 'Gizle' : 'Göster'" @click="showSecret = !showSecret"> <EyeOff v-if="showSecret" :size="16" /><Eye v-else :size="16" /></button></div>
          <div v-if="error" class="form-error"><ShieldAlert :size="16" />{{ error }}</div>
          <button class="primary-button login-button" :disabled="busy" type="submit"><span>{{ busy ? 'Bağlanıyor…' : 'Güvenli bağlan' }}</span><ArrowUpRight v-if="!busy" :size="17" /><span v-else class="spinner"></span></button>
        </form>
        <div class="credential-note"><LockKeyhole :size="15" /><span>Secret Key tarayıcıda saklanmaz. SSR sunucusunda imzalanır ve şifreli, HttpOnly oturumda tutulur.</span></div>
      </div>
      <div class="login-footer"><span>Webxtra WAF</span><a href="https://github.com/yestefir/webxtra/issues"><CircleHelp :size="14" /> Yardım</a></div>
    </section>
  </main>

  <main v-else class="app-shell">
    <aside class="sidebar" :class="{ 'sidebar-open': sidebarOpen }">
      <div class="sidebar-brand"><span class="brand-mark"><img class="brand-symbol" src="/brand/webxtra-mark.svg" alt="" /></span><span>Webxtra<span class="brand-muted">/</span>WAF</span><button class="mobile-close" @click="sidebarOpen = false"><X :size="18" /></button></div>
      <nav class="side-nav">
        <button v-for="item in nav" :key="item.id" :class="{ active: view === item.id }" @click="view = item.id; sidebarOpen = false"><component :is="item.icon" :size="18" /><span>{{ item.label }}</span><span v-if="item.id === 'overview' && !readiness" class="nav-alert"></span></button>
      </nav>
      <div class="sidebar-spacer"></div>
      <div class="sidebar-bottom"><button @click="disconnect"><LogOut :size="16" /> Oturumu kapat</button></div>
    </aside>
    <div v-if="sidebarOpen" class="mobile-backdrop" @click="sidebarOpen = false"></div>
    <section class="main-area">
      <header class="topbar"><div class="topbar-left"><button class="mobile-menu" @click="sidebarOpen = true"><Menu :size="20" /></button><div class="breadcrumbs"><span>Webxtra WAF</span><span class="crumb-slash">/</span><b>{{ pageTitle }}</b></div></div><button class="theme-button" :aria-label="darkMode ? 'Açık moda geç' : 'Koyu moda geç'" :title="darkMode ? 'Açık mod' : 'Koyu mod'" @click="toggleTheme"><Sun v-if="darkMode" :size="17"/><Moon v-else :size="17"/></button></header>
      <div class="page-content">
        <div class="page-heading"><div><h1>{{ pageTitle }}</h1></div><div class="heading-actions"><span class="updated-label"><Clock3 :size="14" /> {{ lastUpdated?.toLocaleTimeString('tr-TR') ?? '—' }}</span><button class="secondary-button" :disabled="busy" @click="refresh"><RefreshCw :size="15" :class="{ spin: busy }" /> Yenile</button></div></div>
        <div v-if="error" class="connection-warning"><ShieldAlert :size="17" /><span>{{ error }}</span><button @click="refresh">Tekrar dene</button></div>
        <template v-if="view === 'overview'">
          <div class="metric-grid">
            <article class="metric-card"><div class="metric-top"><span class="metric-icon blue"><Activity :size="18" /></span><span class="metric-caption">TOPLAM İSTEK</span></div><div class="metric-value">{{ requestTotal }}</div><div class="metric-foot"><span class="neutral-trend">WAF başlangıcından beri</span></div></article>
            <article class="metric-card"><div class="metric-top"><span class="metric-icon red"><ShieldAlert :size="18" /></span><span class="metric-caption">GÜVENLİK OLAYI</span></div><div class="metric-value">{{ eventTotal }}</div><div class="metric-foot"><span class="neutral-trend">Kaydedilen toplam olay</span></div></article>
            <article class="metric-card"><div class="metric-top"><span class="metric-icon green"><ShieldCheck :size="18" /></span><span class="metric-caption">KORUMA DURUMU</span><span class="metric-menu">•••</span></div><div class="metric-value metric-word"><span class="status-indicator" :class="readiness ? 'online' : 'offline'"></span>{{ readiness ? 'Aktif' : 'Sorunlu' }}</div><div class="metric-foot"><span :class="readiness ? 'positive-trend' : 'negative-trend'">{{ readiness ? 'Hazır' : 'Kontrol et' }}</span><span>readiness kontrolü</span></div><div class="card-watermark"><ShieldCheck :size="66" /></div></article>
            <article class="metric-card"><div class="metric-top"><span class="metric-icon violet"><Gauge :size="18" /></span><span class="metric-caption">ÇALIŞMA MODU</span><span class="metric-menu">•••</span></div><div class="metric-value metric-word">{{ mode }}</div><div class="metric-foot"><span class="neutral-trend"><SlidersHorizontal :size="14" /> Yapılandırma</span><span>etkin mod</span></div><div class="mode-track"><span :class="mode.toLowerCase() === 'block' ? 'track-on' : ''"></span><span :class="mode.toLowerCase() !== 'block' ? 'track-on' : ''"></span></div><div class="mode-labels"><small>BLOCK</small><small>MONITOR</small></div></article>
          </div>
          <div class="content-grid"><section class="panel events-panel"><div class="panel-heading"><div><h2>Son güvenlik olayları</h2></div><button class="text-button" @click="view = 'traffic'">Tüm olaylar <ArrowUpRight :size="15" /></button></div><div v-if="data?.events.length" class="event-list"><div v-for="(event, index) in data.events" :key="String(eventField(event, 'id') ?? index)" class="event-row"><span class="event-icon" :class="String(eventField(event, 'severity') ?? 'medium').toLowerCase()"><ShieldAlert :size="16" /></span><div class="event-main"><b>{{ textValue(eventField(event, 'category'), 'WAF event') }}</b><span>{{ textValue(eventField(event, 'ip'), 'IP bilgisi yok') }} <i>·</i> {{ textValue(eventField(event, 'site'), 'site bilinmiyor') }}</span></div><span class="event-severity" :class="String(eventField(event, 'severity') ?? 'medium').toLowerCase()">{{ textValue(eventField(event, 'severity'), 'INFO') }}</span><span class="event-time">{{ textValue(eventField(event, 'created_at') ?? eventField(event, 'time'), '—') }}</span></div></div><div v-else class="empty-state"><div><ShieldCheck :size="22" /></div><b>Gösterilecek olay yok</b></div></section>
            <section class="panel health-panel"><div class="panel-heading"><h2>Servis sağlığı</h2></div><div class="health-score"><div class="health-ring" :class="{ degraded: !readiness }"><div><b>{{ readiness ? 'OK' : '—' }}</b></div></div><div class="health-copy"><b>{{ readiness ? 'Her şey yolunda' : 'İnceleme gerekli' }}</b></div></div><div class="health-divider"></div><div class="health-row"><span class="health-icon"><Server :size="15" /></span><span>WAF Engine</span><b :class="readiness ? 'health-ok' : 'health-bad'">{{ readiness ? 'Aktif' : 'Sorunlu' }}</b></div><div class="health-row"><span class="health-icon"><Blocks :size="15" /></span><span>Rule engine</span><b class="health-neutral">{{ textValue(data?.rules.status, 'Bağlı') }}</b></div><div class="health-row"><span class="health-icon"><Gauge :size="15" /></span><span>Rate limiter</span><b class="health-neutral">{{ data?.rateLimit.enabled === true ? 'Açık' : 'Kapalı' }}</b></div><button class="health-detail" @click="view = 'protection'">Koruma ayrıntıları <ArrowUpRight :size="14" /></button></section></div>
          <div class="bottom-grid"><section class="panel telemetry-panel"><div class="panel-heading"><div><h2>Trafik grafiği</h2></div></div><div class="telemetry-empty"><Waves :size="28"/><span>Veri yok</span></div></section><section class="panel telemetry-panel"><div class="panel-heading"><div><h2>Bağlantı</h2></div></div><div class="monitor-summary"><span class="status-indicator" :class="readiness ? '' : 'offline'"></span><div><b>{{ lastUpdated?.toLocaleString('tr-TR') ?? '—' }}</b><small>15 saniyede yenilenir</small></div></div><div class="monitor-summary"><Server :size="16"/><div><b>{{ connectionName }}</b></div></div><div class="monitor-summary"><Gauge :size="16"/><div><b>{{ mode }}</b></div></div></section></div>
        </template>
        <template v-else-if="view === 'traffic'"><section class="panel full-panel"><div class="panel-heading"><h2>Güvenlik olayları</h2><button class="secondary-button" @click="refresh"><RefreshCw :size="15" /> Yenile</button></div><div v-if="data?.events.length" class="event-list event-list-large"><div v-for="(event, index) in data.events" :key="String(eventField(event, 'id') ?? index)" class="event-row"><span class="event-icon medium"><ShieldAlert :size="16" /></span><div class="event-main"><b>{{ textValue(eventField(event, 'category'), 'WAF event') }}</b><span>{{ textValue(eventField(event, 'ip'), 'IP bilgisi yok') }} <i>·</i> {{ textValue(eventField(event, 'site'), 'site bilinmiyor') }}</span></div><span class="event-severity medium">{{ textValue(eventField(event, 'severity'), 'INFO') }}</span><span class="event-time">{{ textValue(eventField(event, 'created_at') ?? eventField(event, 'time'), '—') }}</span></div></div><div v-else class="empty-state"><div><Search :size="21" /></div><b>Olay kaydı bulunamadı</b></div></section></template>
        <template v-else-if="view === 'sites'"><SitesPanel /></template>
        <template v-else-if="view === 'protection'"><h2 class="page-section-title">Koruma servisleri</h2><div class="protection-grid"><article class="panel protection-card"><div class="protection-title"><span class="metric-icon green"><ShieldCheck :size="18" /></span><div><b>WAF Engine</b></div><span class="service-badge" :class="readiness ? 'good' : 'bad'">{{ readiness ? 'Aktif' : 'Sorunlu' }}</span></div><p>İstek ve yanıt trafiği kural motorundan geçiriliyor.</p><div class="protection-meta"><span>Çalışma modu</span><b>{{ mode }}</b></div></article><article class="panel protection-card"><div class="protection-title"><span class="metric-icon violet"><Blocks :size="18" /></span><div><b>Rule engine</b></div><span class="service-badge good">Bağlı</span></div><p>Yüklenmiş kurallar ve kategori durumu.</p><div class="protection-meta"><span>Durum</span><b>{{ textValue(data?.rules.status, '—') }}</b></div></article><article class="panel protection-card"><div class="protection-title"><span class="metric-icon orange"><Gauge :size="18" /></span><div><b>Rate limiter</b></div><span class="service-badge" :class="data?.rateLimit.enabled === true ? 'good' : 'muted'">{{ data?.rateLimit.enabled === true ? 'Açık' : 'Kapalı' }}</span></div><p>İstek hız sınırlayıcısı.</p><div class="protection-meta"><span>Backend</span><b>{{ textValue(data?.rateLimit.backend, '—') }}</b></div></article></div><SiteSwitches /></template>
        <template v-else><section class="panel settings-panel"><div class="panel-heading"><h2>WAF ayarları</h2></div><div class="settings-notice"><Settings2 :size="19"/><div><b>Site ayarları Siteler sekmesinde</b><span>Ters vekil ayarları, taslak ve yayın akışı orada. Genel WAF ayarları yapılandırma dosyasında kalır.</span></div></div><div class="settings-row"><div><b>WAF API</b><span>SSR sunucusundan özel ağ üzerinden</span></div><code>Internal</code></div><div class="settings-row"><div><b>API sürümü</b></div><code>v1</code></div><div class="settings-row"><div><b>Kimlik bilgileri</b><span>Şifreli sunucu oturumu</span></div><span class="credential-status"><LockKeyhole :size="14"/> Aktif</span></div><button class="danger-button" @click="disconnect"><LogOut :size="15"/> Oturumu kapat</button></section></template>
      </div>
    </section>
  </main>
</template>

