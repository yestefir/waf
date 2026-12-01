<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ChevronRight, History, Plus, Rocket, Save, TriangleAlert, Undo2 } from '@lucide/vue'

type Site = Record<string, any>
type Kind = 'added' | 'removed' | 'changed'
type Change = { site: string; kind: Kind; fields: string[] }
type Published = { revision: number; updated_at: number; note: string; sites: Site[] }
type State = {
  source: 'file' | 'managed'
  published: Published
  draft: null | {
    base_revision: number; updated_at: number; sites: Site[]; changes: Change[]
    page_changes: { path: string; kind: Kind }[]
  }
  pending_restart: string[]
  pages: { enabled: boolean }
}
type Revision = { revision: number; updated_at: number; note: string; sites: number; pages: number }
type Live = { challenge: Record<string, { enabled: boolean }>; maintenance: Record<string, { active: boolean }> }

const methods = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']
const state = ref<State | null>(null)
const sites = ref<Site[]>([])
const selected = ref<number | null>(null)
const dirty = ref(false)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const note = ref('')
const history = ref<Revision[]>([])
const showHistory = ref(false)
const showDiff = ref(false)
const live = ref<Live>({ challenge: {}, maintenance: {} })

async function call<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  try {
    return await $fetch<T>(`/api/manage/${path}`, { method: method as 'GET', body: body as Record<string, unknown> })
  } catch (reason) {
    const data = (reason as { data?: { error?: string; statusMessage?: string } }).data
    throw new Error(data?.error ?? data?.statusMessage ?? (reason as Error).message)
  }
}

function adopt(next: State) {
  state.value = next
  sites.value = structuredClone(next.draft?.sites ?? next.published.sites)
  dirty.value = false
  if (selected.value !== null && selected.value >= sites.value.length) selected.value = null
}

// A page edit returns the whole state; unsaved site edits stay as they are.
function adoptPages(next: State) {
  state.value = next
  if (!dirty.value) sites.value = structuredClone(next.draft?.sites ?? next.published.sites)
}

async function loadLive() {
  const [challenge, maintenance] = await Promise.allSettled([
    call<{ sites: Live['challenge'] }>('challenge/sites'),
    call<{ sites?: Live['maintenance'] }>('maintenance'),
  ])
  live.value = {
    challenge: challenge.status === 'fulfilled' ? (challenge.value.sites ?? {}) : {},
    maintenance: maintenance.status === 'fulfilled' ? (maintenance.value.sites ?? {}) : {},
  }
}

async function run(action: () => Promise<void>) {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await action()
  } catch (reason) {
    error.value = (reason as Error).message
  } finally {
    busy.value = false
  }
}

const load = () => run(async () => {
  adopt(await call<State>('config'))
  await loadLive()
})
onMounted(load)

const changes = computed(() => state.value?.draft?.changes ?? [])
const pageChanges = computed(() => state.value?.draft?.page_changes ?? [])
const hasDraft = computed(() => state.value?.draft != null)
const publishedNames = computed(() => new Set((state.value?.published.sites ?? []).map((site) => site.name)))
const when = (seconds: number) => (seconds ? new Date(seconds * 1000).toLocaleString('tr-TR') : '—')
const modeLabel = (mode: unknown) => ({ block: 'Engelle', monitor: 'İzle' }[String(mode)] ?? 'Genel ayar')
const kindLabel = { added: 'eklendi', removed: 'silindi', changed: 'değişti' }
const summary = computed(() => [
  changes.value.length ? `${changes.value.length} site` : '',
  pageChanges.value.length ? `${pageChanges.value.length} sayfa dosyası` : '',
].filter(Boolean).join(' · '))

function addSite() {
  const base = sites.value[0]
  sites.value.push({
    name: '', listen: base?.listen ?? '127.0.0.1:8080', upstream: 'http://127.0.0.1:3000', mode: null,
    rules_overlay_dir: null, ws_upstream: null, ws_routes: [], hosts: [], allowed_methods: [...methods],
    nextjs_image_hosts: [], allowed_paths: [], max_upload_bytes: null, max_body_bytes: null,
    max_action_bytes: null, max_chunk_bytes: null, chunk_paths: null, max_concurrent_requests: null,
    challenge: false, identity: null,
  })
  selected.value = sites.value.length - 1
  dirty.value = true
}

function removeSite(index: number) {
  sites.value.splice(index, 1)
  selected.value = null
  dirty.value = true
}

const saveDraft = () => run(async () => {
  adopt(await call<State>('config/draft', 'PUT', { sites: sites.value }))
  notice.value = 'Taslak kaydedildi. Yayınlanana kadar canlıyı etkilemez.'
})
const discard = () => run(async () => {
  adopt(await call<State>('config/draft', 'DELETE'))
  notice.value = 'Taslak silindi.'
})
const publish = () => run(async () => {
  const next = await call<State>('config/publish', 'POST', { note: note.value, base_revision: state.value?.published.revision })
  adopt(next)
  note.value = ''
  showDiff.value = false
  notice.value = next.pending_restart.length
    ? `Yayınlandı. Yeni dinleme adresleri için yeniden başlatma gerekli: ${next.pending_restart.join(', ')}`
    : `Revizyon ${next.published.revision} canlıda.`
  await loadLive()
})
const showRevisions = () => run(async () => {
  history.value = (await call<{ revisions: Revision[] }>('config/revisions')).revisions
  showHistory.value = true
})
const restore = (revision: number) => run(async () => {
  adopt(await call<State>('config/rollback', 'POST', { revision }))
  showHistory.value = false
  notice.value = `Revizyon ${revision} yeni bir revizyon olarak canlıya alındı.`
  await loadLive()
})
</script>

<template>
  <section class="panel sites-panel">
    <div class="panel-heading">
      <div>
        <h2>Siteler</h2>
        <p class="sub">
          Revizyon {{ state?.published.revision ?? '—' }}
          <template v-if="state?.source === 'file'"> · yapılandırma dosyasından</template>
          <template v-else> · {{ when(state?.published.updated_at ?? 0) }}</template>
        </p>
      </div>
      <div class="bar">
        <button class="secondary-button" :disabled="busy" @click="showRevisions"><History :size="15" /> Geçmiş</button>
        <button class="secondary-button" :disabled="busy" @click="addSite"><Plus :size="15" /> Site ekle</button>
      </div>
    </div>

    <p v-if="error" class="msg bad"><TriangleAlert :size="15" /> {{ error }}</p>
    <p v-if="notice" class="msg good">{{ notice }}</p>
    <p v-if="state?.pending_restart.length" class="msg warn">
      <TriangleAlert :size="15" /> Bu dinleme adresleri henüz hizmet vermiyor, yeniden başlatma gerekli:
      {{ state.pending_restart.join(', ') }}
    </p>

    <div v-if="dirty || hasDraft" class="draftbar">
      <div class="what">
        <b>{{ dirty ? 'Kaydedilmemiş değişiklikler' : 'Yayınlanmamış taslak' }}</b>
        <span class="sub">{{ dirty ? 'Önce taslağa kaydedin' : summary || 'Değişiklik yok' }}</span>
        <button v-if="!dirty && (changes.length || pageChanges.length)" class="text-button" @click="showDiff = !showDiff">{{ showDiff ? 'Gizle' : 'Ayrıntı' }}</button>
      </div>
      <div class="bar">
        <button v-if="dirty" class="primary-button" :disabled="busy" @click="saveDraft"><Save :size="15" /> Taslağa kaydet</button>
        <template v-else>
          <input v-model="note" class="note" maxlength="200" placeholder="Yayın notu (isteğe bağlı)" />
          <button class="secondary-button" :disabled="busy" @click="discard"><Undo2 :size="15" /> Taslağı sil</button>
          <button class="primary-button" :disabled="busy" @click="publish"><Rocket :size="15" /> Yayınla</button>
        </template>
        <button v-if="dirty" class="secondary-button" :disabled="busy" @click="load"><Undo2 :size="15" /> Vazgeç</button>
      </div>
    </div>
    <ul v-if="showDiff && !dirty" class="diff">
      <li v-for="change in changes" :key="`${change.site}-${change.kind}`">
        <span class="tag" :class="change.kind">{{ kindLabel[change.kind] }}</span>
        {{ change.site }}<template v-if="change.fields.length"> · {{ change.fields.join(', ') }}</template>
      </li>
      <li v-for="change in pageChanges" :key="change.path">
        <span class="tag" :class="change.kind">{{ kindLabel[change.kind] }}</span> sayfa · <code>{{ change.path }}</code>
      </li>
    </ul>

    <div v-if="showHistory" class="history">
      <div class="row-head"><b>Önceki revizyonlar</b><button class="text-button" @click="showHistory = false">Kapat</button></div>
      <p v-if="!history.length" class="sub">Henüz yayınlanmış revizyon yok.</p>
      <div v-for="item in history" :key="item.revision" class="revision">
        <span><b>#{{ item.revision }}</b> {{ item.note || 'Not yok' }}</span>
        <span class="sub">{{ item.sites }} site<template v-if="item.pages"> · {{ item.pages }} sayfa dosyası</template> · {{ when(item.updated_at) }}</span>
        <button class="secondary-button small" :disabled="busy" @click="restore(item.revision)"><Undo2 :size="14" /> Geri yükle</button>
      </div>
    </div>

    <SiteSettings
      v-if="selected !== null && sites[selected]"
      :site="sites[selected]!" :state="state" :published="publishedNames.has(sites[selected]!.name)" :can-delete="sites.length > 1"
      @touch="dirty = true" @back="selected = null" @remove="removeSite(selected)" @pages="adoptPages" @switched="loadLive"
    />

    <table v-else-if="sites.length" class="list">
      <thead><tr><th>Site</th><th>Host adları</th><th>Upstream</th><th>Mod</th><th>Durum</th><th></th></tr></thead>
      <tbody>
        <tr v-for="(site, index) in sites" :key="index" @click="selected = index">
          <td>
            <b>{{ site.name || 'Yeni site' }}</b>
            <span v-if="!publishedNames.has(site.name)" class="tag added">yeni</span>
          </td>
          <td class="mono">{{ site.hosts?.length ? site.hosts.join(', ') : 'tüm diğer hostlar' }}</td>
          <td class="mono">{{ site.upstream }}</td>
          <td>{{ modeLabel(site.mode) }}</td>
          <td class="badges">
            <span v-if="live.maintenance[site.name]?.active" class="badge warn">Bakımda</span>
            <span v-if="live.challenge[site.name]?.enabled" class="badge">Challenge</span>
            <span v-if="!live.maintenance[site.name]?.active && !live.challenge[site.name]?.enabled" class="sub">—</span>
          </td>
          <td class="go"><ChevronRight :size="16" /></td>
        </tr>
      </tbody>
    </table>
    <p v-else class="sub">Henüz site yok.</p>
  </section>
</template>

<style scoped>
.sites-panel { padding: 20px 22px; display: grid; gap: 14px; align-content: start }
.sub { color: var(--muted); font-size: 12px; margin: 4px 0 0 }
.bar, .row-head, .revision, .what { display: flex; gap: 10px; align-items: center }
.small { height: 32px; padding: 0 10px }
.note { flex: 1; min-width: 180px; height: 38px; padding: 0 12px; border: 1px solid var(--line); background: var(--surface-2); color: var(--text); border-radius: 6px; font: 13px var(--mono); outline: none }
.note:focus { border-color: var(--blue) }
.msg { display: flex; gap: 8px; align-items: flex-start; padding: 10px 12px; border-radius: 6px; font-size: 12px; margin: 0 }
.msg.bad { background: color-mix(in srgb, var(--red) 12%, transparent); color: var(--red); border: 1px solid color-mix(in srgb, var(--red) 30%, transparent) }
.msg.good { background: color-mix(in srgb, var(--green) 12%, transparent); color: var(--green); border: 1px solid color-mix(in srgb, var(--green) 30%, transparent) }
.msg.warn { background: color-mix(in srgb, #e1b87f 16%, transparent); color: #b8812f; border: 1px solid color-mix(in srgb, #e1b87f 40%, transparent) }
.draftbar { display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap; padding: 12px 14px; border: 1px solid color-mix(in srgb, var(--blue) 40%, transparent); background: color-mix(in srgb, var(--blue) 7%, transparent); border-radius: 8px }
.what { flex-wrap: wrap }
.diff { margin: 0; padding: 12px 14px; list-style: none; display: grid; gap: 6px; border: 1px dashed var(--line); border-radius: 8px; font-size: 13px }
.history { border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; display: grid; gap: 8px }
.row-head { justify-content: space-between }
.revision { justify-content: space-between; font-size: 13px }
.list { width: 100%; border-collapse: collapse; font-size: 13px }
.list th { text-align: left; color: var(--muted); font-weight: 500; font-size: 12px; padding: 8px 10px; border-bottom: 1px solid var(--line) }
.list td { padding: 14px 10px; border-bottom: 1px solid var(--line) }
.list tbody tr { cursor: pointer }
.list tbody tr:hover { background: var(--surface-2) }
.mono { font-family: var(--mono); font-size: 12px; color: var(--muted) }
.go { width: 28px; color: var(--muted) }
.badges { display: flex; gap: 6px; flex-wrap: wrap; align-items: center }
.badge { font-size: 11px; padding: 2px 9px; border-radius: 10px; background: color-mix(in srgb, var(--blue) 16%, transparent); color: var(--blue) }
.badge.warn { background: color-mix(in srgb, #e1b87f 22%, transparent); color: #b8812f }
.tag { font-size: 11px; padding: 2px 8px; border-radius: 10px; margin-left: 6px }
.tag.added { background: color-mix(in srgb, var(--green) 18%, transparent); color: var(--green) }
.tag.removed { background: color-mix(in srgb, var(--red) 18%, transparent); color: var(--red) }
.tag.changed { background: color-mix(in srgb, var(--blue) 18%, transparent); color: var(--blue) }
</style>
