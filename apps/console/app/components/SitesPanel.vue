<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { History, Plus, Rocket, Save, Trash2, TriangleAlert, Undo2 } from '@lucide/vue'

type Site = Record<string, any>
type Change = { site: string; kind: 'added' | 'removed' | 'changed'; fields: string[] }
type Published = { revision: number; updated_at: number; note: string; sites: Site[] }
type State = {
  source: 'file' | 'managed'
  published: Published
  draft: null | {
    base_revision: number; updated_at: number; sites: Site[]; changes: Change[]
    page_changes: { path: string; kind: 'added' | 'removed' | 'changed' }[]
  }
  pending_restart: string[]
  pages: { enabled: boolean }
}
type Revision = { revision: number; updated_at: number; note: string; sites: number; pages: number }

const methods = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']
const state = ref<State | null>(null)
const sites = ref<Site[]>([])
const open = ref(0)
const dirty = ref(false)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const note = ref('')
const history = ref<Revision[]>([])
const showHistory = ref(false)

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
  if (open.value >= sites.value.length) open.value = 0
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

const load = () => run(async () => adopt(await call<State>('config')))
onMounted(load)

const changes = computed(() => state.value?.draft?.changes ?? [])
const pageChanges = computed(() => state.value?.draft?.page_changes ?? [])
const allHosts = computed(() => sites.value.flatMap((site) => (Array.isArray(site.hosts) ? site.hosts : [])))
const hasDraft = computed(() => state.value?.draft != null)
const when = (seconds: number) => (seconds ? new Date(seconds * 1000).toLocaleString('tr-TR') : '—')
const touch = () => { dirty.value = true }
// A page edit returns the whole state; unsaved site edits stay as they are.
function adoptPages(next: State) {
  state.value = next
  if (!dirty.value) sites.value = structuredClone(next.draft?.sites ?? next.published.sites)
}
const list = (value: unknown) => (Array.isArray(value) ? value.join(', ') : '')
const split = (text: string) => text.split(/[,\s]+/).filter(Boolean)
const lines = (value: unknown) => (Array.isArray(value) ? value.join('\n') : '')
const splitLines = (text: string) => text.split('\n').map((line) => line.trim()).filter(Boolean)
const count = (value: string) => (value.trim() === '' ? null : Number(value))

function addSite() {
  const base = sites.value[0]
  sites.value.push({
    name: '', listen: base?.listen ?? '127.0.0.1:8080', upstream: 'http://127.0.0.1:3000', mode: null,
    rules_overlay_dir: null, ws_upstream: null, ws_routes: [], hosts: [], allowed_methods: [...methods],
    nextjs_image_hosts: [], allowed_paths: [], max_upload_bytes: null, max_body_bytes: null,
    max_action_bytes: null, max_chunk_bytes: null, chunk_paths: null, max_concurrent_requests: null,
    challenge: false, identity: null,
  })
  open.value = sites.value.length - 1
  touch()
}

function removeSite(index: number) {
  sites.value.splice(index, 1)
  open.value = 0
  touch()
}

function toggleMethod(site: Site, method: string, on: boolean) {
  const set = new Set<string>(site.allowed_methods)
  if (on) set.add(method)
  else set.delete(method)
  site.allowed_methods = methods.filter((item) => set.has(item))
  touch()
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
  notice.value = next.pending_restart.length
    ? `Yayınlandı. Yeni dinleme adresleri için yeniden başlatma gerekli: ${next.pending_restart.join(', ')}`
    : `Revizyon ${next.published.revision} canlıda.`
})
const showRevisions = () => run(async () => {
  history.value = (await call<{ revisions: Revision[] }>('config/revisions')).revisions
  showHistory.value = true
})
const restore = (revision: number) => run(async () => {
  adopt(await call<State>('config/rollback', 'POST', { revision }))
  showHistory.value = false
  notice.value = `Revizyon ${revision} yeni bir revizyon olarak canlıya alındı.`
})
</script>

<template>
  <section class="panel sites-panel">
    <div class="panel-heading">
      <div>
        <h2>Siteler ve ters vekil ayarları</h2>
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

    <div v-if="showHistory" class="history">
      <div class="row-head"><b>Önceki revizyonlar</b><button class="text-button" @click="showHistory = false">Kapat</button></div>
      <p v-if="!history.length" class="sub">Henüz yayınlanmış revizyon yok.</p>
      <div v-for="item in history" :key="item.revision" class="revision">
        <span><b>#{{ item.revision }}</b> {{ item.note || 'Not yok' }}</span>
        <span class="sub">{{ item.sites }} site<template v-if="item.pages"> · {{ item.pages }} sayfa dosyası</template> · {{ when(item.updated_at) }}</span>
        <button class="secondary-button small" :disabled="busy" @click="restore(item.revision)"><Undo2 :size="14" /> Geri yükle</button>
      </div>
    </div>

    <div class="tabs">
      <button v-for="(site, index) in sites" :key="index" :class="{ active: open === index }" @click="open = index">
        {{ site.name || 'Yeni site' }}
      </button>
    </div>

    <div v-for="(site, index) in sites" v-show="open === index" :key="`form-${index}`" class="form">
      <label>Ad<input :value="site.name" @input="site.name = ($event.target as HTMLInputElement).value; touch()" placeholder="shop" /></label>
      <label>Dinleme adresi<input :value="site.listen" @input="site.listen = ($event.target as HTMLInputElement).value; touch()" placeholder="0.0.0.0:8080" /></label>
      <label class="wide">Host adları (virgülle)
        <input :value="list(site.hosts)" @input="site.hosts = split(($event.target as HTMLInputElement).value); touch()" placeholder="shop.example.com, www.example.com" />
      </label>
      <label class="wide">Upstream<input :value="site.upstream" @input="site.upstream = ($event.target as HTMLInputElement).value; touch()" placeholder="http://127.0.0.1:3000" /></label>
      <label>Mod
        <select :value="site.mode ?? ''" @change="site.mode = ($event.target as HTMLSelectElement).value || null; touch()">
          <option value="">Genel ayar</option>
          <option value="block">Engelle</option>
          <option value="monitor">Yalnızca izle</option>
        </select>
      </label>
      <label>Eşzamanlı istek sınırı
        <input type="number" min="1" :value="site.max_concurrent_requests ?? ''" @input="site.max_concurrent_requests = count(($event.target as HTMLInputElement).value); touch()" placeholder="genel" />
      </label>
      <label>En çok gövde (bayt)
        <input type="number" min="1" :value="site.max_body_bytes ?? ''" @input="site.max_body_bytes = count(($event.target as HTMLInputElement).value); touch()" placeholder="genel" />
      </label>
      <label>En çok yükleme (bayt)
        <input type="number" min="1" :value="site.max_upload_bytes ?? ''" @input="site.max_upload_bytes = count(($event.target as HTMLInputElement).value); touch()" placeholder="genel" />
      </label>
      <fieldset class="wide">
        <legend>İzinli yöntemler</legend>
        <label v-for="method in methods" :key="method" class="check">
          <input type="checkbox" :checked="site.allowed_methods.includes(method)" @change="toggleMethod(site, method, ($event.target as HTMLInputElement).checked)" /> {{ method }}
        </label>
      </fieldset>
      <label class="wide">İzinli yollar (her satıra bir düzenli ifade, boşsa hepsi)
        <textarea rows="3" :value="lines(site.allowed_paths)" @input="site.allowed_paths = splitLines(($event.target as HTMLTextAreaElement).value); touch()" placeholder="^/api/&#10;^/status$"></textarea>
      </label>
      <label class="wide">WebSocket upstream (isteğe bağlı)
        <input :value="site.ws_upstream ?? ''" @input="site.ws_upstream = ($event.target as HTMLInputElement).value || null; touch()" placeholder="http://127.0.0.1:3001" />
      </label>
      <div class="wide danger-row">
        <button class="danger-button" :disabled="sites.length < 2" :title="sites.length < 2 ? 'En az bir site gerekli' : ''" @click="removeSite(index)"><Trash2 :size="15" /> Siteyi sil</button>
      </div>
    </div>

    <PagesPanel :state="state" :hosts="allHosts" @update="adoptPages" />

    <div v-if="changes.length || pageChanges.length" class="diff">
      <b>Taslaktaki değişiklikler</b>
      <ul>
        <li v-for="change in changes" :key="`${change.site}-${change.kind}`">
          <span class="tag" :class="change.kind">{{ { added: 'eklendi', removed: 'silindi', changed: 'değişti' }[change.kind] }}</span>
          {{ change.site }}<template v-if="change.fields.length"> · {{ change.fields.join(', ') }}</template>
        </li>
        <li v-for="change in pageChanges" :key="change.path">
          <span class="tag" :class="change.kind">{{ { added: 'eklendi', removed: 'silindi', changed: 'değişti' }[change.kind] }}</span>
          sayfa · <code>{{ change.path }}</code>
        </li>
      </ul>
    </div>

    <div class="actions">
      <button class="secondary-button" :disabled="busy || !dirty" @click="saveDraft"><Save :size="15" /> Taslağı kaydet</button>
      <button class="secondary-button" :disabled="busy || !hasDraft" @click="discard"><Undo2 :size="15" /> Taslağı sil</button>
      <input v-model="note" class="note" maxlength="200" placeholder="Yayın notu (isteğe bağlı)" :disabled="!hasDraft || dirty" />
      <button class="primary-button publish" :disabled="busy || !hasDraft || dirty" @click="publish"><Rocket :size="15" /> Yayınla</button>
    </div>
    <p v-if="dirty" class="sub">Kaydedilmemiş değişiklikler var. Yayınlamadan önce taslağı kaydet.</p>
  </section>
</template>

<style scoped>
.sites-panel { padding: 20px 22px }
.sub { color: var(--muted); font-size: 12px; margin: 4px 0 0 }
.bar, .actions, .row-head, .revision { display: flex; gap: 10px; align-items: center }
.actions { flex-wrap: wrap; margin-top: 18px }
.note { flex: 1; min-width: 200px; height: 40px; padding: 0 12px }
.publish { height: 40px }
.small { height: 32px; padding: 0 10px }
.tabs { display: flex; gap: 6px; flex-wrap: wrap; margin: 14px 0 }
.tabs button { padding: 7px 14px; border: 1px solid var(--line); border-radius: 6px; background: var(--surface-2); color: var(--text); font-size: 12px }
.tabs button.active { border-color: var(--blue); color: var(--blue); font-weight: 600 }
.form { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px }
.form label, .form fieldset { display: flex; flex-direction: column; gap: 6px; font-size: 12px; color: var(--muted); min-width: 0 }
.form .wide { grid-column: 1 / -1 }
.form input:not([type='checkbox']), .form select, .form textarea, .note {
  border: 1px solid var(--line); background: var(--surface-2); color: var(--text);
  border-radius: 6px; padding: 9px 11px; font: 13px var(--mono); outline: none; min-width: 0;
}
.form input:focus, .form select:focus, .form textarea:focus, .note:focus { border-color: var(--blue) }
fieldset { border: 1px solid var(--line); border-radius: 6px; flex-direction: row !important; flex-wrap: wrap; gap: 14px !important; padding: 10px 12px }
legend { padding: 0 6px; font-size: 12px; color: var(--muted) }
.check { flex-direction: row !important; align-items: center; gap: 6px !important; color: var(--text) !important }
.msg { display: flex; gap: 8px; align-items: flex-start; padding: 10px 12px; border-radius: 6px; font-size: 12px; margin: 12px 0 0 }
.msg.bad { background: color-mix(in srgb, var(--red) 12%, transparent); color: var(--red); border: 1px solid color-mix(in srgb, var(--red) 30%, transparent) }
.msg.good { background: color-mix(in srgb, var(--green) 12%, transparent); color: var(--green); border: 1px solid color-mix(in srgb, var(--green) 30%, transparent) }
.msg.warn { background: color-mix(in srgb, #e1b87f 16%, transparent); color: #b8812f; border: 1px solid color-mix(in srgb, #e1b87f 40%, transparent) }
.history { border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; margin: 14px 0; display: grid; gap: 8px }
.row-head { justify-content: space-between }
.revision { justify-content: space-between; font-size: 13px }
.diff { margin-top: 16px; padding: 12px 14px; border: 1px dashed var(--line); border-radius: 8px; font-size: 13px }
.diff ul { margin: 8px 0 0; padding: 0; list-style: none; display: grid; gap: 6px }
.tag { font-size: 11px; padding: 2px 8px; border-radius: 10px; margin-right: 6px }
.tag.added { background: color-mix(in srgb, var(--green) 18%, transparent); color: var(--green) }
.tag.removed { background: color-mix(in srgb, var(--red) 18%, transparent); color: var(--red) }
.tag.changed { background: color-mix(in srgb, var(--blue) 18%, transparent); color: var(--blue) }
.danger-row { display: flex; justify-content: flex-end }
</style>
