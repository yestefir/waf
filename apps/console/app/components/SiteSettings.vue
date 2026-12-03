<script setup lang="ts">
import { computed, ref } from 'vue'
import { ArrowLeft, Trash2 } from '@lucide/vue'

type Site = Record<string, any>
const props = defineProps<{ site: Site; state: Record<string, any> | null; published: boolean; canDelete: boolean }>()
const emit = defineEmits<{ touch: []; back: []; remove: []; pages: [state: any]; switched: [] }>()

const methods = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']
const tabs = [
  { id: 'general', label: 'Genel' },
  { id: 'tls', label: 'SSL/TLS' },
  { id: 'protection', label: 'Koruma' },
  { id: 'pages', label: 'Sayfalar' },
  { id: 'advanced', label: 'Gelişmiş' },
] as const
const tab = ref<(typeof tabs)[number]['id']>('general')

const list = (value: unknown) => (Array.isArray(value) ? value.join(', ') : '')
const split = (text: string) => text.split(/[,\s]+/).filter(Boolean)
const lines = (value: unknown) => (Array.isArray(value) ? value.join('\n') : '')
const splitLines = (text: string) => text.split('\n').map((line) => line.trim()).filter(Boolean)
const count = (value: string) => (value.trim() === '' ? null : Number(value))
const set = (key: string, value: unknown) => { props.site[key] = value; emit('touch') }
const text = (key: string, event: Event) => set(key, (event.target as HTMLInputElement).value)
const optional = (key: string, event: Event) => set(key, (event.target as HTMLInputElement).value || null)
const number = (key: string, event: Event) => set(key, count((event.target as HTMLInputElement).value))

function toggleMethod(method: string, on: boolean) {
  const chosen = new Set<string>(props.site.allowed_methods)
  if (on) chosen.add(method)
  else chosen.delete(method)
  set('allowed_methods', methods.filter((item) => chosen.has(item)))
}

// Pages are kept per host name; a site without host names uses `_default`.
const pageHosts = computed(() => (props.site.hosts?.length ? [...props.site.hosts] : ['_default']))
</script>

<template>
  <section class="settings">
    <div class="head">
      <button class="text-button" @click="emit('back')"><ArrowLeft :size="15" /> Siteler</button>
      <h3>{{ site.name || 'Yeni site' }}</h3>
    </div>

    <div class="tabs">
      <button v-for="item in tabs" :key="item.id" :class="{ active: tab === item.id }" @click="tab = item.id">{{ item.label }}</button>
    </div>

    <div v-show="tab === 'general'" class="form">
      <label>Ad<input :value="site.name" placeholder="shop" @input="text('name', $event)" /></label>
      <label>Dinleme adresi<input :value="site.listen" placeholder="0.0.0.0:8080" @input="text('listen', $event)" /></label>
      <label class="wide">Host adları (virgülle ayırın)
        <input :value="list(site.hosts)" placeholder="shop.example.com, www.example.com" @input="set('hosts', split(($event.target as HTMLInputElement).value))" />
        <small>Boş bırakırsanız site, başka bir siteye ait olmayan tüm istekleri alır.</small>
      </label>
      <label class="wide">Upstream (uygulamanız)<input :value="site.upstream" placeholder="http://127.0.0.1:3000" @input="text('upstream', $event)" /></label>
      <label>Çalışma modu
        <select :value="site.mode ?? ''" @change="optional('mode', $event)">
          <option value="">Genel ayar</option>
          <option value="block">Engelle</option>
          <option value="monitor">Yalnızca izle</option>
        </select>
      </label>
    </div>

    <SiteTlsSettings v-if="tab === 'tls'" :site="site" @change="emit('touch')" />

    <div v-show="tab === 'protection'" class="stack">
      <div>
        <h4>Anlık anahtarlar</h4>
        <p class="sub">Taslak ve yayın beklemeden hemen uygulanır.</p>
        <p v-if="!published" class="sub">Bu site henüz yayınlanmadı; anahtarlar yayınlandıktan sonra kullanılabilir.</p>
        <SiteSwitches v-else :site="site.name" @changed="emit('switched')" />
      </div>
      <div class="form">
        <h4 class="wide">İstek kuralları <small>taslağa kaydedilir</small></h4>
        <fieldset class="wide">
          <legend>İzinli yöntemler</legend>
          <label v-for="method in methods" :key="method" class="check">
            <input type="checkbox" :checked="site.allowed_methods.includes(method)" @change="toggleMethod(method, ($event.target as HTMLInputElement).checked)" /> {{ method }}
          </label>
        </fieldset>
        <label class="wide">İzinli yollar (her satıra bir düzenli ifade, boşsa hepsi)
          <textarea rows="3" :value="lines(site.allowed_paths)" placeholder="^/api/&#10;^/status$" @input="set('allowed_paths', splitLines(($event.target as HTMLTextAreaElement).value))"></textarea>
        </label>
        <label>Eşzamanlı istek sınırı<input type="number" min="1" :value="site.max_concurrent_requests ?? ''" placeholder="genel" @input="number('max_concurrent_requests', $event)" /></label>
        <label>En çok gövde (bayt)<input type="number" min="1" :value="site.max_body_bytes ?? ''" placeholder="genel" @input="number('max_body_bytes', $event)" /></label>
        <label>En çok yükleme (bayt)<input type="number" min="1" :value="site.max_upload_bytes ?? ''" placeholder="genel" @input="number('max_upload_bytes', $event)" /></label>
      </div>
    </div>

    <div v-show="tab === 'pages'">
      <p v-if="!site.hosts?.length" class="sub">Bu sitenin host adı yok; sayfalar <code>_default</code> dizininde tutulur.</p>
      <PagesPanel :state="state as any" :hosts="pageHosts" restrict @update="emit('pages', $event)" />
    </div>

    <div v-show="tab === 'advanced'" class="form">
      <label class="wide">WebSocket upstream (isteğe bağlı)
        <input :value="site.ws_upstream ?? ''" placeholder="http://127.0.0.1:3001" @input="optional('ws_upstream', $event)" />
      </label>
      <div class="wide danger">
        <div><b>Siteyi sil</b><span class="sub">Taslağa yazılır; yayınlayınca site kaldırılır.</span></div>
        <button class="danger-button" :disabled="!canDelete" :title="canDelete ? '' : 'En az bir site gerekli'" @click="emit('remove')"><Trash2 :size="15" /> Siteyi sil</button>
      </div>
    </div>
  </section>
</template>

<style scoped>
.settings { display: grid; gap: 16px }
.head { display: flex; align-items: center; gap: 14px }
.head h3 { margin: 0; font-size: 16px }
.sub { color: var(--muted); font-size: 12px; margin: 2px 0 0 }
h4 { margin: 0 0 4px; font-size: 13px }
h4 small, label small { color: var(--muted); font-weight: 400; font-size: 11px; margin-left: 6px }
.tabs { display: flex; flex-wrap: wrap; gap: 6px; border-bottom: 1px solid var(--line); padding-bottom: 10px }
.tabs button { padding: 7px 16px; border: 1px solid transparent; border-radius: 6px; background: transparent; color: var(--muted); font-size: 13px }
.tabs button.active { background: var(--surface-2); border-color: var(--line); color: var(--blue); font-weight: 600 }
.stack { display: grid; gap: 22px }
.form { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; align-content: start }
.form label, .form fieldset { display: flex; flex-direction: column; gap: 6px; font-size: 12px; color: var(--muted); min-width: 0 }
.form .wide { grid-column: 1 / -1 }
.form input:not([type='checkbox']), .form select, .form textarea {
  border: 1px solid var(--line); background: var(--surface-2); color: var(--text);
  border-radius: 6px; padding: 9px 11px; font: 13px var(--mono); outline: none; min-width: 0;
}
.form input:focus, .form select:focus, .form textarea:focus { border-color: var(--blue) }
fieldset { border: 1px solid var(--line); border-radius: 6px; flex-direction: row !important; flex-wrap: wrap; gap: 14px !important; padding: 10px 12px }
legend { padding: 0 6px; font-size: 12px; color: var(--muted) }
.check { flex-direction: row !important; align-items: center; gap: 6px !important; color: var(--text) !important }
.danger { display: flex; justify-content: space-between; align-items: center; gap: 14px; padding: 14px; border: 1px solid color-mix(in srgb, var(--red) 30%, transparent); border-radius: 8px }
.danger > div { display: grid; gap: 2px }
@media (max-width: 800px) { .form { grid-template-columns: 1fr } }
</style>
