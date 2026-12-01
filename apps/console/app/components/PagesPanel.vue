<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { FilePlus2, Save, Trash2, TriangleAlert, Wand2 } from '@lucide/vue'

type Change = { path: string; kind: 'added' | 'removed' | 'changed' }
type PageChange = Change
type Info = { path: string; size: number }
type PageList = { published: Info[]; draft: Info[] | null; changes: Change[] }
type PageFile = { path: string; source: 'draft' | 'published' | 'builtin'; content: string }
type State = { pages: { enabled: boolean }; draft: null | { page_changes: PageChange[] } } & Record<string, any>

const props = defineProps<{ state: State | null; hosts: string[]; restrict?: boolean }>()
const emit = defineEmits<{ update: [state: State] }>()

type Kind = 'challenge' | 'maintenance'
const kinds: { id: Kind; label: string }[] = [
  { id: 'challenge', label: 'Doğrulama (challenge)' },
  { id: 'maintenance', label: 'Bakım' },
]
const shared = ['index.html', 'theme.css', 'vars.json', 'src/styles.css', 'src/runtime.js', 'src/app.js']
const filesOf = (kind: Kind) => [...shared, kind === 'challenge' ? 'src/pow.js' : 'src/api.js']
const hints: Record<Kind, string> = {
  challenge: '{{ waf.token }}, {{ waf.difficulty }}, {{ waf.mode }} ve {{ waf.target }} zorunlu. İsteğe bağlı: waf.ray, waf.risk, site.name, site.host, site.hosts, vars.',
  maintenance: '{% if user %} ile oturum açmış kullanıcı: user.name, user.initial, user.avatar_url. Ayrıca logout_path, turnstile_site_key, site.name, site.host, vars.',
}

const host = ref('')
const kind = ref<Kind>('maintenance')
const file = ref('index.html')
const content = ref('')
const loaded = ref('')
const source = ref<PageFile['source'] | 'new'>('new')
const list = ref<PageList | null>(null)
const busy = ref(false)
const error = ref('')
const notice = ref('')

const path = computed(() => `${host.value}/${kind.value}/${file.value}`)
const hostValid = computed(() => host.value === '_default' || /^[a-z0-9_][a-z0-9._-]*$/.test(host.value))
const current = computed(() => list.value?.draft ?? list.value?.published ?? [])
const exists = (name: string) => current.value.some((item) => item.path === `${host.value}/${kind.value}/${name}`)
const changeOf = (name: string) =>
  props.state?.draft?.page_changes.find((item) => item.path === `${host.value}/${kind.value}/${name}`)?.kind
const dirty = computed(() => content.value !== loaded.value)
const suggestions = computed(() => {
  const seen = new Set<string>(['_default', ...props.hosts])
  for (const item of current.value) seen.add(item.path.split('/')[0] ?? '')
  return [...seen].filter(Boolean).sort()
})

async function call<T>(target: string, method = 'GET', body?: unknown): Promise<T> {
  try {
    return await $fetch<T>(`/api/manage/${target}`, { method: method as 'GET', body: body as Record<string, unknown> })
  } catch (reason) {
    const data = (reason as { data?: { error?: string; statusMessage?: string } }).data
    throw new Error(data?.error ?? data?.statusMessage ?? (reason as Error).message)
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

async function refreshList() {
  list.value = await call<PageList>('config/pages')
}

async function open() {
  notice.value = ''
  if (!hostValid.value || !host.value) {
    content.value = loaded.value = ''
    source.value = 'new'
    return
  }
  if (!exists(file.value)) {
    content.value = loaded.value = ''
    source.value = 'new'
    return
  }
  const page = await call<PageFile>(`config/page?path=${encodeURIComponent(path.value)}`)
  content.value = loaded.value = page.content
  source.value = page.source
}

const load = () => run(async () => {
  if (!props.state?.pages.enabled) return
  await refreshList()
  await open()
})
onMounted(load)
// Inside a site, only that site's host names are offered.
watch(() => props.hosts, (hosts) => {
  if (props.restrict && hosts.length && !hosts.includes(host.value)) host.value = hosts[0]!
}, { immediate: true })
watch(() => props.state?.pages.enabled, load)
watch(kind, () => {
  if (!filesOf(kind.value).includes(file.value)) file.value = 'index.html'
})
watch([host, kind, file], () => void run(open))

const save = () => run(async () => {
  const next = await call<State>('config/page', 'PUT', { path: path.value, content: content.value })
  emit('update', next)
  await refreshList()
  loaded.value = content.value
  source.value = 'draft'
  notice.value = 'Taslağa kaydedildi. Yayınlanana kadar canlıyı etkilemez.'
})

const remove = () => run(async () => {
  const next = await call<State>(`config/page?path=${encodeURIComponent(path.value)}`, 'DELETE')
  emit('update', next)
  await refreshList()
  content.value = loaded.value = ''
  source.value = 'new'
  notice.value = 'Dosya taslaktan kaldırıldı. Yayınlayınca sayfa yerleşik sürüme döner.'
})

const useBuiltin = () => run(async () => {
  const page = await call<PageFile>(`config/page?path=${encodeURIComponent(path.value)}&source=builtin`)
  content.value = page.content
  notice.value = 'Yerleşik sürüm yüklendi. Düzenleyip kaydedin.'
})

const label = { added: 'yeni', removed: 'silinecek', changed: 'değişti' }
</script>

<template>
  <section class="pages">
    <div class="row-head">
      <b>Sayfa şablonları</b>
      <span class="sub">Liquid · taslağa kaydedilir, site ayarlarıyla birlikte yayınlanır</span>
    </div>

    <p v-if="state && !state.pages.enabled" class="msg warn">
      <TriangleAlert :size="15" /> Sayfaları düzenlemek için yapılandırmada <code>pages_dir</code> ayarlanmalı.
    </p>

    <template v-else>
      <p v-if="error" class="msg bad"><TriangleAlert :size="15" /> {{ error }}</p>
      <p v-if="notice" class="msg good">{{ notice }}</p>

      <div class="pick">
        <label>Host adı
          <select v-if="restrict" v-model="host"><option v-for="item in hosts" :key="item" :value="item">{{ item === '_default' ? '_default (tüm diğer hostlar)' : item }}</option></select>
          <template v-else>
            <input v-model.trim="host" list="page-hosts" placeholder="shop.example.com veya _default" :class="{ invalid: host && !hostValid }" />
            <datalist id="page-hosts"><option v-for="item in suggestions" :key="item" :value="item" /></datalist>
          </template>
        </label>
        <div class="seg" role="tablist">
          <button v-for="item in kinds" :key="item.id" :class="{ active: kind === item.id }" @click="kind = item.id">{{ item.label }}</button>
        </div>
      </div>
      <p v-if="host && !hostValid" class="msg bad">Host adı küçük harf, rakam, “.”, “-” ve “_” içermeli.</p>

      <div v-if="host && hostValid" class="editor">
        <ul class="files">
          <li v-for="name in filesOf(kind)" :key="name">
            <button :class="{ active: file === name }" @click="file = name">
              <span class="dot" :class="{ on: exists(name) }"></span>{{ name }}
              <em v-if="changeOf(name)" class="tag" :class="changeOf(name)">{{ label[changeOf(name)!] }}</em>
            </button>
          </li>
        </ul>
        <div class="body">
          <div class="row-head">
            <code>{{ path }}</code>
            <span class="sub">
              <template v-if="source === 'new'">dosya yok · yerleşik sayfa kullanılıyor</template>
              <template v-else-if="source === 'draft'">taslakta</template>
              <template v-else>yayında</template>
            </span>
          </div>
          <textarea v-model="content" spellcheck="false" rows="18" :placeholder="source === 'new' ? 'Boş bırakılırsa bu dosya için yerleşik sürüm kullanılır.' : ''"></textarea>
          <p class="sub">{{ hints[kind] }}</p>
          <div class="bar">
            <button class="secondary-button" :disabled="busy || !dirty || !content" @click="save"><Save :size="15" /> Taslağa kaydet</button>
            <button class="secondary-button" :disabled="busy" title="Yerleşik şablonu düzenleme için yükle" @click="useBuiltin"><Wand2 :size="15" /> Yerleşikten başla</button>
            <button class="danger-button" :disabled="busy || source === 'new'" @click="remove"><Trash2 :size="15" /> Dosyayı kaldır</button>
            <span v-if="dirty" class="sub">Kaydedilmemiş değişiklik</span>
          </div>
        </div>
      </div>
      <p v-else class="sub"><FilePlus2 :size="14" /> Düzenlemek için bir host adı seçin; her host kendi sayfalarını kullanır.</p>
    </template>
  </section>
</template>

<style scoped>
.pages { display: grid; gap: 12px }
.row-head, .bar { display: flex; gap: 10px; align-items: center; flex-wrap: wrap }
.row-head { justify-content: space-between }
.sub { color: var(--muted); font-size: 12px; margin: 0 }
.pick { display: flex; gap: 14px; align-items: flex-end; flex-wrap: wrap }
.pick label { display: flex; flex-direction: column; gap: 6px; font-size: 12px; color: var(--muted); min-width: 260px }
input, select, textarea {
  border: 1px solid var(--line); background: var(--surface-2); color: var(--text);
  border-radius: 6px; padding: 9px 11px; font: 13px var(--mono); outline: none; min-width: 0;
}
input:focus, select:focus, textarea:focus { border-color: var(--blue) }
input.invalid { border-color: var(--red) }
textarea { width: 100%; resize: vertical; line-height: 1.5; tab-size: 2; white-space: pre; overflow: auto }
.seg { display: flex; gap: 6px }
.seg button, .files button {
  padding: 7px 14px; border: 1px solid var(--line); border-radius: 6px;
  background: var(--surface-2); color: var(--text); font-size: 12px;
}
.seg button.active, .files button.active { border-color: var(--blue); color: var(--blue); font-weight: 600 }
.editor { display: grid; grid-template-columns: 210px minmax(0, 1fr); gap: 14px }
.files { list-style: none; margin: 0; padding: 0; display: grid; gap: 6px; align-content: start }
.files button { width: 100%; text-align: left; display: flex; align-items: center; gap: 8px; font-family: var(--mono) }
.dot { width: 7px; height: 7px; border-radius: 50%; background: var(--line); flex: none }
.dot.on { background: var(--green) }
.body { display: grid; gap: 10px; min-width: 0 }
.msg { display: flex; gap: 8px; align-items: flex-start; padding: 10px 12px; border-radius: 6px; font-size: 12px; margin: 0 }
.msg.bad { background: color-mix(in srgb, var(--red) 12%, transparent); color: var(--red); border: 1px solid color-mix(in srgb, var(--red) 30%, transparent) }
.msg.good { background: color-mix(in srgb, var(--green) 12%, transparent); color: var(--green); border: 1px solid color-mix(in srgb, var(--green) 30%, transparent) }
.msg.warn { background: color-mix(in srgb, #e1b87f 16%, transparent); color: #b8812f; border: 1px solid color-mix(in srgb, #e1b87f 40%, transparent) }
.tag { font-size: 10px; font-style: normal; padding: 1px 7px; border-radius: 10px; margin-left: auto }
.tag.added { background: color-mix(in srgb, var(--green) 18%, transparent); color: var(--green) }
.tag.removed { background: color-mix(in srgb, var(--red) 18%, transparent); color: var(--red) }
.tag.changed { background: color-mix(in srgb, var(--blue) 18%, transparent); color: var(--blue) }
@media (max-width: 800px) { .editor { grid-template-columns: 1fr } }
</style>
