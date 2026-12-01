export default defineNuxtConfig({
  compatibilityDate: '2026-12-01',
  css: ['~/assets/css/main.css'],
  devServer: { host: '127.0.0.1', port: 5173 },
  runtimeConfig: {
    wafApiUrl: process.env.NUXT_WAF_API_URL || 'http://127.0.0.1:9090',
    sessionPassword: process.env.NUXT_SESSION_PASSWORD || '',
  },
  app: {
    head: {
      title: 'WAF Console',
      htmlAttrs: { lang: 'tr' },
      meta: [
        { name: 'viewport', content: 'width=device-width, initial-scale=1' },
        { name: 'theme-color', content: '#090d12' },
        { name: 'description', content: 'WAF yönetim konsolu' },
      ],
    },
  },
})
