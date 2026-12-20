import { pathToFileURL } from 'node:url'
import { defineConfig } from 'vite'
import RubyPlugin from 'vite-plugin-ruby'
import vue from '@vitejs/plugin-vue'

// VueScaffold's client, from the gem wherever Bundler installed it
// (config/vite.rb passes its path): `vue_scaffold` imports, its packages
// (Vue, Bulma, Font Awesome, ...) from this app's node_modules
const { default: vueScaffold } = await import(pathToFileURL(`${process.env.VUE_SCAFFOLD_PATH}/vite-plugin.mjs`).href)

export default defineConfig({
  plugins: [
    RubyPlugin(),
    vue(),
    vueScaffold(),
  ],
  css: {
    preprocessorOptions: {
      scss: {
        // Bulma 0.9 and Font Awesome 5 still use Sass @import and global functions
        silenceDeprecations: ['import', 'global-builtin', 'color-functions', 'slash-div', 'legacy-js-api'],
        quietDeps: true,
      },
    },
  },
})
