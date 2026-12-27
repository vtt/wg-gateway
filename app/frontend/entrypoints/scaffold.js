// The VueScaffold client: renders every scaffold screen, talking to the
// server over the ActionCable socket.
import { mountVueScaffold } from 'vue_scaffold'

// Download and Download all (a tunnel's, a device's): the server asked
// first (the action's <name>_ready, over the socket): with no access, its
// message shows (App.vue shows any _message_) and nothing downloads; else
// the browser fetches the file from the link it gives. The list's url
// without its query: a list opened searched (Devices › My devices) has its
// search there (?_searching_=...), which the member path mustn't carry
async function downloadWhenReady({ action, http, url, row }) {
  const { data } = await http({ url: `${url.split('?')[0]}/${row.id}/${action}_ready` })
  if (data && data.url) window.location.assign(data.url)
}

mountVueScaffold({
  actions: { download_when_ready: downloadWhenReady }, // client actions ({ client: 'name' } in a model's actions)
  // setup: (app) => app.component('my-widget', MyWidget),
})
