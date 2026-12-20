// The VueScaffold client: renders every scaffold screen, talking to the
// server over the ActionCable socket.
import { mountVueScaffold } from 'vue_scaffold'

mountVueScaffold({
  // actions: { name: (context) => { ... } },  // client actions ({ client: 'name' } in a model's actions)
  // setup: (app) => app.component('my-widget', MyWidget),
})
