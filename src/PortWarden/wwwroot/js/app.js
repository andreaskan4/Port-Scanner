import { h, replace, platform, loadPlatform } from './ui.js';
import * as ports from './ports.js';
import * as firewall from './firewall.js';
import * as services from './services.js';
import * as scan from './scan.js';
import * as devices from './devices.js';
import { showConnections, showActivity } from './lists.js';

const pages = {
  ports: ['Ports', ports.show],
  firewall: ['Firewall', firewall.show],
  services: ['Services', services.show],
  devices: ['Devices', devices.show],
  scan: ['Scan', scan.show],
  connections: ['Connections', showConnections],
  activity: ['Activity', showActivity],
};

const tabs = document.getElementById('tabs');
let view = document.getElementById('view');
let visit = 0;

async function open() {
  const name = location.hash.slice(1) in pages ? location.hash.slice(1) : 'ports';
  const [title, show] = pages[name];
  const mine = ++visit;
  document.title = `${title} - PortWarden`;
  tabs.replaceChildren(...Object.entries(pages).map(([id, [label]]) => h('a', { href: `#${id}`, 'aria-current': id === name && 'page' }, label)));

  // Each page gets its own container, so a slow answer for an old page can't overwrite a new one.
  const fresh = h('main', { id: 'view', tabindex: '-1' }, h('p', { class: 'quiet' }, 'Loading…'));
  view.replaceWith(fresh);
  view = fresh;
  try {
    if (!platform.name) await loadPlatform();
    await show(fresh, { isCurrent: () => mine === visit });
  } catch (error) {
    replace(fresh, h('h1', {}, error.status === 401 ? 'Open PortWarden from its link' : "Couldn't load this page"),
      h('p', {}, error.message), error.status !== 401 && h('button', { onclick: open }, 'Try again'));
  }
}

addEventListener('hashchange', () => { open(); view.focus({ preventScroll: true }); });
open();
