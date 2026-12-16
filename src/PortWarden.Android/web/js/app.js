import { h, replace, platform, loadPlatform } from './ui.js';
import * as devices from './devices.js';
import * as scan from './scan.js';
import * as phone from './phone.js';

const pages = { devices: ['Devices', devices.show], scan: ['Scan', scan.show], phone: ['This phone', phone.show] };

const tabs = document.getElementById('tabs');
let view = document.getElementById('view');
let visit = 0;

async function open() {
  const name = location.hash.slice(1) in pages ? location.hash.slice(1) : 'devices';
  const mine = ++visit;
  tabs.replaceChildren(...Object.entries(pages).map(([id, [label]]) => h('a', { href: `#${id}`, 'aria-current': id === name && 'page' }, label)));
  const fresh = h('main', { id: 'view', tabindex: '-1' }, h('p', { class: 'quiet' }, 'Loading…'));
  view.replaceWith(fresh);
  view = fresh;
  try {
    if (!platform.name) await loadPlatform();
    await pages[name][1](fresh, { isCurrent: () => mine === visit });
  } catch (error) {
    replace(fresh, h('h1', {}, "Couldn't load this page"), h('p', {}, error.message), h('button', { onclick: open }, 'Try again'));
  }
}

addEventListener('hashchange', () => { scrollTo(0, 0); open(); });
open();
