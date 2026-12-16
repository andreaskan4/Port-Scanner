import { h, post, replace, table, plural, when, platform } from './ui.js';
import { scanDevice } from './scan.js';

// Kept while the page is open, so you can scan a device and come back to the list.
let last = null;
let searching = null;

export async function show(view, { isCurrent }) {
  draw();
  // A search started before you left this page and came back.
  if (searching) await follow();

  async function search() {
    searching = post('devices/search');
    draw();
    await follow();
  }

  async function follow() {
    let problem = null;
    try { last = await searching; } catch (error) { problem = error.message; }
    searching = null;
    if (isCurrent()) draw(problem);
  }

  function draw(problem) {
    replace(view,
      h('div', { class: 'head' },
        h('div', {}, h('h1', {}, last ? `${plural(last.devices.length, 'device')} on your network` : 'Devices on your network'),
          h('p', { class: 'quiet' }, last ? `Searched ${last.networks.join(' and ')}, ${when(last.finished)}.` : `Find everything connected to the same network as this ${platform.device}. Only search networks you own or have permission to test.`)),
        h('button', { id: 'search', class: 'primary', disabled: Boolean(searching), onclick: search }, searching ? 'Searching…' : last ? 'Search again' : 'Find devices')),
      searching && h('div', { class: 'notice', role: 'status' }, h('p', {}, 'Asking every address whether someone is there. This takes up to 15 seconds.')),
      problem && h('div', { class: 'notice warn', role: 'alert' }, h('p', {}, problem)),
      last?.limited && h('div', { class: 'notice' }, h('p', {}, 'Your network is very large, so only the 254 addresses closest to yours were searched.')),
      last && table(['Address', 'Name', hasMakers() && 'Made by', 'Ports'].filter(Boolean), last.devices.map(row), 'No devices answered.'),
      last && h('p', { class: 'quiet after' }, "Don't recognise a device? Check its name, then look for it in your router's admin page. Phones that are asleep, and networks that keep devices apart such as guest Wi-Fi, can hide devices from this list."));
  }

  // Android doesn't tell apps the hardware addresses that makers are looked up with.
  function hasMakers() { return last.devices.some(d => d.mac); }

  function row(d) {
    const tag = { router: 'Router', thisDevice: `This ${platform.device}` }[d.kind];
    const maker = d.manufacturer ?? (d.randomMac ? 'Hidden' : 'Unknown');
    return h('tr', {},
      h('td', {}, h('strong', {}, d.address), tag && h('span', { class: 'tag' }, tag)),
      h('td', { class: 'break' }, d.name ?? h('span', { class: 'quiet' }, "Didn't give a name")),
      hasMakers() && h('td', { class: 'break' }, d.manufacturer ? maker : h('span', { class: 'quiet' }, maker),
        h('span', { class: 'sub' }, d.randomMac ? `${d.mac}, made up for privacy. Usually a phone, tablet or laptop.` : d.mac)),
      h('td', {}, h('div', { class: 'actions' }, d.kind === 'thisDevice'
        ? h('button', { id: 'own-ports', onclick: () => { location.hash = platform.ownPortsPage; } }, 'See open ports')
        : h('button', { id: `scan-${d.address}`, 'aria-label': `Scan ${d.name ?? d.address}`, onclick: () => scanDevice(d.address) }, 'Scan ports'))));
  }
}
