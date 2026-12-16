import { h, request, replace, table, plural, toast, platform } from './ui.js';

const form = { target: '127.0.0.1', preset: 'common', custom: '' };
let running = null;
let startNow = false;

// Used by the Devices page.
export function scanDevice(address) {
  Object.assign(form, { target: address, preset: 'common' });
  startNow = true;
  location.hash = 'scan';
}

export async function show(view) {
  running?.abort();
  const results = h('section', { 'aria-live': 'polite' });
  const custom = h('label', { class: 'wide', hidden: form.preset !== 'custom' }, 'Port numbers',
    h('input', { value: form.custom, placeholder: '22,80,8000-8100', oninput: e => { form.custom = e.target.value; } }));
  const preset = h('select', { onchange: e => { form.preset = e.target.value; custom.hidden = form.preset !== 'custom'; } },
    h('option', { value: 'common' }, 'Well-known ports'), h('option', { value: '1-1024' }, '1 to 1024'), h('option', { value: 'all' }, 'All 65535'), h('option', { value: 'custom' }, 'Choose…'));
  preset.value = form.preset;
  const button = h('button', { class: 'primary' }, 'Scan');

  replace(view,
    h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'Scan a computer'),
      h('p', { class: 'quiet' }, 'See a computer the way an attacker would: try each TCP port and note which ones answer. Only scan computers you own or have permission to test.'))),
    h('form', { class: 'fields panel', onsubmit: e => { e.preventDefault(); running ? running.abort() : scan(); } },
      h('label', { class: 'wide' }, 'Address or name', h('input', { value: form.target, required: true, spellcheck: 'false', oninput: e => { form.target = e.target.value; } })),
      h('label', {}, 'Ports', preset), custom, button),
    h('p', { class: 'quiet' }, platform.scanNote),
    results);

  if (startNow) { startNow = false; scan(); }

  async function scan() {
    const control = running = new AbortController();
    button.textContent = 'Stop';
    const found = [];
    let total = 0, done = 0, address = '', finished = null, stopped = false;

    const draw = () => replace(results,
      h('h2', {}, finished || stopped
        ? `${stopped ? 'Stopped early. ' : ''}${plural(found.length, 'open port')} found on ${address}`
        : address ? `Scanning ${address}` : 'Starting…'),
      !finished && !stopped && h('progress', { max: total || 1, value: done, 'aria-label': 'Scan progress' }),
      finished && h('p', { class: 'quiet' }, `${finished.closed} closed and ${finished.noAnswer} gave no answer, in ${finished.seconds} seconds.`, finished.noAnswer > 0 && ' No answer usually means a firewall is dropping the connection, or the computer is off.'),
      (found.length > 0 || finished) && table(['Port', 'Usually', 'What it said'], found.sort((a, b) => a.port - b.port).map(p => h('tr', {},
        h('td', {}, h('strong', {}, `${p.port}/tcp`)),
        h('td', {}, p.name ?? h('span', { class: 'quiet' }, 'Not a well-known port'), p.what && h('span', { class: 'sub' }, p.what)),
        h('td', { class: 'break' }, p.banner ?? h('span', { class: 'quiet' }, 'Nothing')))), 'None of these ports are open.'));

    const handle = {
      started: e => { address = e.address; total = e.total; },
      found: e => found.push(e),
      progress: e => { done = Math.max(done, e.done); },
      finished: e => { finished = e; },
    };

    draw();
    try {
      const response = await request('scan', { target: form.target, ports: form.preset === 'custom' ? form.custom || '?' : form.preset }, { signal: control.signal });
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      for (let rest = ''; ;) {
        const { value, done: ended } = await reader.read();
        if (ended) break;
        const lines = (rest + value).split('\n');
        rest = lines.pop();
        for (const line of lines) { const item = JSON.parse(line); handle[item.type](item); }
        draw();
      }
      if (!finished) throw new Error('The scan was interrupted. Check that PortWarden is still running.');
    } catch (error) {
      stopped = true;
      if (address) draw(); else replace(results);
      if (error.name !== 'AbortError') toast(error.message, true);
    } finally {
      if (running === control) running = null;
      button.textContent = 'Scan';
    }
  }
}
