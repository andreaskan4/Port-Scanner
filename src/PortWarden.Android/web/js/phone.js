import { h, request, replace, plural } from './ui.js';

// Kept while the app is open, like the list of devices.
let last = null;
let running = null;

const riskOrder = { high: 0, medium: 1, low: 2 };

export async function show(view) {
  running?.abort();
  let done = 0, total = 0, problem = null;
  draw();

  async function check() {
    const control = running = new AbortController();
    done = total = 0;
    problem = null;
    draw();
    try {
      const reader = (await request('own-ports', {}, { signal: control.signal })).body.pipeThrough(new TextDecoderStream()).getReader();
      for (let rest = ''; ;) {
        const { value, done: ended } = await reader.read();
        if (ended) break;
        const lines = (rest + value).split('\n');
        rest = lines.pop();
        for (const item of lines.map(line => JSON.parse(line))) {
          if (item.type === 'started') total = item.total;
          else if (item.type === 'progress') done = Math.max(done, item.done);
          else if (item.type === 'ownPorts') last = item;
        }
        const bar = view.querySelector('progress');
        if (bar) { bar.max = total || 1; bar.value = done; }
      }
    } catch (error) {
      if (error.name !== 'AbortError') problem = error.message;
    }
    if (running === control) running = null;
    if (view.isConnected) draw();
  }

  function heading() {
    if (!last) return 'Open ports on this phone';
    const reachable = last.ports.filter(p => p.exposure !== 'thisComputer').length;
    if (!last.onNetwork) return `${plural(last.ports.length, 'open port')} on this phone`;
    return reachable ? `${plural(reachable, 'port')} ${reachable === 1 ? 'is' : 'are'} open to your network` : 'No ports are open to your network';
  }

  function draw() {
    const busy = Boolean(running);
    replace(view,
      h('div', { class: 'head' },
        h('div', {}, h('h1', {}, heading()),
          h('p', { class: 'quiet' }, "Tries every TCP port on this phone. Android doesn't say which app opened a port, and doesn't let apps close each other's ports.")),
        h('button', { id: 'check', class: busy ? '' : 'primary', onclick: () => busy ? running.abort() : check() }, busy ? 'Stop' : last ? 'Check again' : 'Check this phone')),
      busy && h('div', { class: 'panel' }, h('p', {}, 'Trying all 65,535 ports. This can take a minute.'), h('progress', { max: 1, value: 0, 'aria-label': 'Progress' })),
      problem && h('div', { class: 'notice warn', role: 'alert' }, h('p', {}, problem)),
      !busy && last && !last.onNetwork && h('div', { class: 'notice warn' }, h('p', {}, "You're not on Wi-Fi, so this couldn't check which ports other devices can reach.")),
      !busy && last && (last.ports.length
        ? [...last.ports].sort((a, b) => riskOrder[a.risk.level] - riskOrder[b.risk.level] || a.port - b.port).map(card)
        : h('p', { class: 'panel' }, 'No open ports. That is how most phones should look.')),
      !busy && last?.ports.length > 0 && h('p', { class: 'quiet' }, "Don't recognise one? Think about apps that share files, cast video or connect to a computer. Close one, check again, and see if the port is gone."));
  }

  const card = p => h('section', { class: 'panel' },
    h('h2', {}, `${p.port}/tcp`, p.known && `, ${p.known.name}`),
    h('p', {}, h('span', { class: `risk ${p.risk.level}` }, { low: 'Low risk', medium: 'Medium risk', high: 'High risk' }[p.risk.level])),
    h('p', {}, p.risk.reason), p.risk.level !== 'low' && h('p', {}, p.risk.advice),
    p.banner && h('p', { class: 'quiet break' }, `It says: ${p.banner}`));
}
