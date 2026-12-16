import { h, get, post, change, confirm, replace, portName, when, platform } from './ui.js';

export async function show(view) {
  let status, ports;
  const refresh = async () => { [status, { ports }] = await Promise.all([get('firewall'), get('ports')]); draw(); };
  const apply = async (button, path, body, message) => {
    const worked = await change(button, () => post(path, body), message);
    await refresh();
    return worked;
  };

  function draw() {
    const strict = status.mode === 'allowChosen';
    const rules = strict ? status.allowed : status.blocked;
    const empty = !strict && !rules.length;

    replace(view,
      h('div', { class: 'head' },
        h('div', {}, h('h1', {}, 'Firewall'),
          h('p', { class: 'quiet' }, 'Decides which ports other computers can reach. Programs on this computer can always reach each other.')),
        h('div', { class: 'actions' }, !empty && h('button', { id: 'clear', class: 'danger', onclick: clear }, 'Remove all rules'))),

      !status.loaded && h('div', { class: 'notice warn' },
        h('p', {}, "These rules were cleared when the computer restarted and aren't protecting you right now."),
        h('button', { id: 'reload', class: 'primary', onclick: e => apply(e.currentTarget, 'firewall/reload', {}, 'Firewall rules loaded') }, 'Load my rules again')),

      h('fieldset', {}, h('legend', {}, 'When another computer tries to connect'),
        mode('blockChosen', 'Let it in, unless I blocked the port', 'Easy to live with. New programs are reachable until you notice them.'),
        mode('allowChosen', 'Keep it out, unless I allowed the port', 'Safer, and how servers are usually set up. Sharing and discovery features may stop working.')),

      h('section', { class: 'panel' },
        h('h2', {}, strict ? 'Allowed ports' : 'Blocked ports'),
        rules.length
          ? h('ul', { class: 'rules' }, rules.map(r => h('li', {}, h('strong', {}, portName(r)), name(r),
            h('button', { id: `remove-${portName(r)}`, 'aria-label': `${strict ? 'Stop allowing' : 'Unblock'} ${portName(r)}`, onclick: e => apply(e.currentTarget, 'firewall/port', { ...r, block: strict }, `${strict ? 'No longer allowing' : 'Unblocked'} ${portName(r)}`) }, strict ? 'Stop allowing' : 'Unblock'))))
          : h('p', { class: 'quiet' }, strict ? 'No ports are allowed, so nothing on this computer can be reached from the network.' : 'No ports are blocked. Add one here, or pick one on the Ports page.'),
        h('form', { class: 'fields', onsubmit: add },
          h('label', {}, 'Port', h('input', { id: 'port', type: 'number', min: 1, max: 65535, required: true })),
          h('label', {}, 'Type', h('select', { id: 'protocol' }, h('option', { value: 'tcp' }, 'TCP'), h('option', { value: 'udp' }, 'UDP'))),
          h('button', { id: 'add', class: 'primary' }, strict ? 'Allow port' : 'Block port'))),

      h('details', { class: 'panel' }, h('summary', {}, `See the ${platform.firewallName} rules behind this`),
        h('p', { class: 'quiet' }, status.loadedAt ? `Last loaded ${when(status.loadedAt)}. ` : '', `PortWarden only changes its own rules. ${platform.firewallNote}`),
        h('pre', { tabindex: 0 }, status.script)));
  }

  const name = r => ports.find(p => p.port === r.port && p.protocol === r.protocol)?.known?.name ?? '';

  const mode = (value, title, text) => h('label', { class: 'choice' },
    h('input', { type: 'radio', name: 'mode', id: `mode-${value}`, checked: status.mode === value, onchange: () => setMode(value) }),
    h('strong', {}, title), h('span', { class: 'quiet' }, text));

  async function setMode(value) {
    if (value === 'allowChosen') {
      const losing = ports.filter(p => p.exposure !== 'thisComputer' && !status.allowed.some(r => r.port === p.port && r.protocol === p.protocol) && ![68, 546].includes(p.port));
      const body = [
        losing.length ? `These open ports will be blocked until you allow them: ${losing.map(portName).join(', ')}.` : 'No ports that are open right now will be affected.',
        'Connections that are already open may be cut. If you manage this computer through SSH, allow port 22 straight afterwards or you may not get back in.'];
      if (!await confirm('Keep everything out by default?', body, 'Keep everything out')) return draw();
    }
    await apply(null, 'firewall/mode', { mode: value }, value === 'allowChosen' ? 'Only allowed ports can be reached now' : 'Only blocked ports are closed now');
  }

  async function add(event) {
    event.preventDefault();
    const rule = { port: Number(document.getElementById('port').value), protocol: document.getElementById('protocol').value };
    const strict = status.mode === 'allowChosen';
    await apply(document.getElementById('add'), 'firewall/port', { ...rule, block: !strict }, `${strict ? 'Allowed' : 'Blocked'} ${portName(rule)}`);
  }

  async function clear(event) {
    const button = event.currentTarget;
    if (await confirm('Remove all rules?', 'Every port that a program has open to the network becomes reachable again.', 'Remove all rules'))
      await apply(button, 'firewall/clear', {}, 'All rules removed');
  }

  await refresh();
}
