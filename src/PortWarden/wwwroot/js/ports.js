import { h, get, post, request, change, confirm, replace, table, plural, when, portName, toast, platform } from './ui.js';
import { serviceAction } from './services.js';

const reach = { thisComputer: 'This computer only', oneNetwork: 'One network', allNetworks: 'Every network' };
const riskNames = { low: 'Low', medium: 'Medium', high: 'High' };
const riskOrder = { high: 0, medium: 1, low: 2 };

let chosen = null;

const key = p => portName(p);
const isOpen = p => p.exposure !== 'thisComputer' && !p.blocked;
const program = p => p.processes.some(x => x.isThisApp) ? 'PortWarden, this app' : p.unit?.replace(/\.(service|socket)$/, '') ?? (p.container ? `Container ${p.container}` : p.processes[0]?.name) ?? 'Unknown program';

export async function show(view, { isCurrent }) {
  let data = await get('ports');
  let drawn = '';

  const refresh = async () => { data = await get('ports'); draw(); };
  const draw = () => {
    drawn = JSON.stringify(data);
    replace(view, heading(), notices(), wall(), list());
  };

  draw();
  const timer = setInterval(async () => {
    if (!isCurrent()) return clearInterval(timer);
    if (document.hidden) return;
    try {
      const next = await get('ports');
      if (isCurrent() && JSON.stringify(next) !== drawn && !view.querySelector('button:disabled')) { data = next; draw(); }
    } catch (error) { toast(error.message, true); }
  }, 5000);

  function heading() {
    const open = data.ports.filter(isOpen).length;
    const blocked = data.ports.filter(p => p.blocked).length;
    const local = data.ports.length - open - blocked;
    return h('div', { class: 'head' },
      h('div', {},
        h('h1', {}, open ? `${plural(open, 'port')} ${open === 1 ? 'is' : 'are'} open to your network` : 'No ports are open to your network'),
        h('p', { class: 'quiet' }, [blocked && `${blocked} blocked by your firewall rules.`, `${local} only ${local === 1 ? 'accepts' : 'accept'} connections from this computer.`].filter(Boolean).join(' '))),
      h('div', { class: 'actions' },
        h('button', { id: 'save-baseline', onclick: saveBaseline }, data.changes ? 'Update baseline' : 'Save as baseline'),
        h('button', { id: 'save-report', onclick: e => change(e.currentTarget, downloadReport, 'Report downloaded') }, 'Download report')));
  }

  function notices() {
    const result = [];
    if (!data.firewallLoaded) result.push(h('div', { class: 'notice warn' },
      h('p', {}, 'Your firewall rules were cleared when the computer restarted, so nothing is blocked right now.'),
      h('button', { id: 'reload-rules', onclick: async e => { if (await change(e.currentTarget, () => post('firewall/reload'), 'Firewall rules loaded')) await refresh(); } }, 'Load my rules again')));

    const c = data.changes;
    if (!c) result.push(h('div', { class: 'notice' }, h('p', {}, 'If everything here looks normal to you, save it as your baseline. New ports will then stand out.')));
    else {
      const parts = [
        c.opened.length && `${plural(c.opened.length, 'new port')}: ${c.opened.map(portName).join(', ')}.`,
        c.moreExposed.length && `Reachable from further away than before: ${c.moreExposed.map(portName).join(', ')}.`,
        c.closed.length && `No longer open: ${c.closed.map(portName).join(', ')}.`,
      ].filter(Boolean);
      if (parts.length) result.push(h('div', { class: c.opened.length || c.moreExposed.length ? 'notice warn' : 'notice' },
        h('p', {}, `Since your baseline from ${when(c.savedAt)}: ${parts.join(' ')}`)));
    }
    return result;
  }

  function wall() {
    if (!data.ports.length) return null;
    const place = p => isOpen(p) ? 0 : p.blocked ? 1 : 2;
    const ordered = [...data.ports].sort((a, b) => place(a) - place(b) || riskOrder[a.risk.level] - riskOrder[b.risk.level] || a.port - b.port);
    return h('section', { class: 'wall', 'aria-label': 'Which ports your network can reach' },
      h('div', { class: 'wall-sides', 'aria-hidden': 'true' }, h('span', {}, 'Your network'), h('i'), h('span', {}, 'This computer')),
      h('div', { class: 'wall-run' }, ordered.map(p => {
        const state = ['open', 'blocked', 'local'][place(p)];
        const name = p.known?.name ?? program(p);
        return h('button', {
          id: `wall-${key(p)}`, class: `slot ${state} ${p.risk.level}`, title: name, 'aria-expanded': String(chosen === key(p)),
          'aria-label': `Port ${key(p)}, ${name}, ${{ open: 'open to your network', blocked: 'blocked', local: 'this computer only' }[state]}`,
          onclick: () => { chosen = key(p); draw(); document.getElementById(`row-${key(p)}`)?.scrollIntoView({ block: 'center' }); },
        }, h('span'), h('span', { class: 'barrier' }), h('span', { class: 'socket' }, h('strong', {}, String(p.port)), h('small', {}, name)));
      })));
  }

  function list() {
    const fresh = new Set(data.changes?.opened.map(portName));
    const ordered = [...data.ports].sort((a, b) => riskOrder[a.risk.level] - riskOrder[b.risk.level] || Number(isOpen(b)) - Number(isOpen(a)) || a.port - b.port);
    return table(['Port', 'Usually', 'Opened by', 'Who can reach it', 'Risk'], ordered.flatMap(p => {
      const open = chosen === key(p);
      const row = h('tr', { class: open && 'chosen' },
        h('td', {}, h('button', {
          id: `row-${key(p)}`, class: 'link row-button', 'aria-expanded': String(open), onclick: () => { chosen = open ? null : key(p); draw(); },
        }, key(p)), fresh.has(key(p)) && h('span', { class: 'tag' }, 'New')),
        h('td', {}, p.known?.name ?? h('span', { class: 'quiet' }, 'Not a well-known port')),
        h('td', { class: 'break' }, program(p)),
        h('td', {}, p.blocked ? 'Blocked by your rule' : reach[p.exposure]),
        h('td', {}, h('span', { class: `risk ${p.risk.level}` }, riskNames[p.risk.level])));
      return open ? [row, h('tr', { class: 'detail' }, h('td', { colspan: '5' }, detail(p)))] : [row];
    }), 'Nothing is listening for connections on this computer.');
  }

  function detail(p) {
    const self = p.processes.some(x => x.isThisApp);
    const block = p.blocked ? false : true;
    const run = action => async e => { if (await serviceAction(e.currentTarget, p.unit, action)) setTimeout(refresh, 400); };
    return [
      h('div', { class: 'detail-grid' },
        h('div', {}, h('h3', {}, 'What it is'), h('p', {}, self ? 'This is PortWarden itself, serving this page.' : p.known?.what ?? 'Port numbers like this are often picked at random by a program while it runs.')),
        h('div', {}, h('h3', {}, 'Why this rating'), h('p', {}, p.risk.reason)),
        h('div', {}, h('h3', {}, 'What to do'), h('p', {}, p.risk.advice)),
        h('div', {}, h('h3', {}, 'Listening on'), h('p', {}, p.addresses.join(', '))),
        h('div', {}, h('h3', {}, 'Program'),
          p.processes.length ? p.processes.map(x => h('p', {}, `${x.name} (process ${x.pid})`, x.commandLine && h('span', { class: 'quiet' }, ` ${x.commandLine}`)))
            : h('p', {}, `It belongs to another user or to ${platform.name}, so its process is hidden from you.`),
          p.unit && h('p', {}, `Managed by ${p.unit}`),
          p.unit === 'docker.service' && h('p', {}, 'Docker opened this for a container. Stop that container with docker stop instead of stopping Docker.'))),
      h('div', { class: 'actions' },
        p.exposure !== 'thisComputer' && h('button', { id: 'act-block', class: 'primary', onclick: e => setBlocked(e.currentTarget, p, block) }, block ? 'Block from network' : 'Unblock'),
        p.unit && [h('button', { id: 'act-stop', onclick: run('stop') }, 'Stop service'), h('button', { id: 'act-restart', onclick: run('restart') }, 'Restart service'),
          h('button', { id: 'act-disable', onclick: run('disable') }, "Don't start with computer")],
        !p.unit && !self && p.processes.map(x => [
          h('button', { id: `act-end-${x.pid}`, onclick: e => end(e.currentTarget, p, x, false) }, `End ${x.name}`),
          h('button', { id: `act-kill-${x.pid}`, class: 'danger', onclick: e => end(e.currentTarget, p, x, true) }, 'Force to end')])),
    ];
  }

  async function setBlocked(button, p, block) {
    if (block && p.port === 22 && !await confirm('Block SSH?', "You won't be able to log in to this computer remotely. If you're connected through SSH now, you'll be cut off.", 'Block SSH')) return;
    if (await change(button, () => post('firewall/port', { protocol: p.protocol, port: p.port, block }), `${block ? 'Blocked' : 'Unblocked'} ${key(p)}`)) await refresh();
  }

  async function end(button, p, process, force) {
    const body = force ? "It won't get a chance to save anything. Try ending it normally first." : 'The program is asked to close. Unsaved work in it may be lost.';
    if (!await confirm(`${force ? 'Force' : 'End'} ${process.name}${force ? ' to end' : ''}?`, body, force ? 'Force to end' : 'End')) return;
    if (await change(button, () => post(`processes/${process.pid}/stop`, { protocol: p.protocol, port: p.port, force }), force ? `Ended ${process.name}` : `Asked ${process.name} to end`)) setTimeout(refresh, 600);
  }

  async function saveBaseline(event) {
    if (data.changes && !await confirm('Update your baseline?', 'The ports open right now become the new normal, and the old baseline is replaced.', 'Update baseline')) return;
    if (await change(event.target, () => post('baseline'), 'Baseline saved')) await refresh();
  }
}

async function downloadReport() {
  const url = URL.createObjectURL(await (await request('report')).blob());
  h('a', { href: url, download: `port-report-${new Date().toISOString().slice(0, 10)}.md` }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
