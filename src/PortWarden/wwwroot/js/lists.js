import { h, get, replace, table, when, plural } from './ui.js';

export async function showConnections(view) {
  const draw = async () => {
    const connections = await get('connections');
    const incoming = connections.filter(c => c.incoming).length;
    replace(view,
      h('div', { class: 'head' },
        h('div', {}, h('h1', {}, plural(connections.length, 'open connection')),
          h('p', { class: 'quiet' }, `${incoming} came in to this computer and ${connections.length - incoming} went out. Look for programs you don't recognise talking to the internet.`)),
        h('button', { id: 'refresh', onclick: draw }, 'Refresh')),
      table(['Program', 'Direction', 'Other end', 'Where', 'Service'], connections.map(c => h('tr', {},
        h('td', { class: 'break' }, h('strong', {}, c.processes[0]?.name ?? c.unit ?? 'Hidden, runs as another user'), c.processes[0] && h('span', { class: 'sub' }, `Process ${c.processes[0].pid}`)),
        h('td', {}, c.incoming ? `In, on port ${c.localPort}` : 'Out'),
        h('td', { class: 'break' }, `${c.peerAddress} port ${c.peerPort}`),
        h('td', {}, c.peerIsPrivate ? 'This computer or your network' : 'Internet'),
        h('td', {}, c.peerService ?? ''))), 'Nothing is connected right now.'));
  };
  await draw();
}

export async function showActivity(view) {
  const activity = await get('activity');
  replace(view,
    h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'Activity'),
      h('p', { class: 'quiet' }, 'Every change made through PortWarden, newest first. Keeping a record like this is how teams work out what happened after an incident.'))),
    table(['When', 'What', 'Target', 'Result'], activity.map(a => h('tr', {},
      h('td', {}, when(a.time)), h('td', {}, a.action), h('td', { class: 'break' }, a.target),
      h('td', { class: 'break' }, a.succeeded ? 'Done' : 'Failed', a.detail && h('span', { class: 'sub' }, a.detail)))), 'No changes yet. Block a port or stop a service and it shows up here.'));
}
