import { h, get, post, change, confirm, replace, table, platform } from './ui.js';

const outcomes = {
  start: 'Started', stop: 'Stopped', restart: 'Restarted',
  enable: 'Turned on at startup:', disable: 'Turned off at startup:',
};
const warnings = {
  stop: 'Anything that relies on it stops working until you start it again. It may come back after a restart if it starts with the computer.',
  restart: 'People and programs using it are disconnected for a moment.',
};

// Also used by the Ports page.
export async function serviceAction(button, unit, action) {
  if (warnings[action] && !await confirm(`${action === 'stop' ? 'Stop' : 'Restart'} ${unit}?`, warnings[action], action === 'stop' ? 'Stop' : 'Restart')) return false;
  return change(button, () => post(`services/${encodeURIComponent(unit)}/${action}`),
    result => result?.note ? `${outcomes[action]} ${unit}. ${result.note}` : `${outcomes[action]} ${unit}`);
}

const filter = { text: '', show: 'running' };

export async function show(view) {
  let services = await get('services');
  const list = h('div');

  const draw = () => {
    const wanted = services.filter(s =>
      (filter.show === 'all' || (filter.show === 'running' ? s.running : s.atBoot === 'yes')) &&
      `${s.unit} ${s.description}`.toLowerCase().includes(filter.text.toLowerCase()));
    replace(list, table(['Service', 'Now', 'Starts with computer', 'Actions'], wanted.map(row), 'No services match. Try another word, or choose All services.'));
  };

  const run = (unit, action) => async event => {
    if (await serviceAction(event.currentTarget, unit, action)) { services = await get('services'); draw(); }
  };

  const row = s => h('tr', {},
    h('td', { class: 'break' }, h('strong', {}, s.unit.replace(/\.service$/, '')), h('span', { class: 'sub' }, s.description)),
    h('td', {}, s.running ? 'Running' : 'Not running', s.state !== 'Running' && h('span', { class: 'sub' }, s.state)),
    h('td', {}, { yes: 'Yes', no: 'No', whenNeeded: 'When needed', prevented: 'Prevented' }[s.atBoot] ?? 'Unknown'),
    h('td', {}, s.protected
      ? h('span', { class: 'quiet' }, 'Protected, because this computer needs it')
      : h('div', { class: 'actions' },
        s.running
          ? [h('button', { id: `stop-${s.unit}`, onclick: run(s.unit, 'stop') }, 'Stop'), h('button', { id: `restart-${s.unit}`, onclick: run(s.unit, 'restart') }, 'Restart')]
          : s.atBoot !== 'prevented' && h('button', { id: `start-${s.unit}`, onclick: run(s.unit, 'start') }, 'Start'),
        s.atBoot === 'yes' && h('button', { id: `boot-${s.unit}`, onclick: run(s.unit, 'disable') }, "Don't start with computer"),
        s.atBoot === 'no' && h('button', { id: `boot-${s.unit}`, onclick: run(s.unit, 'enable') }, 'Start with computer'))));

  replace(view,
    h('div', { class: 'head' }, h('div', {},
      h('h1', {}, 'Services'),
      h('p', { class: 'quiet' }, `${platform.servicesNote} Every one you turn off is one less thing to attack.`))),
    h('div', { class: 'fields panel' },
      h('label', { class: 'wide' }, 'Search', h('input', { type: 'search', value: filter.text, oninput: e => { filter.text = e.target.value; draw(); } })),
      h('label', {}, 'Show', select())),
    list);
  draw();

  function select() {
    const element = h('select', { onchange: e => { filter.show = e.target.value; draw(); } },
      h('option', { value: 'running' }, 'Running now'), h('option', { value: 'boot' }, 'Starts with computer'), h('option', { value: 'all' }, 'All services'));
    element.value = filter.show;
    return element;
  }
}
