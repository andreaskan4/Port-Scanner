import { send } from './transport.js';

// Builds elements. Text is always added as text, never as HTML: process names and scan banners
// come from other programs and computers, and could contain <script>.
export function h(tag, attributes = {}, ...children) {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith('on')) element.addEventListener(name.slice(2), value);
    else if (name === 'value') element.value = value;
    else element.setAttribute(name, value === true ? '' : value);
  }
  element.append(...children.flat(Infinity).filter(c => c !== null && c !== undefined && c !== false));
  return element;
}

const $ = id => document.getElementById(id);

// Swaps a container's content without losing the keyboard focus.
export function replace(container, ...children) {
  const focused = container.contains(document.activeElement) ? document.activeElement.id : '';
  const scrolled = container.querySelector('.wall-run')?.scrollLeft ?? 0;
  container.replaceChildren(...children.flat(Infinity).filter(Boolean));
  if (focused) $(focused)?.focus({ preventScroll: true });
  const wall = container.querySelector('.wall-run');
  if (wall) wall.scrollLeft = scrolled;
}

// Differences between systems, filled in once when the page opens.
export let platform = {};
export async function loadPlatform() { platform = await get('platform'); }

export class ApiError extends Error {
  constructor(message, status) { super(message); this.status = status; }
}

export async function request(path, body, options = {}) {
  let response;
  try {
    response = await send(path, body, options);
  } catch (error) {
    if (error.name === 'AbortError') throw error;
    throw new ApiError("Can't reach PortWarden. Check that it's still running.", 0);
  }
  if (!response.ok) {
    const problem = await response.json().catch(() => ({}));
    throw new ApiError(problem.error ?? `The app answered with error ${response.status}.`, response.status);
  }
  return response;
}

export const get = async path => (await request(path)).json();
export async function post(path, body = {}) {
  const text = await (await request(path, body)).text();
  return text ? JSON.parse(text) : null;
}

let toastTimer;
export function toast(message, isError = false) {
  $('toast').textContent = message;
  $('toast').className = isError ? 'error' : '';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('toast').textContent = ''; }, isError ? 12000 : 5000);
}

export function confirm(title, body, action) {
  const dialog = $('confirm');
  $('confirm-title').textContent = title;
  $('confirm-body').replaceChildren(...[body].flat().map(text => h('p', {}, text)));
  $('confirm-yes').textContent = action;
  dialog.returnValue = '';
  dialog.showModal();
  return new Promise(resolve => {
    $('confirm-yes').onclick = () => dialog.close('yes');
    $('confirm-no').onclick = () => dialog.close('');
    dialog.addEventListener('close', () => resolve(dialog.returnValue === 'yes'), { once: true });
  });
}

// Runs a change from a button: shows that it's waiting, then reports how it went.
export async function change(button, task, success) {
  const label = button?.textContent;
  if (button) { button.disabled = true; button.textContent = 'Working…'; }
  // Anything this slow is almost certainly the password prompt.
  const hint = setTimeout(() => toast(`Waiting for your permission. ${platform.promptHint}`), 900);
  try {
    const result = await task();
    clearTimeout(hint);
    toast(typeof success === 'function' ? success(result) : success);
    return true;
  } catch (error) {
    clearTimeout(hint);
    toast(error.message, true);
    return false;
  } finally {
    if (button) { button.disabled = false; button.textContent = label; }
  }
}

export const plural = (count, one, many = one + 's') => `${count} ${count === 1 ? one : many}`;
export const when = time => new Date(time).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
export const portName = p => `${p.port}/${p.protocol}`;

export function table(headings, rows, empty) {
  if (!rows.length) return h('p', { class: 'panel quiet' }, empty);
  return h('div', { class: 'table' }, h('table', {},
    h('thead', {}, h('tr', {}, headings.map(text => h('th', { scope: 'col' }, text)))),
    h('tbody', {}, rows)));
}
