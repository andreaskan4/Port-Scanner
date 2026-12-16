// How the page talks to the app. The Android app has its own version of this file.

// The link's secret arrives after the # and is kept for this tab only.
const fragment = new URLSearchParams(location.hash.slice(1));
if (fragment.has('token')) {
  sessionStorage.setItem('token', fragment.get('token'));
  history.replaceState(null, '', '/');
}

export const send = (path, body, options) => fetch(`/api/${path}`, {
  method: body === undefined ? 'GET' : 'POST',
  headers: { 'X-PortWarden-Token': sessionStorage.getItem('token') ?? '', 'Content-Type': 'application/json' },
  body: body === undefined ? undefined : JSON.stringify(body),
  ...options,
});
