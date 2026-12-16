// The Android version of the desktop app's transport.js. Instead of a web server, the page has a private
// line to the app. Answers are turned into normal web responses, so the pages needn't know the difference.

let line;
const connected = new Promise(resolve => addEventListener('message', event => {
  if (line || !event.ports[0]) return;
  line = event.ports[0];
  line.onmessage = receive;
  resolve();
}));

const calls = new Map();
let lastId = 0;

export async function send(path, body, { signal } = {}) {
  await connected;
  const id = ++lastId;
  return new Promise((resolve, reject) => {
    let stream;
    const content = new ReadableStream({ start(controller) { stream = controller; } });
    calls.set(id, { resolve, reject, stream, content });
    signal?.addEventListener('abort', () => {
      if (!calls.delete(id)) return;
      line.postMessage(JSON.stringify({ id, cancel: true }));
      const stopped = new DOMException('Stopped', 'AbortError');
      stream.error(stopped);
      reject(stopped); // Does nothing if the answer had already started.
    });
    line.postMessage(JSON.stringify({ id, path, body }));
  });
}

const encoder = new TextEncoder();

function receive(event) {
  const { id, status, text, end } = JSON.parse(event.data);
  const call = calls.get(id);
  if (!call) return;
  if (status) call.resolve(new Response(call.content, { status }));
  if (text) call.stream.enqueue(encoder.encode(text));
  if (end) { call.stream.close(); calls.delete(id); }
}
