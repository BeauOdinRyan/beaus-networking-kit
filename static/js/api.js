// API client + a resilient Server-Sent Events wrapper.

const TOKEN_KEY = 'bnk.ownerToken';
export const owner = {
  get: () => localStorage.getItem(TOKEN_KEY) || '',
  set: (t) => (t ? localStorage.setItem(TOKEN_KEY, t) : localStorage.removeItem(TOKEN_KEY)),
};

export class ApiError extends Error {
  constructor(status, detail) {
    super(typeof detail === 'string' ? detail : detail?.msg || `Request failed (${status})`);
    this.status = status;
    this.detail = detail;
  }
}

export async function api(path, { method = 'GET', body, auth = false, raw, headers = {} } = {}) {
  const opts = { method, headers: { ...headers } };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  if (raw !== undefined) opts.body = raw;
  if (auth && owner.get()) opts.headers.Authorization = `Bearer ${owner.get()}`;
  let res;
  try {
    res = await fetch(path, opts);
  } catch {
    throw new ApiError(0, 'Network error: is the server reachable?');
  }
  const isJson = (res.headers.get('content-type') || '').includes('json');
  const data = isJson ? await res.json() : await res.text();
  if (!res.ok) throw new ApiError(res.status, isJson ? data.detail ?? data : data);
  return data;
}

// Upload with progress (fetch cannot report upload progress).
export function uploadWithProgress(path, file, onProgress, contentType = 'text/csv') {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', path);
    xhr.setRequestHeader('Content-Type', contentType);
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total);
    xhr.upload.onload = () => onProgress(1, true);
    xhr.onload = () => {
      let data;
      try { data = JSON.parse(xhr.responseText); } catch { data = xhr.responseText; }
      if (xhr.status >= 200 && xhr.status < 300) resolve(data);
      else reject(new ApiError(xhr.status, data?.detail ?? data));
    };
    xhr.onerror = () => reject(new ApiError(0, 'Network error during upload'));
    xhr.send(file);
  });
}

/**
 * Subscribe to an SSE endpoint. Reconnects with backoff, reports state:
 * 'connecting' | 'open' | 'reconnecting' | 'closed'.
 */
export function stream(url, handlers, onState = () => {}) {
  let es = null;
  let closed = false;
  let retry = 1000;
  let timer = null;

  const connect = () => {
    if (closed) return;
    onState(es ? 'reconnecting' : 'connecting');
    es = new EventSource(url);
    es.onopen = () => { retry = 1000; onState('open'); };
    for (const [event, fn] of Object.entries(handlers)) {
      es.addEventListener(event, (e) => {
        let data = {};
        try { data = JSON.parse(e.data); } catch { /* ignore */ }
        fn(data);
      });
    }
    es.addEventListener('end', () => { closed = true; es.close(); onState('closed'); });
    es.onerror = () => {
      if (closed) return;
      es.close();
      onState('reconnecting');
      timer = setTimeout(connect, retry);
      retry = Math.min(retry * 2, 15000);
    };
  };
  connect();
  return () => { closed = true; clearTimeout(timer); es && es.close(); };
}
