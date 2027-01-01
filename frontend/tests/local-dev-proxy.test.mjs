import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer as createHTTPServer } from 'node:http';
import { once } from 'node:events';
import { createServer as createViteServer } from 'vite';
import { localApiProxy } from '../vite.config.ts';

test('local proxy accepts only a port and always uses one loopback target', () => {
  const targets = port => Object.fromEntries(
    ['/odata', '/healthz', '/auth'].map(path => [path, `http://127.0.0.1:${port}`]),
  );
  assert.deepEqual(localApiProxy(), targets(8080));
  assert.deepEqual(localApiProxy('8082'), targets(8082));
  assert.deepEqual(localApiProxy('65535'), targets(65535));
  for (const invalid of ['', '0', '65536', '08080', '80.5', '-1', '8080 ', '8080\n', '8080\r', '+8080', '1e3', 'http://example.test:8080', '8080/path']) {
    assert.throws(() => localApiProxy(invalid), /DELEGROVE_DEV_API_PORT/);
  }
});

test('Vite forwards all three paths to the configured alternate backend', async t => {
  const previous = process.env.DELEGROVE_DEV_API_PORT;
  t.after(() => {
    if (previous === undefined) delete process.env.DELEGROVE_DEV_API_PORT;
    else process.env.DELEGROVE_DEV_API_PORT = previous;
  });
  const upstream = createHTTPServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ method: req.method, path: req.url, body: 'alternate fixture' }));
  });
  upstream.listen(0, '127.0.0.1');
  await once(upstream, 'listening');
  t.after(() => new Promise(resolve => upstream.close(resolve)));
  const targetPort = upstream.address().port;
  process.env.DELEGROVE_DEV_API_PORT = String(targetPort);
  const vite = await createViteServer({
    server: { host: '127.0.0.1', port: 0, hmr: false, watch: null },
  });
  t.after(() => vite.close());
  await vite.listen(0);
  const vitePort = vite.httpServer.address().port;
  assert.notEqual(vitePort, targetPort);
  for (const path of ['/odata/Sessions?$top=1', '/healthz', '/auth/session']) {
    const response = await fetch(`http://127.0.0.1:${vitePort}${path}`, { signal: AbortSignal.timeout(5000) });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { method: 'GET', path, body: 'alternate fixture' });
  }
});
