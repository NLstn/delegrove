import { defineConfig, loadEnv } from 'vite';

export function localApiProxy(port = '8080') {
  const number = Number(port);
  if (!Number.isInteger(number) || number < 1 || number > 65535 || String(number) !== port) {
    throw new Error('DELEGROVE_DEV_API_PORT must be a port number between 1 and 65535');
  }
  const target = `http://127.0.0.1:${port}`;
  return { '/odata': target, '/healthz': target, '/auth': target };
}

export default defineConfig(({ command, mode }) => {
  if (command !== 'serve') return {};
  const { DELEGROVE_DEV_API_PORT } = loadEnv(mode, '.', 'DELEGROVE_DEV_API_PORT');
  return { server: { proxy: localApiProxy(DELEGROVE_DEV_API_PORT) } };
});
