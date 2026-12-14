import { resolve } from "node:path";
import { after } from "node:test";
import { createServer } from "vite";

// On Windows, Jiti can cache relative and @/ imports of one React context
// under different paths. Use Vite's module graph without opening a listener.
const server = await createServer({
  configFile: false,
  envDir: false,
  resolve: { tsconfigPaths: true },
  server: { middlewareMode: true, ws: false, hmr: false, watch: null },
  optimizeDeps: { noDiscovery: true },
});

// Lazy routes still import modules after the test file finishes loading.
after(() => server.close());
try {
  await server.ssrLoadModule(resolve(process.argv[2]));
} catch (error) {
  // Let the test harness run its cleanup even if the entry failed to load.
  console.error(error);
  process.exitCode = 1;
}
