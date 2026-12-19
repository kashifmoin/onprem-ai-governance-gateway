import { createGatewayApp } from "./app.js";
import { loadConfig } from "./config.js";

const config = loadConfig(process.env);
const app = createGatewayApp({ config });

app.server.listen(config.PORT, config.HOST, () => {
  const address = app.server.address();
  const port = typeof address === "object" && address ? address.port : config.PORT;
  console.log(
    JSON.stringify({
      level: "info",
      event: "gateway.started",
      host: config.HOST,
      port,
      storage: app.deps.store.driver,
      env: config.NODE_ENV
    })
  );
});

const shutdown = async (signal: string) => {
  console.log(JSON.stringify({ level: "info", event: "gateway.shutdown", signal }));
  await app.close();
  process.exit(0);
};

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
