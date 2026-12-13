import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: {
        configPath: "./wrangler.toml",
      },
      miniflare: {
        bindings: {
          ADMIN_API_TOKEN: "test-admin-token",
          UPSTASH_REDIS_REST_URL: "",
          UPSTASH_REDIS_REST_TOKEN: "",
          NEON_DATABASE_URL: "",
        },
      },
    }),
  ],
  server: {
    fs: {
      allow: ["../.."],
    },
  },
  test: {
    include: ["../../tests/redteam/**/*.spec.ts"],
  },
});
