import type { ProxyEnv } from "./env.js";

declare global {
  namespace Cloudflare {
    interface Env extends ProxyEnv {}

    interface GlobalProps {
      mainModule: typeof import("./index.js");
    }
  }
}
