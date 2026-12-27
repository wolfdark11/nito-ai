import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8000",
      "/ai": "http://127.0.0.1:8000",
      "/tasks": "http://127.0.0.1:8000",
      "/dashboard": "http://127.0.0.1:8000",
      "/orchestrator": "http://127.0.0.1:8000",
      "/investigations": "http://127.0.0.1:8000",
      "/openapi.json": "http://127.0.0.1:8000",
      "/health": "http://127.0.0.1:8000",
      "/ready": "http://127.0.0.1:8000"
    }
  }
});
