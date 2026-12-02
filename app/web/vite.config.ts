import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

// Derlenen dosyalar app/server/static/ altına yazılır; FastAPI oradan sunar.
// Geliştirirken `npm run dev`: API istekleri çalışan arka uca (python app/server/main.py) yönlendirilir.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { outDir: "../server/static", emptyOutDir: true },
  server: { proxy: { "/api": "http://127.0.0.1:8000" } },
});
