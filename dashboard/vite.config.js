import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The dashboard talks to the FastAPI backend (default http://127.0.0.1:8000).
// Set the API base URL with VITE_API_BASE in a .env file (see .env.example).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    open: true,
  },
});
