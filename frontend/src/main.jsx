import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { Analytics } from "@vercel/analytics/react";
import "./index.css";
import App from "./app/App.jsx";
import { Providers } from "./app/providers.jsx";
import { ErrorBoundary } from "./app/ErrorBoundary.jsx";

createRoot(document.getElementById("root")).render(
  <StrictMode>
    <ErrorBoundary>
      <Providers>
        <App />
        <Analytics />
      </Providers>
    </ErrorBoundary>
  </StrictMode>
);
