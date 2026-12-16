import React, { Component } from "react";
import { AlertTriangle, RefreshCcw } from "lucide-react";

export class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  componentDidCatch(error, errorInfo) {
    console.error("Uncaught error:", error, errorInfo);
  }

  handleRetry = () => {
    this.setState({ hasError: false, error: null });
    window.location.reload();
  };

  render() {
    if (this.state.hasError) {
      return (
        <div
          className="min-h-screen flex items-center justify-center p-6"
          style={{ background: "var(--bg)", color: "inherit" }}
        >
          <div
            className="max-w-md w-full rounded-2xl p-8 text-center shadow-2xl"
            style={{
              background: "var(--panel)",
              border: "1px solid var(--line)",
            }}
          >
            <div className="w-16 h-16 bg-red-500/10 rounded-full flex items-center justify-center mx-auto mb-6">
              <AlertTriangle className="w-8 h-8 text-red-500" />
            </div>
            <h1 className="text-xl font-bold mb-2">Unexpected Dashboard Error</h1>
            <p className="text-sm mb-6" style={{ color: "var(--muted)" }}>
              The dashboard encountered an unexpected state and needs to reload.
            </p>
            {import.meta.env.DEV && this.state.error && (
              <div
                className="rounded p-4 mb-6 text-left font-mono text-xs text-red-400 overflow-auto max-h-32"
                style={{
                  background: "var(--panel-raised)",
                  border: "1px solid var(--line)",
                }}
              >
                {this.state.error.toString()}
              </div>
            )}
            <button
              onClick={this.handleRetry}
              className="button primary full-width"
            >
              <RefreshCcw className="w-4 h-4" />
              Reload Dashboard
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
