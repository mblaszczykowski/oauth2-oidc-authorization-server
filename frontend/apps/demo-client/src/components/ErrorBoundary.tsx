import { Component, type ErrorInfo, type ReactNode } from 'react'

interface Props {
  children: ReactNode
}

interface State {
  hasError: boolean
}

/**
 * Last-resort fallback. Without this, an uncaught render error (e.g. the malformed-token
 * edge cases documented in jwt.ts and storage.ts) unmounts the whole React tree and leaves
 * a blank white screen with no way to recover short of a manual, uninstructed refresh.
 */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false }

  static getDerivedStateFromError(): State {
    return { hasError: true }
  }

  componentDidCatch(error: unknown, info: ErrorInfo): void {
    console.error('Unhandled error caught by ErrorBoundary:', error, info.componentStack)
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen items-center justify-center p-6">
          <div className="max-w-md rounded-2xl border border-slate-200 bg-white p-6 text-center shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <h1 className="mb-2 text-lg font-semibold text-slate-900 dark:text-slate-100">Something went wrong</h1>
            <p className="mb-6 text-sm text-slate-500 dark:text-slate-400">
              An unexpected error crashed this page. Reloading usually fixes it.
            </p>
            <button
              onClick={() => window.location.reload()}
              className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-slate-700 dark:bg-white dark:text-slate-900 dark:hover:bg-slate-200"
            >
              Reload
            </button>
          </div>
        </div>
      )
    }
    return this.props.children
  }
}
