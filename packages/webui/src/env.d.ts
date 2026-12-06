/// <reference types="vite/client" />
// No `*.vue` module shim: the SFC lane is retired (the last `.vue` view is
// a `.tsx` render-function component now). TypeScript is the gate that
// keeps it that way — a reintroduced `.vue` import no longer typechecks.

// ScreenOrientation.lock is experimental; hikari's source uses it and the
// workspace lib types do not declare it.
interface ScreenOrientation {
  lock(orientationLock: string): Promise<void>;
}
