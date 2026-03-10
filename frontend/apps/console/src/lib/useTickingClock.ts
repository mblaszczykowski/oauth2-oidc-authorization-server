import { useEffect, useState } from 'react'

/**
 * Returns the current time, refreshed every `intervalMs`.
 * <p>
 * Calling `Date.now()` directly during render is impure (oxlint's react/purity flags it)
 * and — more importantly — never updates: the "token expired" badge was frozen at the
 * value from the first render, so a token expiring while the page stayed open still
 * showed as valid.
 */
export function useTickingClock(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs)
    return () => clearInterval(id)
  }, [intervalMs])
  return now
}
