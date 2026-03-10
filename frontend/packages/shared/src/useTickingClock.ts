import { useEffect, useState } from 'react'

/**
 * Returns the current time, refreshed every `intervalMs`.
 * <p>
 * Calling `Date.now()` directly during render is impure (oxlint's react/purity flags it)
 * and — more importantly — never updates: a "token expired" badge would freeze at the
 * value from the first render, so a token expiring while the page stayed open would still
 * show as valid. State is kept in useState and refreshed via interval so it actually ticks.
 */
export function useTickingClock(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs)
    return () => clearInterval(id)
  }, [intervalMs])
  return now
}
