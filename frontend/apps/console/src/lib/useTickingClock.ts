import { useEffect, useState } from 'react'

/**
 * Zwraca aktualny czas, odświeżany co `intervalMs`.
 * <p>
 * Wołanie `Date.now()` wprost w renderze jest nieczyste (oxlint react/purity to zgłasza) i —
 * co ważniejsze — nie odświeża się: odznaka "token wygasł" była zamrożona na wartości z
 * pierwszego renderu, więc token wygasający przy otwartej stronie nadal pokazywał się jako ważny.
 */
export function useTickingClock(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs)
    return () => clearInterval(id)
  }, [intervalMs])
  return now
}
