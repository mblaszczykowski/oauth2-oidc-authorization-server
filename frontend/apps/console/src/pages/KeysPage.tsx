import { useEffect, useState } from 'react'
import { fetchSigningKeys, type SigningKeyView } from '../lib/api'
import { useTickingClock } from '../lib/useTickingClock'

const STATUS_STYLE: Record<string, string> = {
  ACTIVE: 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300',
  RETIRING: 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-300',
  RETIRED: 'bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400',
}

const STATUS_MEANING: Record<string, string> = {
  ACTIVE: 'Podpisuje nowe tokeny i jest w JWKS',
  RETIRING: 'NIE podpisuje, ale nadal w JWKS — stare tokeny wciąż się weryfikują',
  RETIRED: 'Usunięty z JWKS — tokeny nim podpisane już się nie zweryfikują',
}

/**
 * Wizualizator rotacji kluczy. Rotacja bez przestoju jest najciekawszą mechaniką w tym
 * projekcie, a jedynym sposobem, żeby ją zobaczyć, było dotąd zajrzenie do tabeli w bazie.
 *
 * Kluczowa rzecz do pokazania: okno OVERLAPU. Między rotacją a wygaszeniem starego klucza
 * w JWKS są DWA klucze — nowy podpisuje, stary już nie, ale nadal weryfikuje. To dlatego
 * rotacja nie unieważnia niczyich tokenów.
 */
export function KeysPage() {
  const [keys, setKeys] = useState<SigningKeyView[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const now = useTickingClock(1000)

  useEffect(() => {
    fetchSigningKeys()
      .then(setKeys)
      .catch((e: unknown) => setError(String(e)))
  }, [])

  const active = keys?.filter((k) => k.status === 'ACTIVE') ?? []

  return (
    <div className="mx-auto max-w-4xl space-y-6 p-6">
      <div>
        <h1 className="text-lg font-semibold">Klucze podpisujące</h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Cykl życia <code>ACTIVE → RETIRING → RETIRED</code>. W oknie overlapu w JWKS są dwa
          klucze naraz — dlatego rotacja nie unieważnia żadnego wydanego tokena.
        </p>
      </div>

      {error && <p className="text-sm text-red-600 dark:text-red-400">{error}</p>}

      {keys && active.length !== 1 && (
        <p className="rounded-lg bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-300">
          ⚠ Oczekiwano dokładnie jednego klucza ACTIVE, jest {active.length}. Niezmiennik
          wymusza częściowy indeks unikalny (migracja V2) — ta wartość nie powinna nigdy
          odbiegać od 1.
        </p>
      )}

      <ol className="space-y-3">
        {keys?.map((key) => {
          const retiresIn = key.activeUntil ? new Date(key.activeUntil).getTime() - now : null
          return (
            <li
              key={key.kid}
              className="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <code className="font-mono text-sm">{key.kid}</code>
                <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${STATUS_STYLE[key.status]}`}>
                  {key.status}
                </span>
              </div>
              <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">{STATUS_MEANING[key.status]}</p>
              <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                <dt>Algorytm</dt>
                <dd className="font-mono">{key.algorithm}</dd>
                <dt>Aktywny od</dt>
                <dd>{new Date(key.activeFrom).toLocaleString('pl-PL')}</dd>
                {retiresIn !== null && (
                  <>
                    <dt>Znika z JWKS</dt>
                    <dd>
                      {retiresIn > 0
                        ? `za ${Math.floor(retiresIn / 3_600_000)}h ${Math.floor((retiresIn % 3_600_000) / 60_000)}m`
                        : 'przy najbliższym przebiegu wygaszania'}
                    </dd>
                  </>
                )}
              </dl>
            </li>
          )
        })}
      </ol>

      {keys?.length === 0 && (
        <p className="text-sm text-slate-400">Brak kluczy — serwer generuje pierwszy przy starcie.</p>
      )}
    </div>
  )
}
