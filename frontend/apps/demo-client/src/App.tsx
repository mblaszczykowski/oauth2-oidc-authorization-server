import { HomePage } from './pages/HomePage'
import { CallbackPage } from './pages/CallbackPage'
export default function App() {
  const isCallback = window.location.pathname === '/callback'
  return <main>{isCallback ? <CallbackPage /> : <HomePage />}</main>
}
