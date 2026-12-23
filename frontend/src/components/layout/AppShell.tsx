import { useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { Menu } from 'lucide-react';
import logoImg from '../../../logo/SUDARSHAN_LOGO_COLOUR.png';
import { useAuth } from '../../context/AuthContext';
import AppSidebar from './AppSidebar';
import CommandPalette from './CommandPalette';

type AppShellProps = {
  children: React.ReactNode;
};

/**
 * Sidebar + content. On a wide screen there is no top bar: every page opens
 * with its own header, so a bar would only repeat it. On a phone the sidebar is
 * a drawer, and a slim bar carries the button that opens it.
 */
export default function AppShell({ children }: AppShellProps) {
  const { status, logout } = useAuth();
  const location = useLocation();
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

  const isAuthed = status === 'AUTHENTICATED';
  const isLoginPage = location.pathname === '/login';

  useEffect(() => {
    if (!isAuthed) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isAuthed]);

  // Following a link closes the drawer; so does Escape.
  useEffect(() => setMenuOpen(false), [location.pathname]);
  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setMenuOpen(false);
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [menuOpen]);

  if (!isAuthed || isLoginPage) {
    return <>{children}</>;
  }

  return (
    <div className="h-screen min-h-screen flex bg-surface-page min-w-0 relative overflow-hidden">
      <AppSidebar
        onLogout={logout}
        onSearch={() => {
          setMenuOpen(false);
          setPaletteOpen(true);
        }}
        mobileOpen={menuOpen}
      />
      {menuOpen && (
        <div className="fixed inset-0 z-[55] bg-slate-900/50 md:hidden" onClick={() => setMenuOpen(false)} aria-hidden />
      )}
      <div className="flex min-w-0 flex-1 flex-col transition-[padding] duration-200 ease-out md:pl-[var(--app-sidebar-width)]">
        <div className="flex h-12 shrink-0 items-center gap-1 bg-[#0b2545] px-1 text-white md:hidden">
          <button
            type="button"
            onClick={() => setMenuOpen(true)}
            aria-label="Open menu"
            aria-expanded={menuOpen}
            className="flex h-11 w-11 items-center justify-center rounded"
          >
            <Menu className="h-5 w-5" aria-hidden />
          </button>
          <Link to="/history" className="flex items-center gap-2 py-2 pr-3">
            <img src={logoImg} alt="" className="h-6 w-auto" />
            <span className="font-semibold">Sudarshan</span>
          </Link>
        </div>
        <main className="flex-1 w-full min-w-0 flex flex-col analyst-main overflow-y-auto">
          {children}
        </main>
      </div>
      <CommandPalette isOpen={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </div>
  );
}
