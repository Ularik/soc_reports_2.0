'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { apiSend } from '@/lib/api';
import { useApp } from './AppProvider';

const LINKS = [
  { href: '/', label: 'Новый отчет' },
  { href: '/reports', label: 'Список отчетов' },
  { href: '/incidents', label: 'Инциденты' },
  { href: '/analytics', label: 'Аналитика' },
  { href: '/monthly', label: 'Ежемесячные отчеты' },
  { href: '/directories', label: 'Справочники' },
];

export default function Navbar() {
  const pathname = usePathname();
  const router = useRouter();
  const { user, setUser } = useApp();

  if (pathname === '/login') return null;

  const isActive = (href: string) => (href === '/' ? pathname === '/' : pathname.startsWith(href));

  async function logout() {
    await apiSend('POST', '/auth/logout').catch(() => undefined);
    setUser(null);
    router.push('/login');
  }

  return (
    <nav className="navbar">
      <div className="navbar-inner">
        <Link href="/" className="brand">
          SOC Reports
        </Link>
        <ul className="nav-links">
          {LINKS.map((link) => (
            <li key={link.href}>
              <Link href={link.href} className={isActive(link.href) ? 'active' : undefined}>
                {link.label}
              </Link>
            </li>
          ))}
        </ul>
        <div className="nav-user">
          {user && <span className="muted-light">{user.display_name}</span>}
          <button type="button" className="btn btn-link-light" onClick={logout}>
            Выход
          </button>
        </div>
      </div>
    </nav>
  );
}
