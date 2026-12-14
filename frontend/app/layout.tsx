import type { Metadata } from 'next';
import AppProvider from '@/components/AppProvider';
import Navbar from '@/components/Navbar';
import './globals.css';

export const metadata: Metadata = {
  title: 'SOC Reports',
  description: 'Отчёты SOC об инцидентах',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="ru">
      <body>
        <AppProvider>
          <Navbar />
          <main className="page">{children}</main>
        </AppProvider>
      </body>
    </html>
  );
}
