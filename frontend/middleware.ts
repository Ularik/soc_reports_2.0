import { NextResponse, type NextRequest } from 'next/server';

// Без cookie с токеном — на страницу входа. Истёкший токен обрабатывает lib/api.ts (ответ 401).
export function middleware(request: NextRequest) {
  const { pathname, search } = request.nextUrl;
  const hasToken = request.cookies.has('access_token');

  if (!hasToken && pathname !== '/login') {
    const url = request.nextUrl.clone();
    url.pathname = '/login';
    url.search = `?next=${encodeURIComponent(pathname + search)}`;
    return NextResponse.redirect(url);
  }
  return NextResponse.next();
}

export const config = {
  matcher: ['/((?!api|_next/static|_next/image|favicon.ico).*)'],
};
