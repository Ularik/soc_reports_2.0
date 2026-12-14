import type { NextConfig } from 'next';

// Все запросы /api/* проксируются на FastAPI: фронтенд и API работают с одного origin,
// поэтому cookie с JWT (httpOnly) уходит с каждым запросом и CORS не нужен.
const backendUrl = process.env.BACKEND_URL || 'http://127.0.0.1:8000';

const nextConfig: NextConfig = {
  async rewrites() {
    return [{ source: '/api/:path*', destination: `${backendUrl}/api/:path*` }];
  },
};

export default nextConfig;
