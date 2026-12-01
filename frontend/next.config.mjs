// Seller text, OCR output and URLs are shown in this app. React renders them as text (no
// dangerouslySetInnerHTML anywhere), and the CSP keeps every load same-origin. Next's bootstrap
// needs inline scripts; dev mode also needs eval for fast refresh.
const dev = process.env.NODE_ENV !== 'production';
const clerk = `https://${atob((process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY ?? '').split('_')[2] ?? '').replace(/\$$/, '')}`;
const csp = [
	"default-src 'self'",
	`script-src 'self' 'unsafe-inline'${dev ? " 'unsafe-eval'" : ''} ${clerk} https://challenges.cloudflare.com https://*.protect.clerk.com:*`,
	"style-src 'self' 'unsafe-inline'",
	"font-src 'self'",
	"img-src 'self' data: blob: https://img.clerk.com",
	`connect-src 'self' ${clerk} https://*.protect.clerk.com:*`,
	"worker-src 'self' blob:",
	"frame-src https://challenges.cloudflare.com",
	"object-src 'none'",
	"base-uri 'none'",
	"form-action 'none'",
	"frame-ancestors 'none'",
].join('; ');

const nextConfig = {
	reactStrictMode: true,
	experimental: {
		proxyTimeout: 10 * 60 * 1000, // /extract can take minutes on a local model
	},
	async headers() {
		return [{ source: '/:path*', headers: [{ key: 'Content-Security-Policy', value: csp }] }];
	},
	async redirects() {
		return ['/check', '/report', '/assistant', '/history'].map((source) => ({ source, destination: '/', permanent: false }));
	},
	async rewrites() {
		// The FastAPI backend stays on loopback; the browser only ever talks to this origin.
		const target = (process.env.API_PROXY_TARGET || 'http://127.0.0.1:8765').replace(/\/$/, '');
		return [{ source: '/api/:path*', destination: `${target}/:path*` }];
	},
};

export default nextConfig;
