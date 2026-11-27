import { NextResponse, type NextRequest } from 'next/server';

export function middleware(req: NextRequest) {
	const password = process.env.SITE_PASSWORD;
	if (!password) return NextResponse.next();
	const [scheme, value] = (req.headers.get('authorization') ?? '').split(' ');
	let given = '';
	try {
		given = new TextDecoder().decode(Uint8Array.from(atob(value ?? ''), (c) => c.charCodeAt(0))).split(':').slice(1).join(':');
	} catch {}
	if (scheme === 'Basic' && given === password) return NextResponse.next();
	return new NextResponse('Cần mật khẩu để vào SafeGuard.', { status: 401, headers: { 'WWW-Authenticate': 'Basic realm="SafeGuard", charset="UTF-8"' } });
}

export const config = { matcher: '/((?!_next/static|_next/image|favicon.ico).*)' };
