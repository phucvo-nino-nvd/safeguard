import { clerkMiddleware } from '@clerk/nextjs/server';
import { NextResponse } from 'next/server';

export default clerkMiddleware(async (auth, req) => {
	const { userId, redirectToSignIn, getToken } = await auth();
	const api = req.nextUrl.pathname.startsWith('/api/');
	if (!userId) return api ? NextResponse.json({ detail: 'Cần đăng nhập.' }, { status: 401 }) : redirectToSignIn();
	if (!api) return NextResponse.next();
	const headers = new Headers(req.headers);
	headers.set('authorization', `Bearer ${await getToken()}`);
	return NextResponse.next({ request: { headers } });
});

export const config = { matcher: '/((?!_next/static|_next/image|favicon.ico|favicon.svg).*)' };
