import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';
import { NextResponse } from 'next/server';

const isAuthPage = createRouteMatcher(['/sign-in(.*)', '/sign-up(.*)']);

export default clerkMiddleware(async (auth, req) => {
	if (isAuthPage(req)) return NextResponse.next();
	const { userId, redirectToSignIn, getToken } = await auth();
	const api = req.nextUrl.pathname.startsWith('/api/');
	if (!userId) return api ? NextResponse.json({ detail: 'Cần đăng nhập.' }, { status: 401 }) : redirectToSignIn();
	if (!api) return NextResponse.next();
	const headers = new Headers(req.headers);
	headers.set('authorization', `Bearer ${await getToken()}`);
	return NextResponse.next({ request: { headers } });
}, { signInUrl: '/sign-in', signUpUrl: '/sign-up' });

export const config = { matcher: ['/((?!_next|[^?]*\\.(?:css|js|png|jpe?g|webp|gif|svg|ico|woff2?)$).*)', '/api/(.*)'] };
