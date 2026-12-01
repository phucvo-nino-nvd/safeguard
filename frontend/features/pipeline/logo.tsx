import { useId, type ReactNode } from 'react';
import { Icon, type IconName } from '@/components/icon';

export type LogoKey = 'link' | 'agent' | 'maps' | 'safebrowsing' | 'virustotal' | 'urlhaus' | 'lens' | 'whois' | 'search' | 'vietqr' | 'feed' | 'ocr' | 'stt' | 'reader' | 'mail';

const W = '#f4f8f8';

function Maps() {
	const id = useId();
	return (
		<>
			<clipPath id={id}>
				<rect x="2" y="5" width="14" height="14" rx="3" />
			</clipPath>
			<g clipPath={`url(#${id})`}>
				<rect x="2" y="5" width="14" height="14" fill="#34a853" />
				<path d="M9 13l7-7v13h-1z" fill="#dfe3e6" />
				<path d="M3 19l6-6 6 6z" fill="#4285f4" />
				<path d="M.5 20.5L15 6" stroke="#fbbc04" strokeWidth="2.6" />
			</g>
			<path d="M16.5 2.2a4.6 4.6 0 0 0-4.6 4.6c0 3.4 4.6 8.6 4.6 8.6s4.6-5.2 4.6-8.6a4.6 4.6 0 0 0-4.6-4.6z" fill="#ea4335" />
			<circle cx="16.5" cy="6.8" r="1.7" fill="#a52714" />
		</>
	);
}

const ART: Record<LogoKey, ReactNode> = {
	link: (
		<g fill="none" strokeWidth="3" strokeLinecap="round">
			<path d="M10.4 13.6a4 4 0 0 0 5.7 0l3.5-3.5a4 4 0 0 0-5.7-5.7l-1.3 1.3" stroke="#2f80c4" />
			<path d="M13.6 10.4a4 4 0 0 0-5.7 0l-3.5 3.5a4 4 0 0 0 5.7 5.7l1.3-1.3" stroke="#1b4a96" />
		</g>
	),
	agent: (
		<g fill={W}>
			<rect x="6" y="7.5" width="12" height="11" rx="3" />
			<rect x="11.2" y="3.5" width="1.6" height="4.5" rx=".8" />
			<rect x="3.4" y="10.5" width="2" height="5" rx="1" />
			<rect x="18.6" y="10.5" width="2" height="5" rx="1" />
			<circle cx="9.8" cy="13" r="1.5" fill="#0b1a1c" />
			<circle cx="14.2" cy="13" r="1.5" fill="#0b1a1c" />
		</g>
	),
	maps: <Maps />,
	safebrowsing: (
		<>
			<path d="M6 2.5h12a2 2 0 0 1 2 2V7H4V4.5a2 2 0 0 1 2-2z" fill="#e3e3e3" />
			<circle cx="6.8" cy="4.8" r=".8" fill="#fff" />
			<circle cx="9" cy="4.8" r=".8" fill="#fff" />
			<path d="M4 7h8v15.5C7.4 20.4 4 17.2 4 13z" fill="#66bb6a" />
			<path d="M12 7h8v6c0 4.2-3.4 7.4-8 9.5z" fill="#388e3c" />
			<circle cx="12" cy="11" r="2" fill="#fff" />
			<g fill="none" stroke="#fff" strokeWidth="1.2" strokeLinecap="round">
				<path d="M8.6 15.2a5.2 5.2 0 0 1 6.8 0" />
				<path d="M9.9 17a3.2 3.2 0 0 1 4.2 0" />
			</g>
			<path d="M10.9 18.6a1.7 1.7 0 0 1 2.2 0L12 19.8z" fill="#fff" />
		</>
	),
	virustotal: (
		<g fill="none" stroke="#5d6dff" strokeWidth="2.2" strokeLinejoin="round">
			<rect x="3.5" y="3.5" width="17" height="17" rx="1" />
			<path d="M3.5 3.5L12 12l-8.5 8.5" />
		</g>
	),
	urlhaus: (
		<>
			<g stroke="#ff8b8b" strokeWidth="1.5" strokeLinecap="round">
				<path d="M7 10.5L4 9M7 14H3.5M7 17.5L4 19M17 10.5L20 9M17 14h3.5M17 17.5l3 1.5M10 6.5L8.5 4M14 6.5L15.5 4" />
			</g>
			<ellipse cx="12" cy="14.2" rx="5" ry="6.3" fill="#e5484d" />
			<circle cx="12" cy="7.8" r="2.8" fill="#b4232a" />
			<path d="M12 9v11.5" stroke="#7a1218" strokeWidth="1" />
		</>
	),
	lens: (
		<g fill="none" strokeWidth="2.4" strokeLinecap="round">
			<path d="M4 10V8a4 4 0 0 1 4-4h2" stroke="#4285f4" />
			<path d="M14 4h2a4 4 0 0 1 4 4v2" stroke="#ea4335" />
			<path d="M4 14v2a4 4 0 0 0 4 4h2" stroke="#fbbc04" />
			<path d="M14 20h1" stroke="#34a853" />
			<circle cx="12" cy="12" r="3.2" stroke="#4285f4" />
			<circle cx="18" cy="18" r="1.6" fill="#34a853" stroke="none" />
		</g>
	),
	whois: (
		<>
			<g fill="none" stroke="#5ec8f2" strokeWidth="1.5">
				<circle cx="11" cy="11" r="7.5" />
				<path d="M3.5 11h15M11 3.5c-4 4.2-4 10.8 0 15M11 3.5c4 4.2 4 10.8 0 15" />
			</g>
			<circle cx="17.5" cy="17.5" r="4.5" fill="#f5c542" />
			<path d="M17.5 15.2v2.5l1.6 1" fill="none" stroke="#3a2a00" strokeWidth="1.3" strokeLinecap="round" />
		</>
	),
	search: (
		<>
			<circle cx="12" cy="12" r="9.5" fill="#de5833" />
			<circle cx="11" cy="11" r="3.8" fill="none" stroke="#fff" strokeWidth="1.8" />
			<path d="M13.8 13.8l3 3" stroke="#fff" strokeWidth="2" strokeLinecap="round" />
		</>
	),
	vietqr: (
		<>
			<rect x="3" y="3" width="18" height="18" rx="3" fill="#fff" />
			<g fill="#da2128" fillRule="evenodd">
				<path d="M5 5h5v5H5zm1.5 1.5v2h2v-2z" />
				<path d="M14 5h5v5h-5zm1.5 1.5v2h2v-2z" />
			</g>
			<g fill="#005baa" fillRule="evenodd">
				<path d="M5 14h5v5H5zm1.5 1.5v2h2v-2z" />
				<path d="M14 14h2v2h-2zM17 17h2v2h-2zM14 17.5h1.5V19H14zM17.5 14H19v1.5h-1.5zM11.5 5H13v3h-1.5zM11.5 11.5h2v2h-2z" />
			</g>
		</>
	),
	feed: (
		<>
			<rect x="3" y="4" width="14" height="16" rx="2" fill="#2b3f42" />
			<path d="M6 8.5h8M6 12h6M6 15.5h4" stroke="#9fb7ba" strokeWidth="1.5" strokeLinecap="round" />
			<path d="M17 11.5l4.8 8.3H12.2z" fill="#ef4444" stroke="#ef4444" strokeWidth="1" strokeLinejoin="round" />
			<path d="M17 14.6v2.4" stroke="#fff" strokeWidth="1.4" strokeLinecap="round" />
			<circle cx="17" cy="18.5" r=".75" fill="#fff" />
		</>
	),
	ocr: (
		<>
			<path d="M3.5 8V5.5a2 2 0 0 1 2-2H8M16 3.5h2.5a2 2 0 0 1 2 2V8M20.5 16v2.5a2 2 0 0 1-2 2H16M8 20.5H5.5a2 2 0 0 1-2-2V16" fill="none" stroke="#a78bfa" strokeWidth="2" strokeLinecap="round" />
			<path d="M8 8h8M12 8v8.5" stroke={W} strokeWidth="2.2" strokeLinecap="round" />
		</>
	),
	stt: (
		<>
			<rect x="8.5" y="2.5" width="7" height="12" rx="3.5" fill="#f472b6" />
			<path d="M5.5 11a6.5 6.5 0 0 0 13 0M12 17.5V21M9 21h6" fill="none" stroke={W} strokeWidth="1.8" strokeLinecap="round" />
		</>
	),
	reader: (
		<>
			<rect x="2.5" y="4" width="19" height="16" rx="2.5" fill="#e9eef0" />
			<path d="M2.5 6.5A2.5 2.5 0 0 1 5 4h14a2.5 2.5 0 0 1 2.5 2.5V8h-19z" fill="#f59e0b" />
			<path d="M6 11.5h12M6 14.5h9M6 17.5h6" stroke="#55676a" strokeWidth="1.5" strokeLinecap="round" />
		</>
	),
	mail: (
		<>
			<rect x="2.5" y="5" width="19" height="14" rx="2.5" fill="#e9eef0" />
			<path d="M3.5 6.5l8.5 6.5 8.5-6.5" fill="none" stroke="#ea4335" strokeWidth="2" strokeLinejoin="round" />
		</>
	),
};

export function Logo({ k }: { k: LogoKey }) {
	return (
		<svg viewBox="0 0 24 24" aria-hidden="true" className="lg">
			{ART[k]}
		</svg>
	);
}

const STAGE: Record<string, (u: string) => ReactNode> = {
	intake: (u) => (
		<g fill="none"><path fill={`url(#${u}2)`} d="M17.75 3A3.25 3.25 0 0 1 21 6.25v11.5A3.25 3.25 0 0 1 17.75 21H6.25A3.25 3.25 0 0 1 3 17.75V6.25A3.25 3.25 0 0 1 6.25 3z" /><path fill={`url(#${u}0)`} d="M20.515 19.46A3.25 3.25 0 0 1 17.75 21H6.25a3.25 3.25 0 0 1-2.765-1.54l6.939-6.812l.135-.123a2.25 2.25 0 0 1 2.889.006l.128.117z" /><path fill={`url(#${u}1)`} d="M16 6a2 2 0 1 1 0 4a2 2 0 0 1 0-4" /><defs><linearGradient id={`${u}0`} x1="9.567" x2="11.594" y1="12.003" y2="21.477" gradientUnits="userSpaceOnUse"><stop stopColor="#b3e0ff" /><stop offset="1" stopColor="#8cd0ff" /></linearGradient><linearGradient id={`${u}1`} x1="15.2" x2="16.661" y1="5.556" y2="10.816" gradientUnits="userSpaceOnUse"><stop stopColor="#fdfdfd" /><stop offset="1" stopColor="#b3e0ff" /></linearGradient><radialGradient id={`${u}2`} cx="0" cy="0" r="1" gradientTransform="rotate(51.687 5.32 -7.765)scale(49.7729 45.2718)" gradientUnits="userSpaceOnUse"><stop offset=".338" stopColor="#0fafff" /><stop offset=".529" stopColor="#367af2" /></radialGradient></defs></g>
	),
	extract: (u) => (
		<g fill="none"><path fill={`url(#${u}6)`} d="M6.25 3A3.25 3.25 0 0 0 3 6.25v11.5A3.25 3.25 0 0 0 6.25 21h11.5A3.25 3.25 0 0 0 21 17.75V6.25A3.25 3.25 0 0 0 17.75 3z" /><path fill={`url(#${u}7)`} d="M7.75 9.25a1 1 0 1 0 0-2a1 1 0 0 0 0 2m3.5-1.75a.75.75 0 0 0 0 1.5h5.5a.75.75 0 0 0 0-1.5zm0 3.75a.75.75 0 1 0 0 1.5h5.5a.75.75 0 1 0 0-1.5zm-.75 4.5c0 .414.336.75.75.75h5.5a.75.75 0 1 0 0-1.5h-5.5a.75.75 0 0 0-.75.75M8.75 12a1 1 0 1 0-2 0a1 1 0 0 0 2 0m-1 4.75a1 1 0 1 0 0-2a1 1 0 0 0 0 2" /><path fill={`url(#${u}0)`} d="M6.25 3A3.25 3.25 0 0 0 3 6.25v11.5A3.25 3.25 0 0 0 6.25 21h11.5A3.25 3.25 0 0 0 21 17.75V6.25A3.25 3.25 0 0 0 17.75 3z" /><path fill={`url(#${u}1)`} d="M6.25 3A3.25 3.25 0 0 0 3 6.25v11.5A3.25 3.25 0 0 0 6.25 21h11.5A3.25 3.25 0 0 0 21 17.75V6.25A3.25 3.25 0 0 0 17.75 3z" /><path fill={`url(#${u}2)`} d="M6.25 3A3.25 3.25 0 0 0 3 6.25v11.5A3.25 3.25 0 0 0 6.25 21h11.5A3.25 3.25 0 0 0 21 17.75V6.25A3.25 3.25 0 0 0 17.75 3z" /><path fill={`url(#${u}3)`} d="M6.25 3A3.25 3.25 0 0 0 3 6.25v11.5A3.25 3.25 0 0 0 6.25 21h11.5A3.25 3.25 0 0 0 21 17.75V6.25A3.25 3.25 0 0 0 17.75 3z" /><path fill={`url(#${u}4)`} d="m22.783 10.213l-.766-.248a1.58 1.58 0 0 1-.998-.999l-.25-.764a.302.302 0 0 0-.57 0l-.248.764a1.58 1.58 0 0 1-.984.999l-.765.248a.302.302 0 0 0 0 .57l.765.249a1.58 1.58 0 0 1 1 1.002l.248.764a.302.302 0 0 0 .57 0l.249-.764a1.58 1.58 0 0 1 .999-.999l.765-.248a.302.302 0 0 0 0-.57z" /><path fill={`url(#${u}5)`} d="M15.088 6.412a2.84 2.84 0 0 0-1.347-.955l-1.378-.448a.544.544 0 0 1 0-1.025l1.378-.448A2.84 2.84 0 0 0 15.5 1.774l.011-.034l.448-1.377a.544.544 0 0 1 1.027 0l.447 1.377a2.84 2.84 0 0 0 1.799 1.796l1.377.448l.028.007a.544.544 0 0 1 0 1.025l-1.378.448a2.84 2.84 0 0 0-1.798 1.796l-.448 1.377l-.013.034a.544.544 0 0 1-1.013-.034l-.448-1.377a2.8 2.8 0 0 0-.45-.848" /><defs><radialGradient id={`${u}0`} cx="0" cy="0" r="1" gradientTransform="matrix(-4.09821 0 0 -2.04669 20.438 10.875)" gradientUnits="userSpaceOnUse"><stop stopColor="#4a43cb" /><stop offset="1" stopColor="#4a43cb" stopOpacity="0" /></radialGradient><radialGradient id={`${u}1`} cx="0" cy="0" r="1" gradientTransform="matrix(-5.66518 0 0 -2.82925 16.54 4.446)" gradientUnits="userSpaceOnUse"><stop stopColor="#4a43cb" /><stop offset="1" stopColor="#4a43cb" stopOpacity="0" /></radialGradient><radialGradient id={`${u}2`} cx="0" cy="0" r="1" gradientTransform="rotate(90.769 6.077 10.383)scale(5.98715 2.99004)" gradientUnits="userSpaceOnUse"><stop stopColor="#4a43cb" /><stop offset="1" stopColor="#4a43cb" stopOpacity="0" /></radialGradient><radialGradient id={`${u}3`} cx="0" cy="0" r="1" gradientTransform="matrix(.18303 2.72322 -1.36 .0914 20.317 11.277)" gradientUnits="userSpaceOnUse"><stop stopColor="#4a43cb" /><stop offset="1" stopColor="#4a43cb" stopOpacity="0" /></radialGradient><radialGradient id={`${u}4`} cx="0" cy="0" r="1" gradientTransform="rotate(63.379 13.445 2.187)scale(28.6137 22.2808)" gradientUnits="userSpaceOnUse"><stop offset=".718" stopColor="#ffcd0f" /><stop offset=".991" stopColor="#e67505" /></radialGradient><radialGradient id={`${u}5`} cx="0" cy="0" r="1" gradientTransform="rotate(61.2 19.574 -10.628)scale(38.6974 30.1328)" gradientUnits="userSpaceOnUse"><stop offset=".698" stopColor="#ffcd0f" /><stop offset=".991" stopColor="#e67505" /></radialGradient><linearGradient id={`${u}6`} x1="3.643" x2="16.065" y1="6.375" y2="19.281" gradientUnits="userSpaceOnUse"><stop stopColor="#0fafff" /><stop offset="1" stopColor="#2764e7" /></linearGradient><linearGradient id={`${u}7`} x1="8.817" x2="15.189" y1="7.981" y2="25.449" gradientUnits="userSpaceOnUse"><stop stopColor="#fff" /><stop offset="1" stopColor="#b3e0ff" /></linearGradient></defs></g>
	),
	detect: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M3 5.75A.75.75 0 0 1 3.75 5c2.663 0 5.258-.943 7.8-2.85a.75.75 0 0 1 .9 0C14.992 4.057 17.587 5 20.25 5a.75.75 0 0 1 .75.75V11c0 5.001-2.958 8.676-8.725 10.948a.75.75 0 0 1-.55 0C5.958 19.676 3 16 3 11z" /><path fill={`url(#${u}1)`} fillOpacity=".5" d="M3 5.75A.75.75 0 0 1 3.75 5c2.663 0 5.258-.943 7.8-2.85a.75.75 0 0 1 .9 0C14.992 4.057 17.587 5 20.25 5a.75.75 0 0 1 .75.75V11c0 5.001-2.958 8.676-8.725 10.948a.75.75 0 0 1-.55 0C5.958 19.676 3 16 3 11z" /><path fill={`url(#${u}2)`} d="M17.5 12a5.5 5.5 0 1 1 0 11a5.5 5.5 0 0 1 0-11" /><path fill={`url(#${u}3)`} fillRule="evenodd" d="M20.854 15.146a.5.5 0 0 1 0 .708l-4 4a.5.5 0 0 1-.708 0l-2-2a.5.5 0 0 1 .708-.708l1.646 1.647l3.646-3.647a.5.5 0 0 1 .708 0" clipRule="evenodd" /><defs><radialGradient id={`${u}0`} cx="0" cy="0" r="1" gradientTransform="rotate(54.497 6.945 -8.578)scale(47.5993 42.0478)" gradientUnits="userSpaceOnUse"><stop offset=".338" stopColor="#0fafff" /><stop offset=".529" stopColor="#367af2" /><stop offset=".682" stopColor="#5750e2" /><stop offset=".861" stopColor="#cc23d1" /></radialGradient><radialGradient id={`${u}1`} cx="0" cy="0" r="1" gradientTransform="matrix(0 8.125 -8.35714 0 17.786 18.875)" gradientUnits="userSpaceOnUse"><stop offset=".5" stopColor="#1e1868" /><stop offset="1" stopColor="#1e1868" stopOpacity="0" /></radialGradient><linearGradient id={`${u}2`} x1="12.393" x2="19.984" y1="14.063" y2="21.95" gradientUnits="userSpaceOnUse"><stop stopColor="#52d17c" /><stop offset="1" stopColor="#22918b" /></linearGradient><linearGradient id={`${u}3`} x1="15.313" x2="16.45" y1="15.51" y2="21.13" gradientUnits="userSpaceOnUse"><stop stopColor="#fff" /><stop offset="1" stopColor="#e3ffd9" /></linearGradient></defs></g>
	),
	lookup: (u) => (
		<g fill="none"><path fill={`url(#${u}2)`} d="M17 10a7 7 0 1 1-14 0a7 7 0 0 1 14 0" /><path fill={`url(#${u}3)`} d="M14.843 16.368a8 8 0 1 1 1.428-1.4l4.427 4.316a1 1 0 1 1-1.396 1.432zM16 10a6 6 0 1 0-12 0a6 6 0 0 0 12 0" /><path fill={`url(#${u}0)`} d="m20.783 10.213l-.766-.248a1.58 1.58 0 0 1-.998-.999l-.25-.764a.302.302 0 0 0-.57 0l-.248.764a1.58 1.58 0 0 1-.984.999l-.765.248a.302.302 0 0 0 0 .57l.765.249a1.58 1.58 0 0 1 1 1.002l.248.764a.302.302 0 0 0 .57 0l.249-.764a1.58 1.58 0 0 1 .999-.999l.765-.248a.302.302 0 0 0 0-.57z" /><path fill={`url(#${u}1)`} d="M13.088 6.412a2.84 2.84 0 0 0-1.347-.955l-1.378-.448a.544.544 0 0 1 0-1.025l1.378-.448A2.84 2.84 0 0 0 13.5 1.774l.011-.034l.448-1.377a.544.544 0 0 1 1.027 0l.447 1.377a2.84 2.84 0 0 0 1.799 1.796l1.377.448l.028.007a.544.544 0 0 1 0 1.025l-1.378.448a2.84 2.84 0 0 0-1.798 1.796l-.448 1.377l-.013.034a.544.544 0 0 1-1.013-.034l-.448-1.377a2.8 2.8 0 0 0-.45-.848" /><defs><radialGradient id={`${u}0`} cx="0" cy="0" r="1" gradientTransform="rotate(63.379 12.445 .567)scale(28.6137 22.2808)" gradientUnits="userSpaceOnUse"><stop offset=".718" stopColor="#ffcd0f" /><stop offset=".991" stopColor="#e67505" /></radialGradient><radialGradient id={`${u}1`} cx="0" cy="0" r="1" gradientTransform="rotate(61.2 18.574 -12.32)scale(38.6974 30.1328)" gradientUnits="userSpaceOnUse"><stop offset=".698" stopColor="#ffcd0f" /><stop offset=".991" stopColor="#e67505" /></radialGradient><linearGradient id={`${u}2`} x1="13.5" x2="3" y1="5.333" y2="17" gradientUnits="userSpaceOnUse"><stop stopColor="#fdfdfd" /><stop offset="1" stopColor="#b3e0ff" /></linearGradient><linearGradient id={`${u}3`} x1="3" x2="19" y1="19" y2="6" gradientUnits="userSpaceOnUse"><stop stopColor="#0094f0" /><stop offset="1" stopColor="#29c3ff" /></linearGradient></defs></g>
	),
	deep: (u) => (
		<g fill="none"><path fill={`url(#${u}3)`} d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2S2 6.477 2 12s4.477 10 10 10" /><path fill={`url(#${u}0)`} fillOpacity=".7" d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2S2 6.477 2 12s4.477 10 10 10" /><path fill={`url(#${u}1)`} fillOpacity=".2" d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2S2 6.477 2 12s4.477 10 10 10" /><path fill={`url(#${u}2)`} fillRule="evenodd" d="M9.115 2.422a9.6 9.6 0 0 0-.85 1.704c-.48 1.23-.839 2.723-1.05 4.374H2.63q-.272.725-.43 1.5h4.869a29 29 0 0 0 .088 5h-4.7q.247.78.61 1.5h4.298c.215 1.255.52 2.397.9 3.374c.246.63.53 1.205.85 1.704A10 10 0 0 0 12 22a10 10 0 0 0 2.885-.422a9.6 9.6 0 0 0 .85-1.704c.38-.977.685-2.119.9-3.374h4.298q.363-.72.61-1.5h-4.7a29 29 0 0 0 .088-5H21.8a10 10 0 0 0-.43-1.5h-4.586c-.21-1.651-.57-3.144-1.05-4.374a9.6 9.6 0 0 0-.85-1.704A10 10 0 0 0 12 2a10 10 0 0 0-2.885.422M8.73 8.5c.2-1.47.522-2.774.934-3.829c.359-.92.77-1.612 1.194-2.062C11.277 2.163 11.662 2 12 2s.723.163 1.143.609c.423.45.835 1.142 1.194 2.062c.412 1.055.734 2.36.934 3.829zM12 22c.339 0 .723-.163 1.143-.609c.424-.45.836-1.142 1.195-2.062c.316-.81.579-1.765.775-2.829H8.888c.196 1.064.46 2.02.775 2.829c.359.92.77 1.612 1.194 2.062c.42.446.805.609 1.143.609M8.5 12c0 1.048.06 2.055.167 3h6.668a27 27 0 0 0 .094-5H8.571a27 27 0 0 0-.072 2" clipRule="evenodd" /><path fill={`url(#${u}4)`} d="M22.5 13.01c-1.907-.172-3.434-1.286-4.115-1.87a.6.6 0 0 0-.77 0c-.681.584-2.209 1.698-4.115 1.87a.54.54 0 0 0-.5.523v3.5c0 4.223 4.094 5.716 4.873 5.962a.42.42 0 0 0 .254 0c.78-.246 4.873-1.74 4.873-5.962v-3.5a.54.54 0 0 0-.5-.522" /><defs><radialGradient id={`${u}0`} cx="0" cy="0" r="1" gradientTransform="translate(18.172 17.156)scale(-8.40145)" gradientUnits="userSpaceOnUse"><stop stopColor="#003580" /><stop offset="1" stopColor="#003580" stopOpacity="0" /></radialGradient><radialGradient id={`${u}1`} cx="0" cy="0" r="1" gradientTransform="rotate(37.278 -15.92 36.017)scale(13.1566 14.272)" gradientUnits="userSpaceOnUse"><stop offset=".412" stopColor="#1b44b1" /><stop offset="1" stopColor="#1b44b1" stopOpacity="0" /></radialGradient><radialGradient id={`${u}2`} cx="0" cy="0" r="1" gradientTransform="rotate(44.678 -11.527 30.798)scale(15.1197 16.1498)" gradientUnits="userSpaceOnUse"><stop offset=".445" stopColor="#3bd5ff" stopOpacity="0" /><stop offset=".815" stopColor="#3bd5ff" /></radialGradient><linearGradient id={`${u}3`} x1="6.444" x2="20.889" y1="5.333" y2="18.667" gradientUnits="userSpaceOnUse"><stop stopColor="#29c3ff" /><stop offset="1" stopColor="#2052cb" /></linearGradient><linearGradient id={`${u}4`} x1="14.875" x2="23.937" y1="11" y2="21.821" gradientUnits="userSpaceOnUse"><stop stopColor="#62be55" /><stop offset="1" stopColor="#1e794a" /></linearGradient></defs></g>
	),
	score: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M22 12c0 5.523-4.477 10-10 10S2 17.523 2 12S6.477 2 12 2s10 4.477 10 10" /><path fill={`url(#${u}4)`} d="M7.934 16.066a.75.75 0 1 1-1.06 1.06a7.25 7.25 0 0 1 6.798-12.181a.75.75 0 1 1-.344 1.46a5.75 5.75 0 0 0-5.393 9.661m9.954-6.924a.75.75 0 0 1 .955.46a7.25 7.25 0 0 1-1.716 7.525a.75.75 0 1 1-1.061-1.061a5.75 5.75 0 0 0 1.362-5.969a.75.75 0 0 1 .46-.955" /><path fill={`url(#${u}1)`} d="M7.934 16.066a.75.75 0 1 1-1.06 1.06a7.25 7.25 0 0 1 6.798-12.181a.75.75 0 1 1-.344 1.46a5.75 5.75 0 0 0-5.393 9.661m9.954-6.924a.75.75 0 0 1 .955.46a7.25 7.25 0 0 1-1.716 7.525a.75.75 0 1 1-1.061-1.061a5.75 5.75 0 0 0 1.362-5.969a.75.75 0 0 1 .46-.955" /><path fill={`url(#${u}2)`} d="M7.934 16.066a.75.75 0 1 1-1.06 1.06a7.25 7.25 0 0 1 6.798-12.181a.75.75 0 1 1-.344 1.46a5.75 5.75 0 0 0-5.393 9.661m9.954-6.924a.75.75 0 0 1 .955.46a7.25 7.25 0 0 1-1.716 7.525a.75.75 0 1 1-1.061-1.061a5.75 5.75 0 0 0 1.362-5.969a.75.75 0 0 1 .46-.955" /><path fill={`url(#${u}3)`} d="M15.88 6.667a.625.625 0 0 1 .961.761l-.129.25a425 425 0 0 1-1.416 2.713c-.4.758-.814 1.534-1.156 2.157c-.171.31-.326.586-.452.803a5 5 0 0 1-.319.5a1.875 1.875 0 0 1-2.941-2.327c.086-.109.244-.265.413-.425c.182-.173.414-.387.678-.625c.527-.476 1.188-1.058 1.833-1.62a370 370 0 0 1 2.314-2.003z" /><defs><linearGradient id={`${u}0`} x1="9.143" x2="16.805" y1="2" y2="20.922" gradientUnits="userSpaceOnUse"><stop stopColor="#f4f4f4" /><stop offset="1" stopColor="#cbcbcb" /></linearGradient><linearGradient id={`${u}1`} x1="8.5" x2="6.179" y1="14" y2="16.715" gradientUnits="userSpaceOnUse"><stop stopColor="#42b870" stopOpacity="0" /><stop offset=".58" stopColor="#42b870" /></linearGradient><linearGradient id={`${u}2`} x1="15.48" x2="17.818" y1="14.395" y2="16.714" gradientUnits="userSpaceOnUse"><stop stopColor="#e82c41" stopOpacity="0" /><stop offset=".563" stopColor="#e82c41" /></linearGradient><linearGradient id={`${u}3`} x1="10.023" x2="15.173" y1="6.517" y2="13.14" gradientUnits="userSpaceOnUse"><stop stopColor="#0fafff" /><stop offset="1" stopColor="#2764e7" /></linearGradient><radialGradient id={`${u}4`} cx="0" cy="0" r="1" gradientTransform="matrix(15.6599 0 0 23.6791 4.46 17.317)" gradientUnits="userSpaceOnUse"><stop stopColor="#42b870" /><stop offset=".501" stopColor="#ff921f" /><stop offset="1" stopColor="#e82c41" /></radialGradient></defs></g>
	),
	product: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M20 12.5v6.25a3.25 3.25 0 0 1-3.066 3.245L16.75 22h-9.5a3.25 3.25 0 0 1-3.245-3.066L4 18.75V12.5z" /><path fill={`url(#${u}4)`} d="M19.75 7c.69 0 1.25.56 1.25 1.25v3.5a1.25 1.25 0 0 1-1 1.225H4c-.57-.116-1-.62-1-1.225v-3.5C3 7.56 3.56 7 4.25 7z" /><path fill={`url(#${u}1)`} d="M11.25 22V12h1.5v10z" /><path fill={`url(#${u}2)`} d="M11.25 13V8h1.5v5z" /><path fill="#000" fillRule="evenodd" d="M9.5 8.5A3.25 3.25 0 1 1 12 3.173A3.25 3.25 0 1 1 14.5 8.5zM7.75 5.25a1.75 1.75 0 1 1 3.5 0V7H9.5a1.75 1.75 0 0 1-1.75-1.75m5 1.75h1.75a1.75 1.75 0 1 0-1.75-1.75z" clipRule="evenodd" /><path fill={`url(#${u}3)`} fillRule="evenodd" d="M9.5 8.5A3.25 3.25 0 1 1 12 3.173A3.25 3.25 0 1 1 14.5 8.5zM7.75 5.25a1.75 1.75 0 1 1 3.5 0V7H9.5a1.75 1.75 0 0 1-1.75-1.75m5 1.75h1.75a1.75 1.75 0 1 0-1.75-1.75z" clipRule="evenodd" /><defs><linearGradient id={`${u}0`} x1="10.98" x2="10.98" y1="25.733" y2="8.8" gradientUnits="userSpaceOnUse"><stop stopColor="#bb45ea" /><stop offset=".348" stopColor="#8b57ed" /><stop offset="1" stopColor="#5b2ab5" /></linearGradient><linearGradient id={`${u}1`} x1="11.25" x2="11.25" y1="6.375" y2="20.261" gradientUnits="userSpaceOnUse"><stop stopColor="#fb5937" /><stop offset="1" stopColor="#ffcd0f" /></linearGradient><linearGradient id={`${u}2`} x1="11.25" x2="11.25" y1="-13.429" y2="21.571" gradientUnits="userSpaceOnUse"><stop stopColor="#fb5937" /><stop offset="1" stopColor="#ffcd0f" /></linearGradient><linearGradient id={`${u}3`} x1="15.194" x2="11.905" y1="8.498" y2="-4.901" gradientUnits="userSpaceOnUse"><stop stopColor="#ff6f47" /><stop offset="1" stopColor="#ffcd0f" /></linearGradient><radialGradient id={`${u}4`} cx="0" cy="0" r="1" gradientTransform="matrix(23.183 0 0 9.33595 12 4.76)" gradientUnits="userSpaceOnUse"><stop offset=".196" stopColor="#5b2ab5" /><stop offset=".763" stopColor="#8b57ed" /><stop offset="1" stopColor="#bb45ea" /></radialGradient></defs></g>
	),
	asking_price: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M12 22c3.866 0 7-1.79 7-4v-2H5v2c0 2.21 3.134 4 7 4" /><ellipse cx="12" cy="16" fill={`url(#${u}1)`} rx="7" ry="4" /><path fill={`url(#${u}2)`} d="M12 17c3.866 0 7-1.79 7-4v-2H5v2c0 2.21 3.134 4 7 4" /><ellipse cx="12" cy="11" fill={`url(#${u}3)`} rx="7" ry="4" /><path fill={`url(#${u}4)`} d="M12 12c3.866 0 7-1.79 7-4V6H5v2c0 2.21 3.134 4 7 4" /><ellipse cx="12" cy="6" fill={`url(#${u}5)`} rx="7" ry="4" /><defs><linearGradient id={`${u}0`} x1="8.713" x2="10.841" y1="17.472" y2="22.442" gradientUnits="userSpaceOnUse"><stop stopColor="#ffa43d" /><stop offset="1" stopColor="#fb5937" /></linearGradient><linearGradient id={`${u}1`} x1="19.02" x2="11.741" y1="19.997" y2="9.577" gradientUnits="userSpaceOnUse"><stop stopColor="#ff8a69" /><stop offset="1" stopColor="#ffcd0f" /></linearGradient><linearGradient id={`${u}2`} x1="8.713" x2="10.841" y1="12.472" y2="17.442" gradientUnits="userSpaceOnUse"><stop stopColor="#ffa43d" /><stop offset="1" stopColor="#fb5937" /></linearGradient><linearGradient id={`${u}3`} x1="19.02" x2="11.741" y1="14.997" y2="4.577" gradientUnits="userSpaceOnUse"><stop stopColor="#ff8a69" /><stop offset="1" stopColor="#ffcd0f" /></linearGradient><linearGradient id={`${u}4`} x1="8.713" x2="10.841" y1="7.472" y2="12.442" gradientUnits="userSpaceOnUse"><stop stopColor="#ffa43d" /><stop offset="1" stopColor="#fb5937" /></linearGradient><linearGradient id={`${u}5`} x1="19.02" x2="11.741" y1="9.997" y2="-.423" gradientUnits="userSpaceOnUse"><stop stopColor="#ff8a69" /><stop offset="1" stopColor="#ffcd0f" /></linearGradient></defs></g>
	),
	seller_identity: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M17.754 14a2.25 2.25 0 0 1 2.249 2.249v.918a2.75 2.75 0 0 1-.513 1.6C17.945 20.93 15.42 22 12 22s-5.944-1.072-7.486-3.236a2.75 2.75 0 0 1-.51-1.596v-.92A2.25 2.25 0 0 1 6.251 14z" /><path fill={`url(#${u}1)`} d="M17.754 14a2.25 2.25 0 0 1 2.249 2.249v.918a2.75 2.75 0 0 1-.513 1.6C17.945 20.93 15.42 22 12 22s-5.944-1.072-7.486-3.236a2.75 2.75 0 0 1-.51-1.596v-.92A2.25 2.25 0 0 1 6.251 14z" /><path fill={`url(#${u}2)`} d="M12 2.005a5 5 0 1 1 0 10a5 5 0 0 1 0-10" /><defs><linearGradient id={`${u}0`} x1="7.808" x2="10.394" y1="15.064" y2="23.319" gradientUnits="userSpaceOnUse"><stop offset=".125" stopColor="#9c6cfe" /><stop offset="1" stopColor="#7a41dc" /></linearGradient><linearGradient id={`${u}1`} x1="12.003" x2="15.623" y1="13.047" y2="26.573" gradientUnits="userSpaceOnUse"><stop stopColor="#885edb" stopOpacity="0" /><stop offset="1" stopColor="#e362f8" /></linearGradient><linearGradient id={`${u}2`} x1="9.379" x2="14.475" y1="3.334" y2="11.472" gradientUnits="userSpaceOnUse"><stop offset=".125" stopColor="#9c6cfe" /><stop offset="1" stopColor="#7a41dc" /></linearGradient></defs></g>
	),
	payment_method: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M15 14h6v3.75A3.25 3.25 0 0 1 17.75 21H15z" /><path fill={`url(#${u}1)`} d="M3 5.25A2.25 2.25 0 0 1 5.25 3h9.5A2.25 2.25 0 0 1 17 5.25V21H6.25A3.25 3.25 0 0 1 3 17.75z" /><path fill={`url(#${u}2)`} d="M6.5 7.75A.75.75 0 0 1 7.25 7h5.5a.75.75 0 0 1 0 1.5h-5.5a.75.75 0 0 1-.75-.75" /><path fill={`url(#${u}3)`} d="M6.5 7.75A.75.75 0 0 1 7.25 7h5.5a.75.75 0 0 1 0 1.5h-5.5a.75.75 0 0 1-.75-.75" /><path fill={`url(#${u}2)`} d="M6.5 11.75a.75.75 0 0 1 .75-.75h5.5a.75.75 0 0 1 0 1.5h-5.5a.75.75 0 0 1-.75-.75" /><path fill={`url(#${u}3)`} d="M6.5 11.75a.75.75 0 0 1 .75-.75h5.5a.75.75 0 0 1 0 1.5h-5.5a.75.75 0 0 1-.75-.75" /><path fill={`url(#${u}2)`} d="M6.5 15.75a.75.75 0 0 1 .75-.75h3a.75.75 0 0 1 0 1.5h-3a.75.75 0 0 1-.75-.75" /><path fill={`url(#${u}3)`} d="M6.5 15.75a.75.75 0 0 1 .75-.75h3a.75.75 0 0 1 0 1.5h-3a.75.75 0 0 1-.75-.75" /><defs><linearGradient id={`${u}0`} x1="21" x2="15.346" y1="16.8" y2="18.199" gradientUnits="userSpaceOnUse"><stop stopColor="#fe8401" /><stop offset="1" stopColor="#ca6407" /></linearGradient><linearGradient id={`${u}1`} x1="5.545" x2="11.378" y1="3.643" y2="20.965" gradientUnits="userSpaceOnUse"><stop stopColor="#ffe06b" /><stop offset=".645" stopColor="#ffb357" /><stop offset="1" stopColor="#ff921f" /></linearGradient><linearGradient id={`${u}2`} x1="5.6" x2="6.383" y1="15" y2="17.818" gradientUnits="userSpaceOnUse"><stop stopColor="#ff921f" /><stop offset="1" stopColor="#ca6407" /></linearGradient><linearGradient id={`${u}3`} x1="5.1" x2="14.641" y1="7" y2="15.436" gradientUnits="userSpaceOnUse"><stop stopColor="#ff921f" /><stop offset="1" stopColor="#ca6407" /></linearGradient></defs></g>
	),
	analysis: (u) => (
		<g fill="none"><path fill={`url(#${u}6)`} d="M6.25 3A3.25 3.25 0 0 0 3 6.25v11.5A3.25 3.25 0 0 0 6.25 21h11.5A3.25 3.25 0 0 0 21 17.75V6.25A3.25 3.25 0 0 0 17.75 3z" /><path fill={`url(#${u}7)`} d="M7.75 9.25a1 1 0 1 0 0-2a1 1 0 0 0 0 2m3.5-1.75a.75.75 0 0 0 0 1.5h5.5a.75.75 0 0 0 0-1.5zm0 3.75a.75.75 0 1 0 0 1.5h5.5a.75.75 0 1 0 0-1.5zm-.75 4.5c0 .414.336.75.75.75h5.5a.75.75 0 1 0 0-1.5h-5.5a.75.75 0 0 0-.75.75M8.75 12a1 1 0 1 0-2 0a1 1 0 0 0 2 0m-1 4.75a1 1 0 1 0 0-2a1 1 0 0 0 0 2" /><path fill={`url(#${u}0)`} d="M6.25 3A3.25 3.25 0 0 0 3 6.25v11.5A3.25 3.25 0 0 0 6.25 21h11.5A3.25 3.25 0 0 0 21 17.75V6.25A3.25 3.25 0 0 0 17.75 3z" /><path fill={`url(#${u}1)`} d="M6.25 3A3.25 3.25 0 0 0 3 6.25v11.5A3.25 3.25 0 0 0 6.25 21h11.5A3.25 3.25 0 0 0 21 17.75V6.25A3.25 3.25 0 0 0 17.75 3z" /><path fill={`url(#${u}2)`} d="M6.25 3A3.25 3.25 0 0 0 3 6.25v11.5A3.25 3.25 0 0 0 6.25 21h11.5A3.25 3.25 0 0 0 21 17.75V6.25A3.25 3.25 0 0 0 17.75 3z" /><path fill={`url(#${u}3)`} d="M6.25 3A3.25 3.25 0 0 0 3 6.25v11.5A3.25 3.25 0 0 0 6.25 21h11.5A3.25 3.25 0 0 0 21 17.75V6.25A3.25 3.25 0 0 0 17.75 3z" /><path fill={`url(#${u}4)`} d="m22.783 10.213l-.766-.248a1.58 1.58 0 0 1-.998-.999l-.25-.764a.302.302 0 0 0-.57 0l-.248.764a1.58 1.58 0 0 1-.984.999l-.765.248a.302.302 0 0 0 0 .57l.765.249a1.58 1.58 0 0 1 1 1.002l.248.764a.302.302 0 0 0 .57 0l.249-.764a1.58 1.58 0 0 1 .999-.999l.765-.248a.302.302 0 0 0 0-.57z" /><path fill={`url(#${u}5)`} d="M15.088 6.412a2.84 2.84 0 0 0-1.347-.955l-1.378-.448a.544.544 0 0 1 0-1.025l1.378-.448A2.84 2.84 0 0 0 15.5 1.774l.011-.034l.448-1.377a.544.544 0 0 1 1.027 0l.447 1.377a2.84 2.84 0 0 0 1.799 1.796l1.377.448l.028.007a.544.544 0 0 1 0 1.025l-1.378.448a2.84 2.84 0 0 0-1.798 1.796l-.448 1.377l-.013.034a.544.544 0 0 1-1.013-.034l-.448-1.377a2.8 2.8 0 0 0-.45-.848" /><defs><radialGradient id={`${u}0`} cx="0" cy="0" r="1" gradientTransform="matrix(-4.09821 0 0 -2.04669 20.438 10.875)" gradientUnits="userSpaceOnUse"><stop stopColor="#4a43cb" /><stop offset="1" stopColor="#4a43cb" stopOpacity="0" /></radialGradient><radialGradient id={`${u}1`} cx="0" cy="0" r="1" gradientTransform="matrix(-5.66518 0 0 -2.82925 16.54 4.446)" gradientUnits="userSpaceOnUse"><stop stopColor="#4a43cb" /><stop offset="1" stopColor="#4a43cb" stopOpacity="0" /></radialGradient><radialGradient id={`${u}2`} cx="0" cy="0" r="1" gradientTransform="rotate(90.769 6.077 10.383)scale(5.98715 2.99004)" gradientUnits="userSpaceOnUse"><stop stopColor="#4a43cb" /><stop offset="1" stopColor="#4a43cb" stopOpacity="0" /></radialGradient><radialGradient id={`${u}3`} cx="0" cy="0" r="1" gradientTransform="matrix(.18303 2.72322 -1.36 .0914 20.317 11.277)" gradientUnits="userSpaceOnUse"><stop stopColor="#4a43cb" /><stop offset="1" stopColor="#4a43cb" stopOpacity="0" /></radialGradient><radialGradient id={`${u}4`} cx="0" cy="0" r="1" gradientTransform="rotate(63.379 13.445 2.187)scale(28.6137 22.2808)" gradientUnits="userSpaceOnUse"><stop offset=".718" stopColor="#ffcd0f" /><stop offset=".991" stopColor="#e67505" /></radialGradient><radialGradient id={`${u}5`} cx="0" cy="0" r="1" gradientTransform="rotate(61.2 19.574 -10.628)scale(38.6974 30.1328)" gradientUnits="userSpaceOnUse"><stop offset=".698" stopColor="#ffcd0f" /><stop offset=".991" stopColor="#e67505" /></radialGradient><linearGradient id={`${u}6`} x1="3.643" x2="16.065" y1="6.375" y2="19.281" gradientUnits="userSpaceOnUse"><stop stopColor="#0fafff" /><stop offset="1" stopColor="#2764e7" /></linearGradient><linearGradient id={`${u}7`} x1="8.817" x2="15.189" y1="7.981" y2="25.449" gradientUnits="userSpaceOnUse"><stop stopColor="#fff" /><stop offset="1" stopColor="#b3e0ff" /></linearGradient></defs></g>
	),
	gauge: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M22 12c0 5.523-4.477 10-10 10S2 17.523 2 12S6.477 2 12 2s10 4.477 10 10" /><path fill={`url(#${u}4)`} d="M7.934 16.066a.75.75 0 1 1-1.06 1.06a7.25 7.25 0 0 1 6.798-12.181a.75.75 0 1 1-.344 1.46a5.75 5.75 0 0 0-5.393 9.661m9.954-6.924a.75.75 0 0 1 .955.46a7.25 7.25 0 0 1-1.716 7.525a.75.75 0 1 1-1.061-1.061a5.75 5.75 0 0 0 1.362-5.969a.75.75 0 0 1 .46-.955" /><path fill={`url(#${u}1)`} d="M7.934 16.066a.75.75 0 1 1-1.06 1.06a7.25 7.25 0 0 1 6.798-12.181a.75.75 0 1 1-.344 1.46a5.75 5.75 0 0 0-5.393 9.661m9.954-6.924a.75.75 0 0 1 .955.46a7.25 7.25 0 0 1-1.716 7.525a.75.75 0 1 1-1.061-1.061a5.75 5.75 0 0 0 1.362-5.969a.75.75 0 0 1 .46-.955" /><path fill={`url(#${u}2)`} d="M7.934 16.066a.75.75 0 1 1-1.06 1.06a7.25 7.25 0 0 1 6.798-12.181a.75.75 0 1 1-.344 1.46a5.75 5.75 0 0 0-5.393 9.661m9.954-6.924a.75.75 0 0 1 .955.46a7.25 7.25 0 0 1-1.716 7.525a.75.75 0 1 1-1.061-1.061a5.75 5.75 0 0 0 1.362-5.969a.75.75 0 0 1 .46-.955" /><path fill={`url(#${u}3)`} d="M15.88 6.667a.625.625 0 0 1 .961.761l-.129.25a425 425 0 0 1-1.416 2.713c-.4.758-.814 1.534-1.156 2.157c-.171.31-.326.586-.452.803a5 5 0 0 1-.319.5a1.875 1.875 0 0 1-2.941-2.327c.086-.109.244-.265.413-.425c.182-.173.414-.387.678-.625c.527-.476 1.188-1.058 1.833-1.62a370 370 0 0 1 2.314-2.003z" /><defs><linearGradient id={`${u}0`} x1="9.143" x2="16.805" y1="2" y2="20.922" gradientUnits="userSpaceOnUse"><stop stopColor="#f4f4f4" /><stop offset="1" stopColor="#cbcbcb" /></linearGradient><linearGradient id={`${u}1`} x1="8.5" x2="6.179" y1="14" y2="16.715" gradientUnits="userSpaceOnUse"><stop stopColor="#42b870" stopOpacity="0" /><stop offset=".58" stopColor="#42b870" /></linearGradient><linearGradient id={`${u}2`} x1="15.48" x2="17.818" y1="14.395" y2="16.714" gradientUnits="userSpaceOnUse"><stop stopColor="#e82c41" stopOpacity="0" /><stop offset=".563" stopColor="#e82c41" /></linearGradient><linearGradient id={`${u}3`} x1="10.023" x2="15.173" y1="6.517" y2="13.14" gradientUnits="userSpaceOnUse"><stop stopColor="#0fafff" /><stop offset="1" stopColor="#2764e7" /></linearGradient><radialGradient id={`${u}4`} cx="0" cy="0" r="1" gradientTransform="matrix(15.6599 0 0 23.6791 4.46 17.317)" gradientUnits="userSpaceOnUse"><stop stopColor="#42b870" /><stop offset=".501" stopColor="#ff921f" /><stop offset="1" stopColor="#e82c41" /></radialGradient></defs></g>
	),
	image: (u) => (
		<g fill="none"><path fill={`url(#${u}2)`} d="M17.75 3A3.25 3.25 0 0 1 21 6.25v11.5A3.25 3.25 0 0 1 17.75 21H6.25A3.25 3.25 0 0 1 3 17.75V6.25A3.25 3.25 0 0 1 6.25 3z" /><path fill={`url(#${u}0)`} d="M20.515 19.46A3.25 3.25 0 0 1 17.75 21H6.25a3.25 3.25 0 0 1-2.765-1.54l6.939-6.812l.135-.123a2.25 2.25 0 0 1 2.889.006l.128.117z" /><path fill={`url(#${u}1)`} d="M16 6a2 2 0 1 1 0 4a2 2 0 0 1 0-4" /><defs><linearGradient id={`${u}0`} x1="9.567" x2="11.594" y1="12.003" y2="21.477" gradientUnits="userSpaceOnUse"><stop stopColor="#b3e0ff" /><stop offset="1" stopColor="#8cd0ff" /></linearGradient><linearGradient id={`${u}1`} x1="15.2" x2="16.661" y1="5.556" y2="10.816" gradientUnits="userSpaceOnUse"><stop stopColor="#fdfdfd" /><stop offset="1" stopColor="#b3e0ff" /></linearGradient><radialGradient id={`${u}2`} cx="0" cy="0" r="1" gradientTransform="rotate(51.687 5.32 -7.765)scale(49.7729 45.2718)" gradientUnits="userSpaceOnUse"><stop offset=".338" stopColor="#0fafff" /><stop offset=".529" stopColor="#367af2" /></radialGradient></defs></g>
	),
	mic: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="m19.25 11.742l-.008-.119l-.001-.008a1 1 0 0 0-1.991.135v.498l-.004.21a5 5 0 0 1-4.996 4.792h-.497l-.212-.004A5 5 0 0 1 6.75 12.25v-.508l-.008-.119l-.001-.008a1 1 0 0 0-1.991.135v.5l.004.24v.005A7 7 0 0 0 11 19.21v2.048l.008.119l.001.008A1 1 0 0 0 13 21.25v-2.04a7 7 0 0 0 6.25-6.96z" /><path fill={`url(#${u}1)`} d="M12 2a4 4 0 0 1 4 4v6a4 4 0 0 1-8 0V6a4 4 0 0 1 4-4" /><defs><linearGradient id={`${u}0`} x1="4.75" x2="12.11" y1="5.813" y2="23.184" gradientUnits="userSpaceOnUse"><stop stopColor="#cad2d9" /><stop offset="1" stopColor="#70777d" /></linearGradient><linearGradient id={`${u}1`} x1="6" x2="13.346" y1="-1.182" y2="23.828" gradientUnits="userSpaceOnUse"><stop stopColor="#0fafff" /><stop offset="1" stopColor="#cc23d1" /></linearGradient></defs></g>
	),
	link: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M9 7a1 1 0 0 1 .117 1.993L9 9H7a3 3 0 0 0-.176 5.995L7 15h2a1 1 0 0 1 .117 1.993L9 17H7a5 5 0 0 1-.217-9.995L7 7zm8 0a5 5 0 0 1 .217 9.995L17 17h-2a1 1 0 0 1-.117-1.993L15 15h2a3 3 0 0 0 .176-5.995L17 9h-2a1 1 0 0 1-.117-1.993L15 7zM7 11h10a1 1 0 0 1 .117 1.993L17 13H7a1 1 0 0 1-.117-1.993zh10z" /><defs><linearGradient id={`${u}0`} x1="-4.429" x2="3.504" y1="2.625" y2="26.481" gradientUnits="userSpaceOnUse"><stop stopColor="#36dff1" /><stop offset="1" stopColor="#2764e7" /></linearGradient></defs></g>
	),
	mail: (u) => (
		<g fill="none"><path fill="#367af2" d="M22 7.5v9.25a3.25 3.25 0 0 1-3.065 3.245L18.75 20H5.25a3.25 3.25 0 0 1-3.245-3.066L2 16.75V7.5l9.652 5.056a.75.75 0 0 0 .696 0z" /><path fill={`url(#${u}0)`} d="M22 7.5v9.25a3.25 3.25 0 0 1-3.065 3.245L18.75 20H5.25a3.25 3.25 0 0 1-3.245-3.066L2 16.75V7.5l9.652 5.056a.75.75 0 0 0 .696 0z" /><path fill={`url(#${u}1)`} d="M22 7.5v9.25a3.25 3.25 0 0 1-3.065 3.245L18.75 20H5.25a3.25 3.25 0 0 1-3.245-3.066L2 16.75V7.5l9.652 5.056a.75.75 0 0 0 .696 0z" /><path fill={`url(#${u}2)`} fillOpacity=".75" d="M22 7.5v9.25a3.25 3.25 0 0 1-3.065 3.245L18.75 20H5.25a3.25 3.25 0 0 1-3.245-3.066L2 16.75V7.5l9.652 5.056a.75.75 0 0 0 .696 0z" /><path fill={`url(#${u}3)`} fillOpacity=".7" d="M22 7.5v9.25a3.25 3.25 0 0 1-3.065 3.245L18.75 20H5.25a3.25 3.25 0 0 1-3.245-3.066L2 16.75V7.5l9.652 5.056a.75.75 0 0 0 .696 0z" /><path fill={`url(#${u}4)`} d="m2 7.86l9.652 5.056a.75.75 0 0 0 .696 0L22 7.86v-.61A3.25 3.25 0 0 0 18.75 4H5.25A3.25 3.25 0 0 0 2 7.25z" /><defs><linearGradient id={`${u}0`} x1="14.539" x2="20.005" y1="9.95" y2="20.515" gradientUnits="userSpaceOnUse"><stop offset=".199" stopColor="#0094f0" stopOpacity="0" /><stop offset=".431" stopColor="#0094f0" /></linearGradient><linearGradient id={`${u}1`} x1="9.143" x2="3.828" y1="8.816" y2="20.865" gradientUnits="userSpaceOnUse"><stop offset=".191" stopColor="#0094f0" stopOpacity="0" /><stop offset=".431" stopColor="#0094f0" /></linearGradient><linearGradient id={`${u}2`} x1="17.273" x2="18.143" y1="14.957" y2="21.151" gradientUnits="userSpaceOnUse"><stop stopColor="#2764e7" stopOpacity="0" /><stop offset="1" stopColor="#2764e7" /></linearGradient><linearGradient id={`${u}3`} x1="15.095" x2="16.681" y1="9.035" y2="21.643" gradientUnits="userSpaceOnUse"><stop offset=".533" stopColor="#ff6ce8" stopOpacity="0" /><stop offset="1" stopColor="#ff6ce8" /></linearGradient><linearGradient id={`${u}4`} x1="7.942" x2="13.98" y1="1.151" y2="17.089" gradientUnits="userSpaceOnUse"><stop stopColor="#6ce0ff" /><stop offset=".462" stopColor="#29c3ff" /><stop offset="1" stopColor="#4894fe" /></linearGradient></defs></g>
	),
	chat: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M12 2c5.523 0 10 4.477 10 10s-4.477 10-10 10a9.96 9.96 0 0 1-4.644-1.142l-4.29 1.117a.85.85 0 0 1-1.037-1.036l1.116-4.289A9.96 9.96 0 0 1 2 12C2 6.477 6.477 2 12 2" /><path fill={`url(#${u}1)`} d="M13.252 13H8.75l-.102.007a.75.75 0 0 0 0 1.486l.102.007h4.502l.101-.007a.75.75 0 0 0 0-1.486zm1.998-3.5h-6.5l-.102.007a.75.75 0 0 0 0 1.486L8.75 11h6.5l.102-.007a.75.75 0 0 0 0-1.486z" /><defs><linearGradient id={`${u}0`} x1="2.714" x2="20.178" y1="5.751" y2="35.521" gradientUnits="userSpaceOnUse"><stop stopColor="#0fafff" /><stop offset="1" stopColor="#cc23d1" /></linearGradient><linearGradient id={`${u}1`} x1="8.7" x2="9.227" y1="9.588" y2="15.025" gradientUnits="userSpaceOnUse"><stop stopColor="#fdfdfd" /><stop offset="1" stopColor="#cceaff" /></linearGradient></defs></g>
	),
	list: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M6.25 3A3.25 3.25 0 0 0 3 6.25v11.5A3.25 3.25 0 0 0 6.25 21h11.5A3.25 3.25 0 0 0 21 17.75V6.25A3.25 3.25 0 0 0 17.75 3z" /><path fill={`url(#${u}1)`} d="M7.75 9.25a1 1 0 1 0 0-2a1 1 0 0 0 0 2m3.5-1.75a.75.75 0 0 0 0 1.5h5.5a.75.75 0 0 0 0-1.5zm0 3.75a.75.75 0 1 0 0 1.5h5.5a.75.75 0 1 0 0-1.5zm-.75 4.5c0 .414.336.75.75.75h5.5a.75.75 0 1 0 0-1.5h-5.5a.75.75 0 0 0-.75.75M8.75 12a1 1 0 1 0-2 0a1 1 0 0 0 2 0m-1 4.75a1 1 0 1 0 0-2a1 1 0 0 0 0 2" /><defs><linearGradient id={`${u}0`} x1="3.643" x2="16.065" y1="6.375" y2="19.281" gradientUnits="userSpaceOnUse"><stop stopColor="#0fafff" /><stop offset="1" stopColor="#2764e7" /></linearGradient><linearGradient id={`${u}1`} x1="8.817" x2="15.189" y1="7.981" y2="25.449" gradientUnits="userSpaceOnUse"><stop stopColor="#fff" /><stop offset="1" stopColor="#b3e0ff" /></linearGradient></defs></g>
	),
	globe: (u) => (
		<g fill="none"><path fill={`url(#${u}1)`} d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2S2 6.477 2 12s4.477 10 10 10" /><path fill={`url(#${u}0)`} fillRule="evenodd" d="M9.115 2.422a9.6 9.6 0 0 0-.85 1.704c-.48 1.23-.838 2.723-1.049 4.374H2.63q-.271.725-.43 1.5h4.87a29 29 0 0 0 .088 5h-4.7q.246.78.61 1.5h4.297c.215 1.255.52 2.397.9 3.374c.246.63.53 1.205.85 1.704A10 10 0 0 0 12 22a10 10 0 0 0 2.885-.422a9.6 9.6 0 0 0 .85-1.704c.38-.977.685-2.119.9-3.374h4.298q.364-.72.61-1.5h-4.7a29 29 0 0 0 .088-5h4.87a10 10 0 0 0-.43-1.5h-4.587c-.21-1.651-.57-3.144-1.05-4.374a9.6 9.6 0 0 0-.849-1.704A10 10 0 0 0 12 2a10 10 0 0 0-2.885.422M8.73 8.5c.2-1.47.522-2.774.934-3.829c.36-.92.77-1.612 1.194-2.062C11.278 2.163 11.663 2 12 2s.723.163 1.143.609c.423.45.835 1.142 1.194 2.062c.412 1.055.734 2.36.934 3.829zM12 22c.338 0 .723-.163 1.143-.609c.423-.45.835-1.142 1.194-2.062c.316-.81.58-1.765.775-2.829H8.888c.196 1.064.46 2.02.775 2.829c.36.92.77 1.612 1.194 2.062c.42.446.805.609 1.143.609M8.5 12c0 1.048.058 2.055.166 3h6.668a27 27 0 0 0 .094-5H8.573a27 27 0 0 0-.073 2" clipRule="evenodd" /><defs><radialGradient id={`${u}0`} cx="0" cy="0" r="1" gradientTransform="rotate(224.662 12.654 4.738)scale(16.0089 16.0078)" gradientUnits="userSpaceOnUse"><stop stopColor="#25a2f0" /><stop offset=".974" stopColor="#3bd5ff" /></radialGradient><linearGradient id={`${u}1`} x1="6.444" x2="20.889" y1="5.333" y2="18.667" gradientUnits="userSpaceOnUse"><stop stopColor="#29c3ff" /><stop offset="1" stopColor="#2052cb" /></linearGradient></defs></g>
	),
	scan: (u) => (
		<g fill="none"><path fill="#212121" d="M6.75 8a1 1 0 0 1 1-1h8.5a1 1 0 0 1 1 1v1.5a1 1 0 1 1-2 0V9H13v6h1.25a1 1 0 1 1 0 2h-4.5a1 1 0 1 1 0-2H11V9H8.75v.5a1 1 0 1 1-2 0z" /><path fill={`url(#${u}0)`} d="M6.75 8a1 1 0 0 1 1-1h8.5a1 1 0 0 1 1 1v1.5a1 1 0 1 1-2 0V9H13v6h1.25a1 1 0 1 1 0 2h-4.5a1 1 0 1 1 0-2H11V9H8.75v.5a1 1 0 1 1-2 0z" /><path fill={`url(#${u}1)`} fillRule="evenodd" d="M4.5 4a.5.5 0 0 0-.5.5V8a1 1 0 0 1-2 0V4.5A2.5 2.5 0 0 1 4.5 2H8a1 1 0 0 1 0 2zM15 3a1 1 0 0 1 1-1h3.5A2.5 2.5 0 0 1 22 4.5V8a1 1 0 1 1-2 0V4.5a.5.5 0 0 0-.5-.5H16a1 1 0 0 1-1-1M3 15a1 1 0 0 1 1 1v3.5a.5.5 0 0 0 .5.5H8a1 1 0 1 1 0 2H4.5A2.5 2.5 0 0 1 2 19.5V16a1 1 0 0 1 1-1m18 0a1 1 0 0 1 1 1v3.5a2.5 2.5 0 0 1-2.5 2.5H16a1 1 0 1 1 0-2h3.5a.5.5 0 0 0 .5-.5V16a1 1 0 0 1 1-1" clipRule="evenodd" /><defs><linearGradient id={`${u}0`} x1="5.824" x2="16.468" y1="5.75" y2="18.126" gradientUnits="userSpaceOnUse"><stop stopColor="#0094f0" /><stop offset=".535" stopColor="#0078d4" /><stop offset="1" stopColor="#0067bf" /></linearGradient><linearGradient id={`${u}1`} x1="1.21" x2="16.893" y1=".325" y2="25.659" gradientUnits="userSpaceOnUse"><stop offset=".015" stopColor="#3dcbff" /><stop offset="1" stopColor="#0094f0" /></linearGradient></defs></g>
	),
	shieldok: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M3 5.75A.75.75 0 0 1 3.75 5c2.663 0 5.258-.943 7.8-2.85a.75.75 0 0 1 .9 0C14.992 4.057 17.587 5 20.25 5a.75.75 0 0 1 .75.75V11c0 5.001-2.958 8.676-8.725 10.948a.75.75 0 0 1-.55 0C5.958 19.676 3 16 3 11z" /><path fill={`url(#${u}1)`} fillOpacity=".5" d="M3 5.75A.75.75 0 0 1 3.75 5c2.663 0 5.258-.943 7.8-2.85a.75.75 0 0 1 .9 0C14.992 4.057 17.587 5 20.25 5a.75.75 0 0 1 .75.75V11c0 5.001-2.958 8.676-8.725 10.948a.75.75 0 0 1-.55 0C5.958 19.676 3 16 3 11z" /><path fill={`url(#${u}2)`} d="M17.5 12a5.5 5.5 0 1 1 0 11a5.5 5.5 0 0 1 0-11" /><path fill={`url(#${u}3)`} fillRule="evenodd" d="M20.854 15.146a.5.5 0 0 1 0 .708l-4 4a.5.5 0 0 1-.708 0l-2-2a.5.5 0 0 1 .708-.708l1.646 1.647l3.646-3.647a.5.5 0 0 1 .708 0" clipRule="evenodd" /><defs><radialGradient id={`${u}0`} cx="0" cy="0" r="1" gradientTransform="rotate(54.497 6.945 -8.578)scale(47.5993 42.0478)" gradientUnits="userSpaceOnUse"><stop offset=".338" stopColor="#0fafff" /><stop offset=".529" stopColor="#367af2" /><stop offset=".682" stopColor="#5750e2" /><stop offset=".861" stopColor="#cc23d1" /></radialGradient><radialGradient id={`${u}1`} cx="0" cy="0" r="1" gradientTransform="matrix(0 8.125 -8.35714 0 17.786 18.875)" gradientUnits="userSpaceOnUse"><stop offset=".5" stopColor="#1e1868" /><stop offset="1" stopColor="#1e1868" stopOpacity="0" /></radialGradient><linearGradient id={`${u}2`} x1="12.393" x2="19.984" y1="14.063" y2="21.95" gradientUnits="userSpaceOnUse"><stop stopColor="#52d17c" /><stop offset="1" stopColor="#22918b" /></linearGradient><linearGradient id={`${u}3`} x1="15.313" x2="16.45" y1="15.51" y2="21.13" gradientUnits="userSpaceOnUse"><stop stopColor="#fff" /><stop offset="1" stopColor="#e3ffd9" /></linearGradient></defs></g>
	),
	urgent: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M14.25 18.75a2.25 2.25 0 1 1-4.5 0a2.25 2.25 0 0 1 4.5 0" /><path fill={`url(#${u}1)`} d="M6.711 6.515a5.824 5.824 0 0 1 7.6 2.746l.098.209l1.288 2.892l1.698 1.47c.093.08.173.173.266.324l.059.115a1.25 1.25 0 0 1-.637 1.649L6.756 20.49A1.25 1.25 0 0 1 5 19.347l-.001-2.343l-1.242-2.791A5.82 5.82 0 0 1 6.71 6.515" /><path fill={`url(#${u}2)`} d="M15.861 2.094c2.086 1.14 3.652 2.602 4.682 4.387s1.515 3.872 1.459 6.248a.75.75 0 0 1-1.5-.036c.05-2.111-.372-3.927-1.258-5.462c-.886-1.536-2.249-2.809-4.102-3.821a.75.75 0 1 1 .72-1.316m-.237 3.6c.967.527 1.742 1.295 2.316 2.29c.574.994.851 2.049.824 3.15a.75.75 0 1 1-1.5-.037c.02-.821-.185-1.604-.623-2.364s-1.014-1.328-1.735-1.722a.75.75 0 0 1 .718-1.317" /><defs><linearGradient id={`${u}0`} x1="11.438" x2="12.756" y1="18.188" y2="21" gradientUnits="userSpaceOnUse"><stop stopColor="#eb4824" /><stop offset="1" stopColor="#ffcd0f" stopOpacity=".988" /></linearGradient><linearGradient id={`${u}1`} x1="17.259" x2="4.822" y1="16.64" y2="8.252" gradientUnits="userSpaceOnUse"><stop stopColor="#ff6f47" /><stop offset="1" stopColor="#ffcd0f" /></linearGradient><linearGradient id={`${u}2`} x1="16.296" x2="20.981" y1="3.525" y2="14.356" gradientUnits="userSpaceOnUse"><stop offset=".125" stopColor="#9c6cfe" /><stop offset="1" stopColor="#5b2ab5" /></linearGradient></defs></g>
	),
	flag: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M4.5 21.25V15.5H3.007L3 21.25l.007.102A.75.75 0 0 0 3.75 22l.102-.007a.75.75 0 0 0 .648-.743" /><path fill={`url(#${u}1)`} d="M3.75 2.998a.75.75 0 0 0-.75.75V16a.5.5 0 0 0 .5.5h16.754a.75.75 0 0 0 .6-1.2L16.69 9.75l4.164-5.552a.75.75 0 0 0-.6-1.2z" /><defs><linearGradient id={`${u}0`} x1="4.5" x2="4.069" y1="24.089" y2="15.729" gradientUnits="userSpaceOnUse"><stop stopColor="#889096" /><stop offset="1" stopColor="#63686e" /></linearGradient><linearGradient id={`${u}1`} x1="-.939" x2="6.516" y1="-.86" y2="17.385" gradientUnits="userSpaceOnUse"><stop stopColor="#f97dbd" /><stop offset="1" stopColor="#d7257d" /></linearGradient></defs></g>
	),
	warning: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M10.03 3.659c.856-1.548 3.081-1.548 3.937 0l7.746 14.001c.83 1.5-.255 3.34-1.969 3.34H4.254c-1.715 0-2.8-1.84-1.97-3.34z" /><path fill={`url(#${u}1)`} d="M12.997 17A.999.999 0 1 0 11 17a.999.999 0 0 0 1.997 0m-.259-7.852a.75.75 0 0 0-1.493.103l.004 4.501l.007.102a.75.75 0 0 0 1.493-.103l-.004-4.502z" /><defs><linearGradient id={`${u}0`} x1="5.125" x2="16.719" y1="-.393" y2="23.477" gradientUnits="userSpaceOnUse"><stop stopColor="#ffcd0f" /><stop offset="1" stopColor="#fe8401" /></linearGradient><linearGradient id={`${u}1`} x1="9.336" x2="13.752" y1="8.5" y2="18.405" gradientUnits="userSpaceOnUse"><stop stopColor="#4a4a4a" /><stop offset="1" stopColor="#212121" /></linearGradient></defs></g>
	),
	shield: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M3 5.75A.75.75 0 0 1 3.75 5c2.663 0 5.258-.943 7.8-2.85a.75.75 0 0 1 .9 0C14.992 4.057 17.587 5 20.25 5a.75.75 0 0 1 .75.75V11c0 5.001-2.958 8.676-8.725 10.948a.75.75 0 0 1-.55 0C5.958 19.676 3 16 3 11z" /><defs><radialGradient id={`${u}0`} cx="0" cy="0" r="1" gradientTransform="rotate(54.497 6.945 -8.578)scale(47.5993 42.0478)" gradientUnits="userSpaceOnUse"><stop offset=".338" stopColor="#0fafff" /><stop offset=".529" stopColor="#367af2" /><stop offset=".682" stopColor="#5750e2" /><stop offset=".861" stopColor="#cc23d1" /></radialGradient></defs></g>
	),
};

export const isStage = (id: string) => id in STAGE;

export function StageArt({ id }: { id: string }) {
	const u = useId();
	return STAGE[id] ? (
		<svg viewBox="0 0 24 24" aria-hidden="true" className="lg">
			{STAGE[id](u)}
		</svg>
	) : null;
}

const ICON_ART: Partial<Record<IconName, string>> = {
	image: 'image', microphone: 'mic', link: 'link', 'link-break': 'link', envelope: 'mail', 'chat-text': 'chat',
	'list-magnifying-glass': 'list', globe: 'globe', scan: 'scan', 'shield-check': 'shieldok', 'shield-warning': 'urgent',
	scales: 'flag', warning: 'warning', gauge: 'gauge', 'gauge-fill': 'gauge', 'brackets-curly': 'extract',
};

export function Art({ icon }: { icon: IconName }) {
	const k = ICON_ART[icon];
	return k ? <StageArt id={k} /> : <Icon name={icon} />;
}
