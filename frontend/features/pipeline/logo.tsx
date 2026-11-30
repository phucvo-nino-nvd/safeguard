import { useId, type ReactNode } from 'react';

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
