'use client';

import { useEffect, useRef } from 'react';

const ORBITS = {
	a: 'M308,380a168,168 0 1,0 336,0a168,168 0 1,0 -336,0',
	b: 'M308,380a299,112 0 1,0 598,0a299,112 0 1,0 -598,0',
	c: 'M364,380a221,66 0 1,0 442,0a221,66 0 1,0 -442,0',
	d: 'M398,380a283,187 0 1,0 566,0a283,187 0 1,0 -566,0',
};

const MOVERS = [
	['c', 24, 0],
	['c', 24, -12],
	['a', 32, -7],
	['d', 46, -30],
] as const;

export function Beam({ className }: { className?: string }) {
	const ref = useRef<SVGSVGElement>(null);
	useEffect(() => {
		if (matchMedia('(prefers-reduced-motion: reduce)').matches) ref.current?.pauseAnimations();
	}, []);
	return (
		<svg ref={ref} className={className} viewBox="0 0 1122 715" preserveAspectRatio="xMaxYMid slice" aria-hidden="true">
			<defs>
				<linearGradient id="bm-bg" x1="0" x2="1">
					<stop offset="0" stopColor="#040d0e" />
					<stop offset="1" stopColor="#06171a" />
				</linearGradient>
				<linearGradient id="bm-fan" gradientUnits="userSpaceOnUse" x1="364" x2="1122" y1="0" y2="0">
					<stop offset="0" stopColor="#f2feff" />
					<stop offset=".45" stopColor="#aeeff3" stopOpacity=".88" />
					<stop offset="1" stopColor="#7fd6dd" stopOpacity=".8" />
				</linearGradient>
				<linearGradient id="bm-core" gradientUnits="userSpaceOnUse" x1="364" x2="860" y1="0" y2="0">
					<stop offset="0" stopColor="#fff" />
					<stop offset="1" stopColor="#c8f6f8" stopOpacity="0" />
				</linearGradient>
				<linearGradient id="bm-fade" gradientUnits="userSpaceOnUse" x1="300" x2="880" y1="0" y2="0">
					<stop offset=".25" stopColor="#fff" />
					<stop offset="1" stopColor="#000" />
				</linearGradient>
				<mask id="bm-mask">
					<rect width="1122" height="715" fill="url(#bm-fade)" />
				</mask>
				<filter id="bm-b60" filterUnits="userSpaceOnUse" x="-400" y="-400" width="1922" height="1515">
					<feGaussianBlur stdDeviation="90" />
				</filter>
				<filter id="bm-b22" filterUnits="userSpaceOnUse" x="200" y="-200" width="1200" height="1115">
					<feGaussianBlur stdDeviation="22" />
				</filter>
				<filter id="bm-b3" x="-20%" y="-50%" width="140%" height="200%">
					<feGaussianBlur stdDeviation="3" />
				</filter>
				<filter id="bm-glow" x="-200%" y="-200%" width="500%" height="500%">
					<feGaussianBlur stdDeviation="5" />
				</filter>
				{Object.entries(ORBITS).map(([k, d]) => (
					<path key={k} id={`bm-${k}`} d={d} />
				))}
			</defs>
			<rect width="1122" height="715" fill="url(#bm-bg)" />
			<ellipse cx="540" cy="380" rx="260" ry="330" fill="#0f474e" opacity=".7" filter="url(#bm-b60)" />
			<ellipse cx="1130" cy="380" rx="240" ry="470" fill="#1d6d74" opacity=".6" filter="url(#bm-b60)" />
			<g fill="none" stroke="#e6fbfc" strokeOpacity=".32" strokeWidth="1" vectorEffect="non-scaling-stroke" mask="url(#bm-mask)">
				{Object.keys(ORBITS).map((k) => (
					<use key={k} href={`#bm-${k}`} />
				))}
			</g>
			<path d="M364,377C750,371 985,330 1078,-20L1240,-20L1240,735L1078,735C985,430 750,389 364,383Z" fill="url(#bm-fan)" filter="url(#bm-b22)" />
			<ellipse cx="1040" cy="380" rx="260" ry="120" fill="#f4feff" opacity=".55" filter="url(#bm-b60)" />
			<path d="M364,377.5L860,372L860,388L364,382.5Z" fill="url(#bm-core)" filter="url(#bm-b3)" />
			{MOVERS.map(([k, dur, begin], i) => (
				<circle key={i} r="3" fill="#fff">
					<animateMotion dur={`${dur}s`} begin={`${begin}s`} repeatCount="indefinite">
						<mpath href={`#bm-${k}`} />
					</animateMotion>
				</circle>
			))}
			<circle cx="308.5" cy="380" r="12" fill="#0a2d31" stroke="#6fdbe1" strokeOpacity=".35" />
			<circle cx="308.5" cy="380" r="4" fill="#fff" />
			<circle cx="366" cy="380" r="15" fill="#c8f7f9" opacity=".7" filter="url(#bm-glow)" />
			<circle cx="366" cy="380" r="8.5" fill="#fff" />
		</svg>
	);
}
