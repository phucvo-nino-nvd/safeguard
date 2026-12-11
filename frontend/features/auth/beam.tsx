'use client';

import { useEffect, useRef } from 'react';

const ORBITS = {
	a: 'M308,380a168,168 0 1,0 336,0a168,168 0 1,0 -336,0',
	b: 'M308,380a299,112 0 1,0 598,0a299,112 0 1,0 -598,0',
	c: 'M364,380a221,66 0 1,0 442,0a221,66 0 1,0 -442,0',
	d: 'M398,380a283,187 0 1,0 566,0a283,187 0 1,0 -566,0',
};

const WASHES = [
	{ cx: 540, rx: 492, ry: 556, color: '#0f474e', opacity: 0.7, stops: [0.993, 0.989, 0.974, 0.936, 0.862, 0.74, 0.573, 0.39, 0.226, 0.11, 0.044, 0.014, 0] },
	{ cx: 1130, rx: 476, ry: 692, color: '#1d6d74', opacity: 0.6, stops: [0.991, 0.987, 0.972, 0.94, 0.881, 0.786, 0.649, 0.476, 0.294, 0.146, 0.056, 0.017, 0] },
	{ cx: 1040, rx: 470, ry: 352, color: '#f4feff', opacity: 0.55, stops: [0.78, 0.763, 0.714, 0.636, 0.534, 0.418, 0.301, 0.197, 0.115, 0.06, 0.028, 0.011, 0] },
];

function wash(i: number) {
	const w = WASHES[i];
	return <ellipse cx={w.cx} cy="380" rx={w.rx} ry={w.ry} fill={`url(#bm-w${i})`} opacity={w.opacity} />;
}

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
				{WASHES.map((w, i) => (
					<radialGradient key={i} id={`bm-w${i}`}>
						{w.stops.map((o, j) => (
							<stop key={j} offset={j / (w.stops.length - 1)} stopColor={w.color} stopOpacity={o} />
						))}
					</radialGradient>
				))}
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
			{wash(0)}
			{wash(1)}
			<g fill="none" stroke="#e6fbfc" strokeOpacity=".32" strokeWidth="1" vectorEffect="non-scaling-stroke" mask="url(#bm-mask)">
				{Object.keys(ORBITS).map((k) => (
					<use key={k} href={`#bm-${k}`} />
				))}
			</g>
			<path d="M364,377C750,371 985,330 1078,-20L1240,-20L1240,735L1078,735C985,430 750,389 364,383Z" fill="url(#bm-fan)" filter="url(#bm-b22)" />
			{wash(2)}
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
