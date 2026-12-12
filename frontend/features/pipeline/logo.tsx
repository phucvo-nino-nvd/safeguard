import { useId, type ReactNode } from 'react';

export type InputIcon = 'image' | 'microphone' | 'link' | 'envelope' | 'chat-text';

const ART: Record<InputIcon, (id: string) => ReactNode> = {
	image: (u) => (
		<g fill="none"><path fill={`url(#${u}2)`} d="M17.75 3A3.25 3.25 0 0 1 21 6.25v11.5A3.25 3.25 0 0 1 17.75 21H6.25A3.25 3.25 0 0 1 3 17.75V6.25A3.25 3.25 0 0 1 6.25 3z" /><path fill={`url(#${u}0)`} d="M20.515 19.46A3.25 3.25 0 0 1 17.75 21H6.25a3.25 3.25 0 0 1-2.765-1.54l6.939-6.812l.135-.123a2.25 2.25 0 0 1 2.889.006l.128.117z" /><path fill={`url(#${u}1)`} d="M16 6a2 2 0 1 1 0 4a2 2 0 0 1 0-4" /><defs><linearGradient id={`${u}0`} x1="9.567" x2="11.594" y1="12.003" y2="21.477" gradientUnits="userSpaceOnUse"><stop stopColor="#b3e0ff" /><stop offset="1" stopColor="#8cd0ff" /></linearGradient><linearGradient id={`${u}1`} x1="15.2" x2="16.661" y1="5.556" y2="10.816" gradientUnits="userSpaceOnUse"><stop stopColor="#fdfdfd" /><stop offset="1" stopColor="#b3e0ff" /></linearGradient><radialGradient id={`${u}2`} cx="0" cy="0" r="1" gradientTransform="rotate(51.687 5.32 -7.765)scale(49.7729 45.2718)" gradientUnits="userSpaceOnUse"><stop offset=".338" stopColor="#0fafff" /><stop offset=".529" stopColor="#367af2" /></radialGradient></defs></g>
	),
	microphone: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="m19.25 11.742l-.008-.119l-.001-.008a1 1 0 0 0-1.991.135v.498l-.004.21a5 5 0 0 1-4.996 4.792h-.497l-.212-.004A5 5 0 0 1 6.75 12.25v-.508l-.008-.119l-.001-.008a1 1 0 0 0-1.991.135v.5l.004.24v.005A7 7 0 0 0 11 19.21v2.048l.008.119l.001.008A1 1 0 0 0 13 21.25v-2.04a7 7 0 0 0 6.25-6.96z" /><path fill={`url(#${u}1)`} d="M12 2a4 4 0 0 1 4 4v6a4 4 0 0 1-8 0V6a4 4 0 0 1 4-4" /><defs><linearGradient id={`${u}0`} x1="4.75" x2="12.11" y1="5.813" y2="23.184" gradientUnits="userSpaceOnUse"><stop stopColor="#cad2d9" /><stop offset="1" stopColor="#70777d" /></linearGradient><linearGradient id={`${u}1`} x1="6" x2="13.346" y1="-1.182" y2="23.828" gradientUnits="userSpaceOnUse"><stop stopColor="#0fafff" /><stop offset="1" stopColor="#cc23d1" /></linearGradient></defs></g>
	),
	link: (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M9 7a1 1 0 0 1 .117 1.993L9 9H7a3 3 0 0 0-.176 5.995L7 15h2a1 1 0 0 1 .117 1.993L9 17H7a5 5 0 0 1-.217-9.995L7 7zm8 0a5 5 0 0 1 .217 9.995L17 17h-2a1 1 0 0 1-.117-1.993L15 15h2a3 3 0 0 0 .176-5.995L17 9h-2a1 1 0 0 1-.117-1.993L15 7zM7 11h10a1 1 0 0 1 .117 1.993L17 13H7a1 1 0 0 1-.117-1.993zh10z" /><defs><linearGradient id={`${u}0`} x1="-4.429" x2="3.504" y1="2.625" y2="26.481" gradientUnits="userSpaceOnUse"><stop stopColor="#36dff1" /><stop offset="1" stopColor="#2764e7" /></linearGradient></defs></g>
	),
	envelope: (u) => (
		<g fill="none"><path fill="#367af2" d="M22 7.5v9.25a3.25 3.25 0 0 1-3.065 3.245L18.75 20H5.25a3.25 3.25 0 0 1-3.245-3.066L2 16.75V7.5l9.652 5.056a.75.75 0 0 0 .696 0z" /><path fill={`url(#${u}0)`} d="M22 7.5v9.25a3.25 3.25 0 0 1-3.065 3.245L18.75 20H5.25a3.25 3.25 0 0 1-3.245-3.066L2 16.75V7.5l9.652 5.056a.75.75 0 0 0 .696 0z" /><path fill={`url(#${u}1)`} d="M22 7.5v9.25a3.25 3.25 0 0 1-3.065 3.245L18.75 20H5.25a3.25 3.25 0 0 1-3.245-3.066L2 16.75V7.5l9.652 5.056a.75.75 0 0 0 .696 0z" /><path fill={`url(#${u}2)`} fillOpacity=".75" d="M22 7.5v9.25a3.25 3.25 0 0 1-3.065 3.245L18.75 20H5.25a3.25 3.25 0 0 1-3.245-3.066L2 16.75V7.5l9.652 5.056a.75.75 0 0 0 .696 0z" /><path fill={`url(#${u}3)`} fillOpacity=".7" d="M22 7.5v9.25a3.25 3.25 0 0 1-3.065 3.245L18.75 20H5.25a3.25 3.25 0 0 1-3.245-3.066L2 16.75V7.5l9.652 5.056a.75.75 0 0 0 .696 0z" /><path fill={`url(#${u}4)`} d="m2 7.86l9.652 5.056a.75.75 0 0 0 .696 0L22 7.86v-.61A3.25 3.25 0 0 0 18.75 4H5.25A3.25 3.25 0 0 0 2 7.25z" /><defs><linearGradient id={`${u}0`} x1="14.539" x2="20.005" y1="9.95" y2="20.515" gradientUnits="userSpaceOnUse"><stop offset=".199" stopColor="#0094f0" stopOpacity="0" /><stop offset=".431" stopColor="#0094f0" /></linearGradient><linearGradient id={`${u}1`} x1="9.143" x2="3.828" y1="8.816" y2="20.865" gradientUnits="userSpaceOnUse"><stop offset=".191" stopColor="#0094f0" stopOpacity="0" /><stop offset=".431" stopColor="#0094f0" /></linearGradient><linearGradient id={`${u}2`} x1="17.273" x2="18.143" y1="14.957" y2="21.151" gradientUnits="userSpaceOnUse"><stop stopColor="#2764e7" stopOpacity="0" /><stop offset="1" stopColor="#2764e7" /></linearGradient><linearGradient id={`${u}3`} x1="15.095" x2="16.681" y1="9.035" y2="21.643" gradientUnits="userSpaceOnUse"><stop offset=".533" stopColor="#ff6ce8" stopOpacity="0" /><stop offset="1" stopColor="#ff6ce8" /></linearGradient><linearGradient id={`${u}4`} x1="7.942" x2="13.98" y1="1.151" y2="17.089" gradientUnits="userSpaceOnUse"><stop stopColor="#6ce0ff" /><stop offset=".462" stopColor="#29c3ff" /><stop offset="1" stopColor="#4894fe" /></linearGradient></defs></g>
	),
	'chat-text': (u) => (
		<g fill="none"><path fill={`url(#${u}0)`} d="M12 2c5.523 0 10 4.477 10 10s-4.477 10-10 10a9.96 9.96 0 0 1-4.644-1.142l-4.29 1.117a.85.85 0 0 1-1.037-1.036l1.116-4.289A9.96 9.96 0 0 1 2 12C2 6.477 6.477 2 12 2" /><path fill={`url(#${u}1)`} d="M13.252 13H8.75l-.102.007a.75.75 0 0 0 0 1.486l.102.007h4.502l.101-.007a.75.75 0 0 0 0-1.486zm1.998-3.5h-6.5l-.102.007a.75.75 0 0 0 0 1.486L8.75 11h6.5l.102-.007a.75.75 0 0 0 0-1.486z" /><defs><linearGradient id={`${u}0`} x1="2.714" x2="20.178" y1="5.751" y2="35.521" gradientUnits="userSpaceOnUse"><stop stopColor="#0fafff" /><stop offset="1" stopColor="#cc23d1" /></linearGradient><linearGradient id={`${u}1`} x1="8.7" x2="9.227" y1="9.588" y2="15.025" gradientUnits="userSpaceOnUse"><stop stopColor="#fdfdfd" /><stop offset="1" stopColor="#cceaff" /></linearGradient></defs></g>
	),
};

export function Art({ icon }: { icon: InputIcon }) {
	const id = useId();
	return (
		<svg viewBox="0 0 24 24" aria-hidden="true" className="lg">
			{ART[icon](id)}
		</svg>
	);
}
