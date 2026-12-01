import type { Metadata } from 'next';
import { viVN } from '@clerk/localizations';
import { ClerkProvider } from '@clerk/nextjs';
import { ToastProvider } from '@/components/toast';
import './globals.css';

export const metadata: Metadata = {
	title: 'SafeGuard',
	description: 'Kiểm tra giao dịch đồ cũ trước khi chuyển tiền',
	icons: { icon: '/favicon.svg' },
};

const appearance = {
	variables: {
		colorPrimary: '#6fdbe1',
		colorText: '#eef3f4',
		colorTextSecondary: '#a7b5b8',
		colorTextOnPrimaryBackground: '#032326',
		colorBackground: '#0a1617',
		colorInputBackground: '#ffffff08',
		colorInputText: '#eef3f4',
		colorNeutral: '#eef3f4',
		colorDanger: '#ff5c6a',
		fontFamily: 'var(--sans)',
		borderRadius: '10px',
		fontSize: '15px',
	},
	elements: {
		rootBox: { width: '100%', maxWidth: '420px' },
		cardBox: { width: '100%', border: '1px solid #ffffff14', borderRadius: '18px', boxShadow: 'inset 0 1px 0 #ffffff17, 0 24px 48px -24px #000' },
		card: { background: 'linear-gradient(180deg, #ffffff0f, #ffffff05 60%, #ffffff03), #0a1617', boxShadow: 'none' },
		footer: { background: '#081314' },
		headerTitle: { fontSize: '22px', fontWeight: 600, letterSpacing: '-0.01em' },
		formButtonPrimary: { fontWeight: 600, boxShadow: '0 6px 18px -8px #6fdbe1aa' },
		socialButtonsBlockButton: { border: '1px solid #ffffff1f', background: '#ffffff06' },
		socialButtonsProviderIcon__github: { filter: 'invert(1)' },
		dividerText: { fontFamily: 'var(--mono)', fontSize: '11px', letterSpacing: '.12em', textTransform: 'uppercase' },
		formFieldLabel: { fontFamily: 'var(--mono)', fontSize: '11px', letterSpacing: '.1em', textTransform: 'uppercase', color: '#a7b5b8' },
	},
};

const localization = {
	...viVN,
	signIn: { ...viVN.signIn, start: { ...viVN.signIn?.start, title: 'Đăng nhập SafeGuard', subtitle: 'Các vụ bạn kiểm tra chỉ mình bạn thấy' } },
	signUp: { ...viVN.signUp, start: { ...viVN.signUp?.start, title: 'Tạo tài khoản', subtitle: 'Lưu riêng các vụ bạn kiểm tra' } },
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
	return (
		<ClerkProvider localization={localization} appearance={appearance} signInUrl="/sign-in" signUpUrl="/sign-up" telemetry={false}>
			<html lang="vi">
				<body>
					<ToastProvider>{children}</ToastProvider>
				</body>
			</html>
		</ClerkProvider>
	);
}
