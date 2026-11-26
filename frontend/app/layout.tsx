import type { Metadata } from 'next';
import { ToastProvider } from '@/components/toast';
import './globals.css';

export const metadata: Metadata = {
	title: 'SafeGuard',
	description: 'Kiểm tra giao dịch đồ cũ trước khi chuyển tiền',
	icons: { icon: '/favicon.svg' },
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
	return (
		<html lang="vi">
			<body>
				<ToastProvider>{children}</ToastProvider>
			</body>
		</html>
	);
}
