import { Shell } from '@/features/shell/shell';

export default function AppLayout({ children }: Readonly<{ children: React.ReactNode }>) {
	return <Shell>{children}</Shell>;
}
