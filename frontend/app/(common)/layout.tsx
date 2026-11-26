import { Topbar } from '@/components/topbar';
import s from '@/components/page.module.css';

export default function AppLayout({ children }: Readonly<{ children: React.ReactNode }>) {
	return (
		<>
			<Topbar />
			<main className={s.main}>{children}</main>
		</>
	);
}
