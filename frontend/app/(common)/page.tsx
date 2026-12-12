'use client';

import { usePathname } from 'next/navigation';
import { useToast } from '@/components/toast';
import { Composer } from '@/features/composer/composer';
import { Header, Stage, useShell } from '@/features/shell/shell';
import { handOff } from '@/features/thread/handoff';
import { Thread } from '@/features/thread/thread';
import { errorText } from '@/lib/format';
import { createCase } from '@/shared/api/client';
import s from '@/features/thread/thread.module.css';

const titleOf = (text: string, evidence: string, files: File[]) => (text.split('\n')[0] || evidence.split('\n')[0] || files[0]?.name || 'Vụ mới').slice(0, 60);

export default function HomePage() {
	const path = usePathname();
	const toast = useToast();
	const { upsertCase } = useShell();
	// A newly created case shares this client tree until a full navigation or reload.
	const caseId = path.match(/^\/case\/([a-f0-9]{16})$/)?.[1];
	if (caseId) return <Thread key={caseId} caseId={caseId} />;

	const start = (text: string, evidence: string, files: File[]) => {
		const id = crypto.randomUUID().replace(/-/g, '').slice(0, 16);
		const title = titleOf(text, evidence, files);
		const session = { id, title, updated: new Date().toISOString() };
		const ready = createCase(title, id);
		ready.catch((e) => toast(errorText(e)));
		handOff({ session, ready, text, evidence, files });
		upsertCase(session);
		window.history.pushState(null, '', `/case/${id}`);
	};

	return (
		<>
			<Header />
			<Stage>
				<div className={s.home}>
					<h1>Hôm nay bạn định mua gì?</h1>
					<Composer onSend={start} placeholder="Bạn muốn hỏi gì về giao dịch này?" autoFocus />
				</div>
			</Stage>
		</>
	);
}
