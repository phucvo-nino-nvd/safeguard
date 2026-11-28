'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { useToast } from '@/components/toast';
import { Composer } from '@/features/composer/composer';
import { Foot, Header, Stage, useShell } from '@/features/shell/shell';
import { handOff } from '@/features/thread/handoff';
import { errorText } from '@/lib/format';
import { createCase } from '@/shared/api/client';
import s from '@/features/thread/thread.module.css';

const titleOf = (text: string, evidence: string, files: File[]) => (text.split('\n')[0] || evidence.split('\n')[0] || files[0]?.name || 'Vụ mới').slice(0, 60);

export default function HomePage() {
	const router = useRouter();
	const toast = useToast();
	const { reloadCases } = useShell();
	const [busy, setBusy] = useState(false);

	const start = async (text: string, evidence: string, files: File[]) => {
		setBusy(true);
		try {
			const c = await createCase(titleOf(text, evidence, files));
			handOff({ caseId: c.id, text, evidence, files });
			reloadCases();
			router.push(`/case/${encodeURIComponent(c.id)}`);
		} catch (e) {
			toast(errorText(e));
			setBusy(false);
		}
	};

	return (
		<>
			<Header />
			<Stage>
				<div className={s.home}>
					<h1>Hôm nay bạn định mua gì?</h1>
					<Composer busy={busy} onSend={start} placeholder="Bạn muốn hỏi gì về giao dịch này?" autoFocus />
				</div>
			</Stage>
			<Foot />
		</>
	);
}
