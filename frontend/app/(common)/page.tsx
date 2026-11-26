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

const titleOf = (text: string, files: File[]) => (text.split('\n')[0] || files[0]?.name || 'Vụ mới').slice(0, 60);

export default function HomePage() {
	const router = useRouter();
	const toast = useToast();
	const { reloadCases } = useShell();
	const [busy, setBusy] = useState(false);

	const start = async (text: string, files: File[]) => {
		setBusy(true);
		try {
			const c = await createCase(titleOf(text, files));
			handOff({ caseId: c.id, text, files });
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
					<Composer busy={busy} onSend={start} placeholder="Dán link, đoạn chat người bán hoặc thêm ảnh chụp…" autoFocus />
				</div>
			</Stage>
			<Foot />
		</>
	);
}
