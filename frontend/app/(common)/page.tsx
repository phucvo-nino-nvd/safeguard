'use client';

import { useRouter } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { useToast } from '@/components/toast';
import { Composer } from '@/features/composer/composer';
import { Foot, Header, Stage, useShell } from '@/features/shell/shell';
import { handOff } from '@/features/thread/handoff';
import { cx, errorText } from '@/lib/format';
import { createCase } from '@/shared/api/client';
import s from '@/features/thread/thread.module.css';

const titleOf = (text: string, evidence: string, files: File[]) => (text.split('\n')[0] || evidence.split('\n')[0] || files[0]?.name || 'Vụ mới').slice(0, 60);

export default function HomePage() {
	const router = useRouter();
	const toast = useToast();
	const { upsertCase } = useShell();
	const [busy, setBusy] = useState(false);
	const mounted = useRef(true);

	useEffect(() => () => { mounted.current = false; }, []);

	const start = async (text: string, evidence: string, files: File[]) => {
		setBusy(true);
		let navigated = false;
		try {
			const c = await createCase(titleOf(text, evidence, files));
			handOff({ caseId: c.id, text, evidence, files });
			upsertCase(c);
			navigated = true;
			router.push(`/case/${encodeURIComponent(c.id)}`);
		} catch (e) {
			toast(errorText(e));
		} finally {
			if (mounted.current && !navigated) setBusy(false);
			else if (navigated) setTimeout(() => mounted.current && setBusy(false), 4000);
		}
	};

	return (
		<>
			<Header />
			<Stage>
				<div className={s.home}>
					<h1>Hôm nay bạn định mua gì?</h1>
					<Composer busy={busy} onSend={start} placeholder="Bạn muốn hỏi gì về giao dịch này?" autoFocus />
					{busy && (
						<p className={s.status} role="status">
							<span className={s.typing} />
							Đang khởi tạo hồ sơ…
						</p>
					)}
				</div>
			</Stage>
			<Foot />
		</>
	);
}
