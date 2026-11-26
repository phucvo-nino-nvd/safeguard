'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { Chip } from '@/components/panel';
import { useToast } from '@/components/toast';
import { readCaseId, saveCaseId } from '@/lib/case';
import { VERDICT, errorText, time } from '@/lib/format';
import { assess, deleteCase, listCases, type Assessment, type CaseSummary } from '@/shared/api/client';
import s from './history.module.css';

export default function HistoryPage() {
	const router = useRouter();
	const toast = useToast();
	const [cases, setCases] = useState<CaseSummary[] | null>(null);
	const [verdicts, setVerdicts] = useState<Record<string, Assessment | 'error'>>({});
	const [error, setError] = useState('');
	const [current, setCurrent] = useState<string | null>(null);

	const load = () =>
		listCases()
			.then((list) => {
				setCases(list);
				for (const c of list)
					assess(c.id).then(
						(a) => setVerdicts((v) => ({ ...v, [c.id]: a })),
						() => setVerdicts((v) => ({ ...v, [c.id]: 'error' })),
					);
			})
			.catch((e) => setError(errorText(e)));
	useEffect(() => {
		setCurrent(readCaseId());
		void load();
	}, []);

	const open = (id: string) => {
		saveCaseId(id);
		router.push('/report');
	};
	const remove = async (c: CaseSummary) => {
		if (!confirm(`Xoá “${c.title}” cùng toàn bộ bằng chứng?`)) return;
		try {
			await deleteCase(c.id);
			if (c.id === readCaseId()) saveCaseId(null);
			await load();
		} catch (e) {
			toast(errorText(e));
		}
	};

	return (
		<div className="view narrow">
			<header>
				<h1>Lịch sử</h1>
				<p className="lead">Các giao dịch bạn đã kiểm tra trên máy này.</p>
			</header>
			{error && <div className="empty">Không tải được dữ liệu: {error}</div>}
			{cases?.length === 0 && (
				<div className="empty">
					Chưa có giao dịch nào. <Link href="/check">Kiểm tra giao dịch đầu tiên →</Link>
				</div>
			)}
			{!!cases?.length && (
				<div className={s.cases}>
					{cases.map((c) => {
						const a = verdicts[c.id];
						return (
							<div
								key={c.id}
								className={`${s.case} ${c.id === current ? s.on : ''}`}
								role="button"
								tabIndex={0}
								onClick={() => open(c.id)}
								onKeyDown={(e) => e.key === 'Enter' && open(c.id)}
							>
								<div className={`row ${s.top}`}>
									<b className="grow">{c.title || 'Giao dịch'}</b>
									<button
										className={`btn ghost ${s.del}`}
										type="button"
										onClick={(e) => {
											e.stopPropagation();
											void remove(c);
										}}
									>
										Xoá
									</button>
								</div>
								<div className="row">
									{a === undefined ? (
										<span className="mono muted">…</span>
									) : a === 'error' ? (
										<span className="mono muted">—</span>
									) : a.evidence.length ? (
										<Chip sev={VERDICT[a.verdict]?.sev ?? 'none'}>{VERDICT[a.verdict]?.label ?? a.verdict}</Chip>
									) : (
										<Chip sev="none">Chưa có bằng chứng</Chip>
									)}
									<span className="mono muted">{time(c.updated)}</span>
								</div>
							</div>
						);
					})}
				</div>
			)}
		</div>
	);
}
