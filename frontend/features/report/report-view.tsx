'use client';

// Result page: verdict + full report in one. "Hỏi trợ lý" slides the assistant in from the right
// and the report narrows, so the score stays in view while chatting.
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { AssistantPane } from '@/features/assistant/assistant-pane';
import { Chip, Panel } from '@/components/panel';
import { readCaseId, saveCaseId } from '@/lib/case';
import { MISSING, NOT_CHECKED, SEV, VERDICT, errorText, scoreSev } from '@/lib/format';
import {
	assess, evidenceImageUrl, getCase, getStatus, listCases, staticReportUrl,
	type Assessment, type AssistantStatus, type CaseDetail,
} from '@/shared/api/client';
import { marksByEvidence } from './highlight';
import { Screenshot } from './screenshot';
import { Transcript } from './transcript';
import s from './report.module.css';

type Loaded = { caseId: string; a: Assessment; detail: CaseDetail; status: AssistantStatus };

export function ReportView({ paneOpen = false }: { paneOpen?: boolean }) {
	const router = useRouter();
	const [data, setData] = useState<Loaded | null | undefined>(undefined); // null = no case yet
	const [error, setError] = useState('');
	const [open, setOpen] = useState(paneOpen);

	useEffect(() => {
		(async () => {
			let caseId = readCaseId();
			if (!caseId) {
				caseId = (await listCases())[0]?.id ?? null;
				if (caseId) saveCaseId(caseId);
			}
			if (!caseId) return setData(null);
			const [a, detail, status] = await Promise.all([assess(caseId), getCase(caseId), getStatus()]);
			setData({ caseId, a, detail, status });
		})().catch((e) => setError(errorText(e)));
	}, []);

	if (error) return <div className="empty">Không tải được dữ liệu: {error}</div>;
	if (data === undefined) return null;
	if (data === null)
		return (
			<div className="view">
				<h1>Báo cáo vụ</h1>
				<div className="empty">
					Chưa có giao dịch nào. <Link href="/check">Bắt đầu kiểm tra một giao dịch →</Link>
				</div>
			</div>
		);

	const { caseId, a, detail, status } = data;
	return (
		<div className={`${s.page} ${open ? s.open : ''}`}>
			<div className="view">
				<header className="head">
					<h1>Báo cáo vụ</h1>
					<div className="row">
						<button className="btn" type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
							Hỏi trợ lý
						</button>
						<button
							className="btn ghost"
							type="button"
							onClick={() => {
								saveCaseId(null);
								router.push('/check');
							}}
						>
							Kiểm tra giao dịch khác
						</button>
					</div>
				</header>
				<Report caseId={caseId} a={a} detail={detail} />
			</div>
			<AssistantPane
				open={open}
				caseId={caseId}
				status={status}
				detail={detail}
				onClose={() => setOpen(false)}
				onCase={async (next) => setData({ ...data, a: next, detail: await getCase(caseId) })}
			/>
		</div>
	);
}

function Report({ caseId, a, detail }: { caseId: string; a: Assessment; detail: CaseDetail }) {
	const v = VERDICT[a.verdict] ?? { label: a.verdict, sev: 'none' };
	const counts: Record<string, number> = {};
	for (const r of a.reasons) counts[r.severity] = (counts[r.severity] || 0) + 1;
	const marks = marksByEvidence(a.reasons);
	const gaps = a.missing.map((m) => MISSING[m] || m);
	if (a.facts_stale) gaps.push('Có bằng chứng mới chưa được trích xuất lại.');

	const barRow = (label: string, value: number | null) => (
		<div className={s.barrow} key={label}>
			<span title={label}>{label}</span>
			<div className={`${s.track} s-${scoreSev(value)}`}>
				<i style={{ width: `${value ?? 0}%` }} />
			</div>
			<span className="mono">{value == null ? '—' : Math.round(value)}</span>
		</div>
	);

	return (
		<div className="stack">
			<Panel title="Tóm tắt">
				<div className={s.summary}>
					<div className={`${s.verdict} s-${v.sev}`}>
						<div className="label">Kết luận</div>
						<div className={s.v}>{v.label}</div>
						<div className={s.score}>
							<b>{Math.round(a.score)}</b>
							<span>/100</span>
						</div>
						<div className={s.track}>
							<i style={{ width: `${Math.min(100, a.score)}%` }} />
						</div>
						<p>{a.summary}</p>
						<div className="row">
							{(Object.keys(SEV) as (keyof typeof SEV)[]).filter((k) => counts[k]).map((k) => (
								<span key={k} className="row" style={{ gap: 8 }}>
									<Chip sev={k}>{SEV[k]}</Chip>
									<span className="mono">{counts[k]}</span>
								</span>
							))}
						</div>
					</div>
					<div className={s.bars}>
						<div className="label">Điểm theo bằng chứng</div>
						{barRow('Cả vụ (ghép dữ kiện)', a.score)}
						{a.evidence.map((e) => barRow(e.file || e.evidence_id, e.score))}
					</div>
				</div>
			</Panel>
			{a.facts_stale && <div className="pill warn">Có bằng chứng mới chưa được trích xuất lại — kết luận có thể chưa đủ.</div>}
			<Panel title={`Những điểm khả nghi · ${a.reasons.length}`}>
				{a.reasons.length ? (
					a.reasons.map((r) => (
						<article key={r.finding_id} className={`${s.reason} s-${r.severity}`}>
							<div className={s.rh}>
								<Chip sev={r.severity}>{SEV[r.severity] ?? r.severity}</Chip>
								<h3>{r.title}</h3>
								<span className="mono muted">{r.finding_id}</span>
							</div>
							<p>{r.explanation}</p>
							{r.advice && <p className={s.advice}>→ {r.advice}</p>}
							{r.where.length > 0 && (
								<ul className={s.where}>
									{r.where.map((w, i) => (
										<li key={i}>
											↳ {w.file || w.evidence_id}
											{w.quote ? ` — “${w.quote}”` : ' — toàn bộ bằng chứng'}
										</li>
									))}
								</ul>
							)}
						</article>
					))
				) : (
					<p className="muted">Chưa phát hiện dấu hiệu nào. Điều này không có nghĩa là giao dịch an toàn.</p>
				)}
			</Panel>
			<div className={s.cols}>
				<div className="stack">
					{detail.attachments.length ? (
						detail.attachments.map((att) => (
							<Panel key={att.artifact_id} title={`Bằng chứng · ${att.filename || att.artifact_id}`}>
								{att.image && (
									<Screenshot src={evidenceImageUrl(caseId, att.id)} boxes={att.boxes ?? []} marks={marks[att.artifact_id] ?? []} />
								)}
								<p className="note">trái: người bán · phải: bạn · chữ tô màu là chỗ khả nghi, màu theo mức độ</p>
								<div className={s.chat}>
									<Transcript text={att.text} marks={marks[att.artifact_id] ?? []} />
								</div>
							</Panel>
						))
					) : (
						<div className="empty">Chưa có bằng chứng.</div>
					)}
				</div>
				<div className="stack">
					<Panel title="Còn thiếu">
						{gaps.length ? (
							<ul className={s.list}>
								{gaps.map((g) => (
									<li key={g}>— {g}</li>
								))}
							</ul>
						) : (
							<p className="muted">Không thiếu dữ kiện chính.</p>
						)}
					</Panel>
					<Panel title="Chưa kiểm tra">
						<ul className={s.list}>
							{a.not_checked.map((c) => (
								<li key={c}>
									<span className={s.tag}>NOT_CHECKED</span>
									{NOT_CHECKED[c]?.long ?? c}
								</li>
							))}
						</ul>
					</Panel>
				</div>
			</div>
			<p className="note">
				SafeGuard không có mức “an toàn”: điểm thấp hay thiếu dấu hiệu không có nghĩa là giao dịch an toàn. Không tự liên hệ người bán, không chuyển
				tiền hay gửi mã OTP theo yêu cầu của họ.{' '}
				<a href={staticReportUrl(caseId)} target="_blank" rel="noopener">
					Mở bản tĩnh để in/lưu →
				</a>
			</p>
		</div>
	);
}
