import { FACTS, MISSING, NOT_CHECKED, VERDICT, checkChip, checkText, cx } from '@/lib/format';
import { evidenceImageUrl, staticReportUrl, type Assessment, type Attachment } from '@/shared/api/client';
import { marksByEvidence, segments } from './highlight';
import { Screenshot } from './screenshot';
import { Transcript } from './transcript';
import s from './report.module.css';

const CELLS = 20;

export function VerdictCard({ caseId, a, attachments }: { caseId: string; a: Assessment; attachments: Attachment[] }) {
	const v = VERDICT[a.verdict] ?? { label: a.verdict, sev: 'info' };
	const marks = marksByEvidence(a.reasons);
	const boxed = new Set(
		attachments
			.filter((att) => att.image)
			.flatMap((att) =>
				(att.boxes ?? []).flatMap((b) =>
					segments(b.text, marks[att.artifact_id] ?? []).map((g) => g.mark && `${att.artifact_id}|${g.mark.id}|${g.mark.quote}`),
				),
			),
	);
	const unboxed = a.reasons.filter((r) => !r.where.length || r.where.some((w) => !w.quote || !boxed.has(`${w.evidence_id}|${r.finding_id}|${w.quote}`)));
	const checks = a.checks ?? [];
	const targets = [...new Set(checks.map((c) => c.target))];
	const filled = Math.round((Math.min(100, Math.max(0, a.score)) / 100) * CELLS);
	const shots = attachments.flatMap((att) => {
		const own = marks[att.artifact_id] ?? [];
		if (att.image && att.boxes?.length) return [<Screenshot key={att.id} src={evidenceImageUrl(caseId, att.id)} boxes={att.boxes} marks={own} />];
		if (att.kind !== 'url' && att.text)
			return [
				<div key={att.id} className={s.chat}>
					<Transcript text={att.text} marks={own} />
				</div>,
			];
		return [];
	});
	const noFacts = a.missing.includes('facts_not_extracted');
	const have = FACTS.filter(([k]) => !noFacts && !a.missing.includes(k)).length;
	const hits = checks.filter((c) => c.status === 'hit').length;
	const miss = (
		<div className={s.miss}>
			<section className={s.mod}>
				<header>
					<b>Dữ kiện giao dịch</b>
					<small>{noFacts ? 'chưa trích' : `${have}/${FACTS.length} đã rõ`}</small>
				</header>
				<div className={s.chips}>
					{FACTS.map(([k, label]) => {
						const gap = noFacts || a.missing.includes(k);
						return (
							<span key={k} className={s.chip} data-st={gap ? 'miss' : 'ok'} title={gap ? MISSING[k] : undefined}>
								<b>{label}</b> {gap ? 'chưa rõ' : 'đã rõ'}
							</span>
						);
					})}
					{a.facts_stale && (
						<span className={s.chip} data-st="miss">
							<b>Bằng chứng mới</b> chưa trích lại
						</span>
					)}
				</div>
			</section>
			{targets.length > 0 && (
				<section className={s.mod}>
					<header>
						<b>Tra cứu</b>
						<small className={hits ? 's-critical' : undefined}>{hits ? `${hits} cảnh báo` : `${checks.length} lượt, không có cảnh báo`}</small>
					</header>
					{targets.map((t) => {
						const cs = checks.filter((c) => c.target === t);
						return (
							<div key={t} className={s.target}>
								<span>
									<i>{{ phone: 'SĐT', email: 'Email', domain: 'Tên miền', link: 'Link', image: 'Ảnh' }[cs[0].kind]}</i> <b className={s.tgt}>{t}</b>
								</span>
								<div className={s.chips}>
									{cs.map((c) => {
										const { name, state } = checkChip(c);
										return (
											<span key={c.check} className={s.chip} data-st={c.status} title={checkText(c)}>
												<b>{name}</b> {state}
											</span>
										);
									})}
								</div>
							</div>
						);
					})}
					<span className={s.hint}>“Không có” chỉ nghĩa là chưa ai báo cáo, không có nghĩa là an toàn.</span>
				</section>
			)}
			{a.not_checked.length > 0 && (
				<section className={s.mod}>
					<header>
						<b>Chưa kiểm tra được</b>
						<small>{a.not_checked.length}</small>
					</header>
					<div className={s.chips}>
						{a.not_checked.map((c) => (
							<span key={c} className={s.chip} data-st="not_checked" title={NOT_CHECKED[c]?.long}>
								{NOT_CHECKED[c]?.short ?? c}
							</span>
						))}
					</div>
				</section>
			)}
			{unboxed.length < a.reasons.length && <span className={s.hint}>Rê chuột vào vùng tô màu trên ảnh để xem vì sao nó khả nghi.</span>}
		</div>
	);

	return (
		<article className={s.card} data-sev={v.sev}>
			<div className={s.bar}>
				<b>Kết luận</b>
				<span>do hệ thống tính, không phải trợ lý viết</span>
			</div>
			<div className={s.body}>
				<div className={s.verdict}>
					<div className={s.score}>
						<b>{Math.round(a.score)}</b>
						<small>/100</small>
					</div>
					<span className={`pill s-${v.sev}`}>{v.label}</span>
					<div className={cx(s.cells, `s-${v.sev}`)} aria-hidden="true">
						{'■'.repeat(filled)}
						<span>{'□'.repeat(CELLS - filled)}</span>
					</div>
					<p>{a.summary}</p>
				</div>
				{unboxed.length > 0 && (
					<div className={s.reasons}>
						{unboxed.map((r) => (
							<div key={r.finding_id} className={cx(s.reason, `s-${r.severity}`)}>
								<b>{r.title}</b>
								<span>{r.explanation}</span>
								{r.advice && <span>→ {r.advice}</span>}
								<div className={s.quotes}>
									{[...new Set(r.where.map((w) => w.quote).filter(Boolean))].map((q) => (
										<span key={q} className={s.q}>
											“{q}”
										</span>
									))}
								</div>
							</div>
						))}
					</div>
				)}
				{!a.reasons.length && <p className={s.none}>Chưa phát hiện dấu hiệu nào. Điều này không có nghĩa là giao dịch an toàn.</p>}
				{shots.length ? (
					<div className={s.split}>
						<div className={s.shots}>{shots}</div>
						{miss}
					</div>
				) : (
					miss
				)}
				<p className={s.never}>
					SafeGuard không có mức “an toàn”: điểm thấp hay thiếu dấu hiệu không có nghĩa là giao dịch an toàn. Không tự liên hệ người bán, không chuyển tiền hay
					gửi mã OTP theo yêu cầu của họ.{' '}
					<a href={staticReportUrl(caseId)} target="_blank" rel="noopener">
						Mở bản tĩnh để in hoặc lưu →
					</a>
				</p>
			</div>
		</article>
	);
}
