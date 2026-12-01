'use client';

import { useEffect, useState, type CSSProperties } from 'react';
import { GlassIcon, Icon, type IconName } from '@/components/icon';
import { checkArt, toolArt } from '@/features/pipeline/graph';
import { Art, Logo, StageArt, type LogoKey } from '@/features/pipeline/logo';
import { useToast } from '@/components/toast';
import { EMAIL_ONLY, FACTS, TOOL, VERDICT, checkChip, checkText, cx, formatVnd } from '@/lib/format';
import {
	assess, confirmProduct, evidenceImageUrl, explore, staticReportUrl,
	type Assessment, type Attachment, type Check, type ToolRun, type TransferGate,
} from '@/shared/api/client';
import { marksByEvidence, segments } from './highlight';
import { Screenshot } from './screenshot';
import { Marked, Transcript } from './transcript';
import s from './report.module.css';

const probing = new Set<string>();

function useDeepProbe(caseId: string, a: Assessment, onAssess: (a: Assessment) => void) {
	const checks = a.checks ?? [];
	const done = checks.some((c) => c.check === 'deep_probe');
	const seedable = checks.some((c) => c.kind === 'domain' || c.kind === 'link');
	useEffect(() => {
		if (done || !seedable || probing.has(caseId)) return;
		probing.add(caseId);
		explore(caseId)
			.then(() => assess(caseId))
			.then(onAssess)
			.catch(() => {})
			.finally(() => probing.delete(caseId));
	}, [caseId, done, seedable]);
}

const KIND = { phone: 'SĐT', email: 'Email', domain: 'Tên miền', link: 'Link', image: 'Ảnh', address: 'Địa chỉ', vietqr: 'VietQR', bank_account: 'STK', channel: 'Kênh bán', product: 'Sản phẩm' };

type Chip = { key: string; st: string; name: string; state: string; icon: IconName; logo?: LogoKey; art?: string; title?: string };

function toolChips(att: Attachment, tools: ToolRun[], findings: Assessment['findings'] = []): Chip[] {
	return tools
		.filter((t) => !EMAIL_ONLY.has(t.name) || att.kind === 'eml')
		.flatMap((t) => {
			const base = { name: TOOL[t.name] ?? t.name, ...toolArt(t.name) };
			if (t.status === 'error') return [{ ...base, key: t.name, st: 'tool_error', state: 'lỗi khi chạy' }];
			if (t.status !== 'ok') return [{ ...base, key: t.name, st: 'not_checked', state: t.status === 'skipped' ? 'đang tắt' : 'bỏ qua' }];
			if (!t.found.length) return [{ ...base, key: t.name, st: 'no_match', state: 'không thấy dấu hiệu' }];
			return t.found.map((f) => ({ ...base, key: `${t.name}|${f}`, st: findings.find((x) => x.analyzer === t.name && x.title === f)?.severity ?? 'medium', state: f }));
		});
}

const checkRow = (c: Check): Chip => ({ key: `${c.target}|${c.check}`, st: c.status, ...checkChip(c), ...checkArt(c), title: checkText(c) });

function Rows({ list }: { list: Chip[] }) {
	return (
		<div className={s.rows}>
			{list.map((c) => (
				<div key={c.key} className={s.row} data-st={c.st} title={c.title}>
					<span className={s.tile}>{c.art ? <StageArt id={c.art} /> : c.logo ? <Logo k={c.logo} /> : <Art icon={c.icon} />}</span>
					<b>{c.name}</b>
					<em>{c.state}</em>
				</div>
			))}
		</div>
	);
}

function Targets({ checks }: { checks: Check[] }) {
	return [...new Set(checks.map((c) => c.target))].map((t) => {
		const cs = checks.filter((c) => c.target === t);
		return (
			<div key={t} className={s.target}>
				<span>
					<i>{KIND[cs[0].kind]}</i> <b className={s.tgt}>{t}</b>
				</span>
				<Rows list={cs.map(checkRow)} />
			</div>
		);
	});
}

function TransferGateBanner({ caseId, gate }: { caseId: string; gate: TransferGate }) {
	const chatAmt = formatVnd(gate.amount_vnd);
	const qrAmt = formatVnd(gate.qr_amount_vnd);
	const qrHigher = gate.qr_amount_vnd != null && gate.amount_vnd != null && gate.qr_amount_vnd > gate.amount_vnd;
	const meta = [
		['Ngân hàng', gate.bank_name],
		['STK', gate.account_number],
		['Chủ TK', gate.account_holder],
		['Tiền trong chat', chatAmt],
		['Tiền trong QR', qrAmt && <>{qrAmt}{qrHigher && <span className={s.gateWarn}>Lệch cao hơn thỏa thuận</span>}</>],
		['Nội dung CK', gate.purpose],
	].filter(([, x]) => x);
	return (
		<section className={s.gate} data-gate={gate.action} aria-label="Cổng quyết định trước khi chuyển tiền">
			<div className={s.gateHead}>
				<span>Cổng quyết định trước khi chuyển tiền</span>
				<b>{gate.title}</b>
			</div>
			<p>{gate.detail}</p>
			{meta.length > 0 && (
				<dl className={s.gateMeta}>
					{meta.map(([k, x]) => (
						<div key={String(k)}>
							<dt>{k}</dt>
							<dd>{x}</dd>
						</div>
					))}
				</dl>
			)}
			<a className={s.gateLink} href={staticReportUrl(caseId)} target="_blank" rel="noopener">
				Đã lỡ chuyển tiền? Mở Hồ sơ Bằng chứng Khẩn cấp →
			</a>
		</section>
	);
}

export const beam = (score: number) => {
	const t = Math.min(100, Math.max(0, score));
	const hue = t <= 40 ? 182 - (t / 40) * 140 : Math.max(-6, 42 - ((t - 40) / 35) * 48);
	return `hsl(${hue.toFixed(0)} 72% 62%)`;
};

const advice = (t: string) => {
	const r = t.replace(/^[^:]{1,40}:\s*/, '');
	return r.charAt(0).toUpperCase() + r.slice(1);
};

export function Kpis({ a }: { a: Assessment }) {
	return (
		<dl className={s.kpis} style={{ '--beam': beam(a.score) } as CSSProperties}>
			<div className={cx(s.kpi, s.lead)}>
				<dt>Điểm rủi ro</dt>
				<dd>
					<GlassIcon name="gauge-fill" />
					<b>{Math.round(a.score)}</b>
					<small>/100</small>
				</dd>
			</div>
			<div className={cx(s.kpi, s.sum)}>
				<dt>
					Kết luận · <em>{VERDICT[a.verdict]?.label ?? a.verdict}</em>
				</dt>
				<dd>{advice(a.summary)}</dd>
			</div>
		</dl>
	);
}

const SHOWN = 2;
const RANK = ['critical', 'high', 'medium', 'low', 'info'];

export function VerdictCard({ caseId, a: initial, attachments, onChange }: { caseId: string; a: Assessment; attachments: Attachment[]; onChange?: (a: Assessment) => void }) {
	const [a, setLocal] = useState(initial);
	const setA = (next: Assessment) => {
		setLocal(next);
		onChange?.(next);
	};
	useEffect(() => setLocal(initial), [initial]);
	useDeepProbe(caseId, a, setA);
	const [checking, setChecking] = useState('');
	const toast = useToast();
	const checkProduct = async (artifactId: string) => {
		setChecking(artifactId);
		try {
			await confirmProduct(caseId, artifactId);
			setA(await assess(caseId));
		} catch (e) {
			toast(e instanceof Error ? e.message : String(e));
		} finally {
			setChecking('');
		}
	};
	const [all, setAll] = useState(false);
	const [folded, setFolded] = useState(false);
	const jump = (id: string, finding?: string) => {
		const row = document.getElementById(`ev-${id}`);
		row?.scrollIntoView({ behavior: 'smooth', block: 'center' });
		const box = row?.querySelector<HTMLElement>(`.${s.rawText}`);
		const hit = box && ((finding && box.querySelector<HTMLElement>(`mark[data-f="${CSS.escape(finding)}"]`)) || box.querySelector<HTMLElement>('mark'));
		if (box && hit) box.scrollTo({ top: hit.offsetTop - 48, behavior: 'smooth' });
	};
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
	const listed = [...a.reasons].sort((x, y) => RANK.indexOf(x.severity) - RANK.indexOf(y.severity));
	const checks = (a.checks ?? []).filter((c) => c.check !== 'deep_probe');
	const rows = attachments.map((att, i) => {
		const own = marks[att.artifact_id] ?? [];
		const mine = checks.filter((c) => c.evidence_ids?.includes(att.artifact_id));
		const ev = a.evidence.find((e) => e.evidence_id === att.artifact_id);
		const facts = ev?.facts ?? [];
		const chips = toolChips(att, ev?.tools ?? [], a.findings);
		const ran = chips.filter((c) => c.st !== 'not_checked' && c.st !== 'no_match');
		const look = mine.filter((c) => c.status === 'hit' || (c.status !== 'not_checked' && c.check !== 'virustotal' && !['không có', 'không thấy'].includes(checkChip(c).state)));
		const skipped = [
			...chips.filter((c) => c.st === 'not_checked'),
			...mine.filter((c) => c.status === 'not_checked').map((c) => ({ ...checkRow(c), state: c.target })),
		];
		const view =
			att.image && att.boxes?.length ? (
				<Screenshot src={evidenceImageUrl(caseId, att.id)} boxes={att.boxes} marks={own} />
			) : att.image ? (
				<img className={s.raw} src={evidenceImageUrl(caseId, att.id)} alt={att.filename ?? ''} />
			) : att.kind !== 'url' && att.text && (own.length || att.kind === 'audio') ? (
				<div className={s.chat}>
					<Transcript text={att.text} marks={own} />
				</div>
			) : (
				<p className={s.rawText}>{att.text ? <Marked text={att.text} marks={own} /> : att.filename}</p>
			);
		return (
			<div key={att.id} id={`ev-${att.artifact_id}`} className={s.evRow}>
				<div className={s.evView}>{view}</div>
				<section className={s.mod}>
					<header>
						<b>Bằng chứng {i + 1}</b>
						<small>{att.filename}</small>
					</header>
					{ev?.product_hint && (
						<button type="button" className={s.prodHint} disabled={!!checking} onClick={() => void checkProduct(att.artifact_id)}>
							<StageArt id="image" />
							{checking === att.artifact_id ? 'Đang tìm ảnh trùng và soi tình trạng…' : 'Có vẻ là ảnh sản phẩm · Tìm ảnh trùng và soi tình trạng'}
						</button>
					)}
					{facts.length > 0 && (
						<div className={s.grp} data-g="fact">
							<Rows list={FACTS.filter(([k]) => facts.includes(k)).map(([k, name]) => ({ key: k, st: 'fact', name, state: 'đã rõ', icon: 'brackets-curly' as const, art: k }))} />
						</div>
					)}
					{ran.length + look.length > 0 && (
						<div className={s.grp} data-g="look">
							{ran.length > 0 && <Rows list={ran} />}
							{look.length > 0 && <Targets checks={look} />}
						</div>
					)}
					{!facts.length && !ran.length && !look.length && !skipped.length && <span className={s.hint}>Không phát hiện gì ở bằng chứng này.</span>}
					{skipped.length > 0 && (
						<div className={s.grp} data-g="skip">
							<Rows list={skipped} />
						</div>
					)}
				</section>
			</div>
		);
	});
	return (
		<article className={s.card} data-sev={v.sev}>
			<div className={s.bar}>
				<b className={s.brand} title="Do hệ thống tính, không phải trợ lý viết">
					<em>Kết</em> luận
				</b>
				{listed.length > SHOWN && !folded && (
					<button type="button" className={s.more} aria-expanded={all} aria-label={all ? 'Bớt lý do' : `Xem thêm ${listed.length - SHOWN} lý do`} onClick={() => setAll(!all)}>
						<Icon name={all ? 'caret-down' : 'caret-right'} />
						<span>+{listed.length - SHOWN}</span>
					</button>
				)}
				<button type="button" className={s.fold} aria-expanded={!folded} aria-label={folded ? 'Mở kết luận' : 'Thu gọn kết luận'} onClick={() => setFolded(!folded)}>
					<Icon name={folded ? 'plus' : 'x'} />
				</button>
			</div>
			<div className={s.body}>
				{a.transfer_gate && <TransferGateBanner caseId={caseId} gate={a.transfer_gate} />}
				{!folded && listed.length > 0 && (
					<div className={s.reasons}>
						{(all ? listed : listed.slice(0, SHOWN)).map((r) => {
							const n = attachments.findIndex((att) => r.where.some((w) => w.evidence_id === att.artifact_id));
							return (
								<div key={r.finding_id} className={s.reason} data-sev={r.severity}>
									<header>
										<b>{r.title}</b>
										{n >= 0 && (
											<a
												href={`#ev-${attachments[n].artifact_id}`}
												onClick={(e) => {
													e.preventDefault();
													jump(attachments[n].artifact_id, r.finding_id);
												}}
											>
												Bằng chứng {n + 1}
												<Icon name="arrow-up-right" />
											</a>
										)}
									</header>
									<p>{r.explanation}</p>
									{r.advice && <p>{r.advice}</p>}
									<div className={s.quotes}>
										{[...new Set(r.where.map((w) => w.quote).filter(Boolean))].map((q) => (
											<span key={q} className={s.q}>
												“{q}”
											</span>
										))}
									</div>
								</div>
							);
						})}
					</div>
				)}
				{!a.reasons.length && <p className={s.none}>Chưa phát hiện dấu hiệu nào. Điều này không có nghĩa là giao dịch an toàn.</p>}
				<div className={s.rest} hidden={folded}>
					{rows.length > 0 && (
						<div className={s.shots}>
							<div className={s.hints}>
								{unboxed.length < a.reasons.length && <span>Chạm hoặc rê chuột vào vùng tô màu trên ảnh để xem vì sao nó khả nghi.</span>}
								<span>Từng lượt tra nằm cạnh bằng chứng của nó.</span>
								<span>“Không có” chỉ nghĩa là chưa ai báo cáo, không có nghĩa là an toàn.</span>
							</div>
							{rows}
						</div>
					)}
				</div>
				<p className={s.never}>
					SafeGuard không có mức “an toàn”: điểm thấp hay thiếu dấu hiệu không có nghĩa là giao dịch an toàn. Không tự liên hệ người bán, không chuyển tiền hay
					gửi mã OTP theo yêu cầu của họ.
				</p>
			</div>
		</article>
	);
}
