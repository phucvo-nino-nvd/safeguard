'use client';

import { useEffect, useRef, useState } from 'react';
import { Icon } from '@/components/icon';
import { useToast } from '@/components/toast';
import { FACTS, MISSING, NOT_CHECKED, VERDICT, checkChip, checkText, cx, formatVnd } from '@/lib/format';
import {
	assess, confirmProduct, evidenceImageUrl, staticReportUrl,
	type Assessment, type Attachment, type Check, type ToolRun, type TransferGate, type VerificationKit,
} from '@/shared/api/client';
import { DeepProbe } from './deep-probe';
import { marksByEvidence, segments } from './highlight';
import { Screenshot } from './screenshot';
import { Transcript } from './transcript';
import s from './report.module.css';

const CELLS = 20;
const KIND = { phone: 'SĐT', email: 'Email', domain: 'Tên miền', link: 'Link', image: 'Ảnh', address: 'Địa chỉ', vietqr: 'VietQR', bank_account: 'STK', channel: 'Kênh bán', product: 'Sản phẩm' };

const TOOL: Record<string, string> = {
	scam_patterns: 'Kịch bản lừa đảo',
	content_nlp: 'Lời thúc ép, giả danh',
	ai_authorship: 'Chữ do AI viết',
	url_analyzer: 'Phân tích link',
	platform_verify: 'Đối chiếu link với sàn',
	web_live: 'Mở trang đích',
	threat_intel: 'Danh sách cảnh báo',
	header_forensics: 'Header email',
	attachment_analyzer: 'Tệp đính kèm',
};
const EMAIL_ONLY = new Set(['header_forensics', 'attachment_analyzer']);

type Chip = { key: string; st: string; name: string; state: string };

function toolChips(att: Attachment, tools: ToolRun[]): Chip[] {
	return tools
		.filter((t) => !EMAIL_ONLY.has(t.name) || att.kind === 'eml')
		.flatMap((t) => {
			const name = TOOL[t.name] ?? t.name;
			if (t.status === 'error') return [{ key: t.name, st: 'tool_error', name, state: 'lỗi khi chạy' }];
			if (t.status !== 'ok') return [{ key: t.name, st: 'not_checked', name, state: t.status === 'skipped' ? 'đang tắt' : 'bỏ qua' }];
			if (!t.found.length) return [{ key: t.name, st: 'no_match', name, state: 'không thấy dấu hiệu' }];
			return t.found.map((f) => ({ key: `${t.name}|${f}`, st: 'hit', name, state: f }));
		});
}

function Chips({ list }: { list: Chip[] }) {
	return (
		<div className={s.chips}>
			{list.map((c) => (
				<span key={c.key} className={s.chip} data-st={c.st}>
					<b>{c.name}</b> {c.state}
				</span>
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
	});
}

function TransferGateBanner({ caseId, gate }: { caseId: string; gate: TransferGate }) {
	const chatAmt = formatVnd(gate.amount_vnd);
	const qrAmt = formatVnd(gate.qr_amount_vnd);
	const qrHigher = gate.qr_amount_vnd != null && gate.amount_vnd != null && gate.qr_amount_vnd > gate.amount_vnd;
	const hasMeta = Boolean(gate.bank_name || gate.account_number || gate.account_holder || chatAmt || qrAmt || gate.purpose);
	return (
		<section className={s.gate} data-gate={gate.action} aria-label="Cổng quyết định trước khi chuyển tiền">
			<div className={s.gateHead}>
				<span>Cổng quyết định trước khi chuyển tiền</span>
				<b>{gate.title}</b>
			</div>
			<p>{gate.detail}</p>
			{hasMeta && (
				<dl className={s.gateMeta}>
					{gate.bank_name && (
						<div>
							<dt>Ngân hàng</dt>
							<dd>{gate.bank_name}</dd>
						</div>
					)}
					{gate.account_number && (
						<div>
							<dt>STK</dt>
							<dd>{gate.account_number}</dd>
						</div>
					)}
					{gate.account_holder && (
						<div>
							<dt>Chủ TK</dt>
							<dd>{gate.account_holder}</dd>
						</div>
					)}
					{chatAmt && (
						<div>
							<dt>Tiền trong chat</dt>
							<dd>{chatAmt}</dd>
						</div>
					)}
					{qrAmt && (
						<div>
							<dt>Tiền trong QR</dt>
							<dd>
								{qrAmt}
								{qrHigher && <span className={s.gateWarn}>Lệch cao hơn thỏa thuận</span>}
							</dd>
						</div>
					)}
					{gate.purpose && (
						<div>
							<dt>Nội dung CK</dt>
							<dd>{gate.purpose}</dd>
						</div>
					)}
				</dl>
			)}
			<a className={s.gateLink} href={staticReportUrl(caseId)} target="_blank" rel="noopener">
				Đã lỡ chuyển tiền? Mở Hồ sơ Bằng chứng Khẩn cấp →
			</a>
		</section>
	);
}

function VerificationKitCard({ kit }: { kit: VerificationKit }) {
	const toast = useToast();
	const [copied, setCopied] = useState<number | null>(null);
	const [checked, setChecked] = useState<Set<number>>(() => new Set());
	const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

	useEffect(() => {
		return () => {
			if (timerRef.current) clearTimeout(timerRef.current);
		};
	}, []);

	const copyMsg = async (idx: number, text: string) => {
		try {
			await navigator.clipboard.writeText(text);
			setCopied(idx);
			if (timerRef.current) clearTimeout(timerRef.current);
			timerRef.current = setTimeout(() => setCopied(null), 1800);
			toast('Đã chép tin nhắn kiểm chứng.', true);
		} catch {
			toast('Không sao chép được.');
		}
	};

	const toggleCheck = (idx: number) => {
		setChecked((prev) => {
			const next = new Set(prev);
			if (next.has(idx)) next.delete(idx);
			else next.add(idx);
			return next;
		});
	};

	const checkedCount = kit.checklist.filter((_, i) => checked.has(i)).length;

	return (
		<section className={s.kit} aria-label="Điệp viên hỏi ngược và checklist kiểm chứng">
			<div className={s.kitHead}>
				<b>Điệp viên hỏi ngược · Checklist kiểm chứng</b>
				{kit.category_label && <span className={s.kitBadge}>{kit.category_label}</span>}
			</div>

			{kit.messages.length > 0 && (
				<div className={s.kitMsgs}>
					{kit.messages.map((m, i) => {
						const isCopied = copied === i;
						return (
							<div key={i} className={s.kitMsg}>
								<div className={s.kitMsgTop}>
									<div>
										<b>{m.label}</b>
										{m.why && <small>{m.why}</small>}
									</div>
									<button
										type="button"
										className={cx(s.kitCopy, isCopied && s.kitDone)}
										onClick={() => void copyMsg(i, m.text)}
									>
										<Icon name={isCopied ? 'check' : 'copy'} />
										<span>{isCopied ? 'Đã chép' : 'Chép'}</span>
									</button>
								</div>
								<blockquote>“{m.text}”</blockquote>
							</div>
						);
					})}
				</div>
			)}

			{kit.checklist.length > 0 && (
				<div className={s.kitList}>
					<header>
						<span>Checklist trước khi tin / chuyển tiền</span>
						<small>
							{checkedCount}/{kit.checklist.length} đã kiểm
						</small>
					</header>
					{kit.checklist.map((item, i) => {
						const done = checked.has(i);
						return (
							<label key={i} className={cx(s.kitItem, done && s.kitDone)}>
								<input type="checkbox" checked={done} onChange={() => toggleCheck(i)} />
								<span>{item}</span>
							</label>
						);
					})}
				</div>
			)}
		</section>
	);
}

export function VerdictCard({ caseId, a: initial, attachments }: { caseId: string; a: Assessment; attachments: Attachment[] }) {
	const [a, setA] = useState(initial);
	useEffect(() => setA(initial), [initial]);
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
	const [diagOpen, setDiagOpen] = useState(true);
	useEffect(() => {
		if (typeof window !== 'undefined' && window.matchMedia?.('(max-width: 480px)').matches) {
			setDiagOpen(false);
		}
	}, []);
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
	const checks = (a.checks ?? []).filter((c) => c.check !== 'deep_probe');
	const shared = checks.filter((c) => !c.evidence_ids?.length);
	const filled = Math.round((Math.min(100, Math.max(0, a.score)) / 100) * CELLS);
	const rows = attachments.map((att, i) => {
		const own = marks[att.artifact_id] ?? [];
		const mine = checks.filter((c) => c.evidence_ids?.includes(att.artifact_id));
		const ev = a.evidence.find((e) => e.evidence_id === att.artifact_id);
		const facts = ev?.facts ?? [];
		const chips = toolChips(att, ev?.tools ?? []);
		const ran = chips.filter((c) => c.st === 'hit' || c.st === 'tool_error');
		const look = mine.filter((c) => c.status === 'hit' || (c.status !== 'not_checked' && c.check !== 'virustotal' && !['không có', 'không thấy'].includes(checkChip(c).state)));
		const skipped = [
			...chips.filter((c) => c.st === 'not_checked'),
			...mine.filter((c) => c.status === 'not_checked').map((c) => ({ key: `${c.target}|${c.check}`, st: 'not_checked', name: checkChip(c).name, state: c.target })),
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
				<p className={s.rawText}>{att.text || att.filename}</p>
			);
		return (
			<div key={att.id} className={s.evRow}>
				<div className={s.evView}>{view}</div>
				<section className={s.mod}>
					<header>
						<b>Bằng chứng {i + 1}</b>
						<small>{att.filename}</small>
					</header>
					{ev?.product_hint && (
						<button type="button" className={s.prodHint} disabled={!!checking} onClick={() => void checkProduct(att.artifact_id)}>
							<Icon name="image" />
							{checking === att.artifact_id ? 'Đang tìm ảnh trùng và soi tình trạng…' : 'Có vẻ là ảnh sản phẩm · Tìm ảnh trùng và soi tình trạng'}
						</button>
					)}
					{facts.length > 0 && (
						<div className={s.grp} data-g="fact">
							<Chips list={FACTS.filter(([k]) => facts.includes(k)).map(([k, name]) => ({ key: k, st: 'fact', name, state: 'đã rõ' }))} />
						</div>
					)}
					{ran.length + look.length > 0 && (
						<div className={s.grp} data-g="look">
							{ran.length > 0 && <Chips list={ran} />}
							{look.length > 0 && <Targets checks={look} />}
						</div>
					)}
					{!facts.length && !ran.length && !look.length && !skipped.length && <span className={s.hint}>Không phát hiện gì ở bằng chứng này.</span>}
					{skipped.length > 0 && (
						<div className={s.grp} data-g="skip">
							<Chips list={skipped} />
						</div>
					)}
				</section>
			</div>
		);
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
			{checks.length > 0 && (
				<section className={s.mod}>
					<header>
						<b>Tra cứu</b>
						<small className={hits ? 's-critical' : undefined}>{hits ? `${hits} cảnh báo` : `${checks.length} lượt, không có cảnh báo`}</small>
					</header>
					<Targets checks={shared} />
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
				{a.transfer_gate && <TransferGateBanner caseId={caseId} gate={a.transfer_gate} />}
				{unboxed.length > 0 && (
					<div className={s.reasons}>
						{unboxed.map((r) => (
							<div key={r.finding_id} className={cx(s.reason, `s-${r.severity}`)}>
								<b>{r.title}</b>
								<span>{r.explanation}</span>
								{r.advice && <span>{r.advice}</span>}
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
				<div className={s.diag}>
					<button
						type="button"
						className={s.diagToggle}
						aria-expanded={diagOpen}
						onClick={() => setDiagOpen((o) => !o)}
					>
						<span>Chi tiết dữ kiện &amp; lượt tra cứu</span>
						<small>{diagOpen ? 'Thu gọn' : 'Xem chi tiết'}</small>
					</button>
					{diagOpen && <div className={s.diagBody}>{miss}</div>}
				</div>
				{rows.length > 0 && (
					<div className={s.shots}>
						<div className={s.hints}>
							{unboxed.length < a.reasons.length && <span>Chạm hoặc rê chuột vào vùng tô màu trên ảnh để xem vì sao nó khả nghi.</span>}
							<span>Từng lượt tra nằm cạnh bằng chứng của nó.</span>
							<span>“Không có” chỉ nghĩa là chưa ai báo cáo, không có nghĩa là an toàn.</span>
						</div>
						<div className={s.legend}>
							<span data-g="fact">Thông tin giao dịch</span>
							<span data-g="look">Dấu hiệu và kết quả tra cứu</span>
							<span data-g="skip">Chưa kiểm tra được</span>
						</div>
						{rows}
					</div>
				)}
				<DeepProbe caseId={caseId} a={a} onAssess={setA} />
				{a.verification_kit && <VerificationKitCard kit={a.verification_kit} />}
				<p className={s.never}>
					SafeGuard không có mức “an toàn”: điểm thấp hay thiếu dấu hiệu không có nghĩa là giao dịch an toàn. Không tự liên hệ người bán, không chuyển tiền hay
					gửi mã OTP theo yêu cầu của họ.
				</p>
			</div>
		</article>
	);
}
