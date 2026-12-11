'use client';

import { useState } from 'react';
import { useToast } from '@/components/toast';
import { CHECK_NAME, SEV } from '@/lib/format';
import { assess, confirmProduct, evidenceImageUrl, type Assessment, type Attachment } from '@/shared/api/client';
import { marksByEvidence } from './highlight';
import { Screenshot } from './screenshot';
import { Marked, Transcript } from './transcript';
import s from './report.module.css';

export function EvidenceMap({ caseId, a, attachments, onChange }: { caseId: string; a: Assessment; attachments: Attachment[]; onChange: (a: Assessment) => void }) {
	const [checking, setChecking] = useState('');
	const toast = useToast();
	const checkProduct = async (artifactId: string) => {
		setChecking(artifactId);
		try {
			await confirmProduct(caseId, artifactId);
			onChange(await assess(caseId));
		} catch (e) {
			toast(e instanceof Error ? e.message : String(e));
		} finally {
			setChecking('');
		}
	};
	const marks = marksByEvidence(a.reasons, a.checks);
	return (
		<div className={s.shots}>
			{attachments.map((att, i) => {
				const own = marks[att.artifact_id] ?? [];
				const hits = a.checks?.filter((c) => c.status === 'hit' && c.evidence_ids?.includes(att.artifact_id)) ?? [];
				const ev = a.evidence.find((item) => item.evidence_id === att.artifact_id);
				if (!ev && a.evidence.length) return null;
				const text = att.text || att.filename || '';
				return (
					<section key={att.id} className={s.evRow} aria-label={`Bằng chứng ${i + 1}`}>
						<div className={s.evView}>
							{att.image && att.boxes?.length ? (
								<Screenshot src={evidenceImageUrl(caseId, att.id)} boxes={att.boxes} marks={own} />
							) : att.image ? (
								<img className={s.raw} src={evidenceImageUrl(caseId, att.id)} alt={att.filename || 'Ảnh bằng chứng'} />
							) : att.text && att.kind !== 'url' && (own.length || att.kind === 'audio') ? (
								<div className={s.chat}><Transcript text={att.text} marks={own} /></div>
							) : (
								<p className={s.rawText}><Marked text={text} marks={own} /></p>
							)}
						</div>
						<div className={s.mod}>
							<header>
								<b>Bằng chứng {i + 1}</b>
								<small>{att.filename === 'pasted text' ? 'Văn bản' : att.filename}</small>
							</header>
							{own.length > 0 && (
								<ul className={s.locations}>
									{own.map((mark) => (
										<li key={mark.quote}>
											<span className={`s-${mark.sev}`}>{mark.sev === 'hit' ? 'Đã đánh dấu' : SEV[mark.sev]}</span>
											<div>
												{mark.quote || 'Toàn bộ bằng chứng'}
												<small>{hits.filter((c) => c.target === mark.quote).map((c) => CHECK_NAME[c.check]).join(' · ')}</small>
											</div>
										</li>
									))}
								</ul>
							)}
							{ev?.product_hint && (
								<button type="button" className={s.prodHint} disabled={!!checking} onClick={() => void checkProduct(att.artifact_id)}>
									{checking === att.artifact_id ? 'Đang kiểm tra ảnh…' : 'Kiểm tra ảnh sản phẩm'}
								</button>
							)}
						</div>
					</section>
				);
			})}
		</div>
	);
}
