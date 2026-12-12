'use client';

import { useState } from 'react';
import { useToast } from '@/components/toast';
import { assess, confirmProduct, evidenceFileUrl, type Assessment, type Attachment } from '@/shared/api/client';
import { evidenceMarks } from './highlight';
import { RiskHighlight } from './risk-highlight';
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
	return (
		<div className={s.shots}>
			{attachments.map((att, i) => {
				const ev = a.evidence.find((item) => item.evidence_id === att.artifact_id);
				if (!ev && a.evidence.length) return null;
				const text = att.text || att.filename || '';
				const own = evidenceMarks(att.artifact_id, att.text || att.boxes?.map(b => b.text).join(' ') || '', a.reasons, a.checks);
				const whole = own.filter(m => !m.quote || (att.image && m.quote === att.filename));
				return (
					<section key={att.id} className={s.evRow} aria-label={`Bằng chứng ${i + 1}`}>
						{att.image && att.boxes?.length ? (
								<Screenshot src={evidenceFileUrl(caseId, att.id, 'image')} boxes={att.boxes} marks={own} />
						) : att.image ? (
								<img className={s.raw} src={evidenceFileUrl(caseId, att.id, 'image')} alt={att.filename || 'Ảnh bằng chứng'} />
						) : att.text && att.kind !== 'url' && (own.length || att.kind === 'audio') ? (
							<div className={s.chat}><Transcript text={att.text} marks={own} /></div>
						) : (
							<p className={s.rawText}><Marked text={text} marks={own} /></p>
						)}
						{whole.length > 0 && <RiskHighlight text={att.image ? 'Toàn bộ ảnh' : 'Toàn bộ bằng chứng'} marks={whole} />}
						{ev?.product_hint && (
							<button type="button" className={s.prodHint} disabled={!!checking} onClick={() => void checkProduct(att.artifact_id)}>
								{checking === att.artifact_id ? 'Đang kiểm tra ảnh…' : 'Kiểm tra ảnh sản phẩm'}
							</button>
						)}
					</section>
				);
			})}
		</div>
	);
}
