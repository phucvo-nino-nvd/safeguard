'use client';

// Home: one job — give evidence, press Kiểm tra. A case is created on the first piece of evidence,
// so the user never has to "make a case" first. Kiểm tra swaps in the progress screen, then the report.
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useCallback, useEffect, useState } from 'react';
import { Panel } from '@/components/panel';
import { useToast } from '@/components/toast';
import { readCaseId, saveCaseId } from '@/lib/case';
import { KIND, errorText } from '@/lib/format';
import { addEvidence, createCase, getCase, getStatus, type AssistantStatus, type CaseDetail } from '@/shared/api/client';
import { Progress } from './progress';
import s from './check.module.css';

const URLISH = /^(https?:\/\/)?[\w-]+(\.[\w-]+)+(\/\S*)?$/i;

export function CheckFlow() {
	const router = useRouter();
	const toast = useToast();
	const [data, setData] = useState<{ status: AssistantStatus; caseId: string | null; detail: CaseDetail | null } | null>(null);
	const [error, setError] = useState('');
	const [busy, setBusy] = useState(false);
	const [over, setOver] = useState(false);
	const [text, setText] = useState('');
	const [running, setRunning] = useState(false);

	const load = useCallback(async () => {
		const id = readCaseId();
		const [status, detail] = await Promise.all([getStatus(), id ? getCase(id).catch(() => null) : null]);
		if (id && !detail) saveCaseId(null); // the case was deleted
		setData({ status, caseId: detail ? id : null, detail });
	}, []);
	useEffect(() => {
		load().catch((e) => setError(errorText(e)));
	}, [load]);

	if (error) return <div className="empty">Không tải được dữ liệu: {error}</div>;
	if (!data) return null;
	const { status, caseId, detail } = data;
	const items = detail?.attachments ?? [];

	if (running && caseId)
		return (
			<Progress
				caseId={caseId}
				title={detail?.session.title || 'Giao dịch'}
				items={items}
				assistantOn={status.available}
				onDone={() => router.push('/report')}
				onBack={() => setRunning(false)}
			/>
		);

	const add = async (form: FormData) => {
		setBusy(true);
		try {
			let id = caseId;
			if (!id) {
				id = (await createCase(`Giao dịch ${new Date().toLocaleDateString('vi-VN')}`)).id;
				saveCaseId(id);
			}
			await addEvidence(id, form);
			await load();
			return true;
		} catch (e) {
			toast(errorText(e));
			return false;
		} finally {
			setBusy(false);
			setOver(false);
		}
	};
	const sendFile = (file?: File) => {
		if (!file) return;
		const form = new FormData();
		form.append('file', file);
		void add(form);
	};
	const addText = async () => {
		const v = text.trim();
		if (!v) return toast('Chưa có nội dung.');
		const form = new FormData();
		form.append(URLISH.test(v) ? 'url' : 'text', v);
		if (await add(form)) setText('');
	};

	return (
		<div className="view narrow">
			<header>
				<h1>Kiểm tra trước khi chuyển tiền</h1>
				<p className="lead">
					Đưa SafeGuard ảnh chụp đoạn chat, tin đăng hoặc link người bán gửi. SafeGuard chỉ ra chỗ đáng ngờ — không mở link, không liên hệ người bán.
				</p>
			</header>
			<Panel title={items.length ? `Bằng chứng · ${items.length}` : '1 · Đưa bằng chứng'}>
				{items.length > 0 && (
					<ul className={s.items}>
						{items.map((att) => {
							const k = KIND[att.kind ?? ''];
							return (
								<li key={att.artifact_id}>
									<span className={`${s.kind} ${k?.cls ?? 'muted'}`}>{k?.label ?? att.kind ?? '?'}</span>
									{att.filename || att.artifact_id}
								</li>
							);
						})}
					</ul>
				)}
				<label
					className={`${s.drop} ${over ? s.over : ''}`}
					onDragOver={(e) => {
						e.preventDefault();
						setOver(true);
					}}
					onDragLeave={() => setOver(false)}
					onDrop={(e) => {
						e.preventDefault();
						sendFile(e.dataTransfer.files[0]);
					}}
				>
					<input type="file" accept="image/*,.eml,.msg,.txt" disabled={busy} onChange={(e) => sendFile(e.target.files?.[0])} />
					<strong>Chọn hoặc kéo thả ảnh chụp</strong>
					<span className="muted">ảnh đoạn chat, tin đăng — xử lý ngay trên máy</span>
				</label>
				<div className={s.or}>hoặc</div>
				<textarea
					rows={4}
					value={text}
					onChange={(e) => setText(e.target.value)}
					placeholder="Dán đoạn chat, lời người bán, hoặc link người bán gửi…"
					aria-label="Văn bản hoặc link"
				/>
				<div className="row">
					<button className="btn ghost" type="button" disabled={busy} onClick={addText}>
						Thêm
					</button>
					<span className="note">Link chỉ được phân tích tĩnh, không mở trang.</span>
				</div>
			</Panel>
			{items.length > 0 && (
				<>
					<button className={`btn ${s.go}`} type="button" disabled={busy} onClick={() => setRunning(true)}>
						Kiểm tra · {items.length} bằng chứng
					</button>
					{!status.available && (
						<p className={s.hint}>
							Trợ lý đang tắt nên SafeGuard chỉ chấm từng bằng chứng, chưa đọc được giá, tiền cọc, cách thanh toán.{' '}
							<Link href="/settings">Bật trợ lý</Link> để kiểm tra kỹ hơn.
						</p>
					)}
				</>
			)}
		</div>
	);
}
