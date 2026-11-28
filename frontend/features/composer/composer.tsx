'use client';

import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Icon } from '@/components/icon';
import { useToast } from '@/components/toast';
import { useShell } from '@/features/shell/shell';
import { URLISH, cx, errorText } from '@/lib/format';
import { saveSettings } from '@/shared/api/client';
import s from './composer.module.css';

const TEMPLATES = [
	'Người bán đòi cọc trước khi xem hàng, có nên chuyển không?',
	'Tên chủ tài khoản khác tên người bán, có sao không?',
	'Link người bán gửi có phải trang thật của sàn không?',
	'Nên hỏi người bán những gì để xác minh?',
	'Mình lỡ chuyển tiền rồi, giờ làm gì?',
];

export const productPhotos = new WeakSet<File>();

type Props = {
	onSend: (question: string, evidence: string, files: File[]) => void;
	busy?: boolean;
	onStop?: () => void;
	placeholder?: string;
	autoFocus?: boolean;
};

const grow = (t: HTMLTextAreaElement | null, max: number) => {
	if (!t) return;
	t.style.height = 'auto';
	t.style.height = `${Math.min(t.scrollHeight, max)}px`;
};

function Thumb({ file }: { file: File }) {
	const [url, setUrl] = useState<string>();
	useEffect(() => {
		const u = URL.createObjectURL(file);
		setUrl(u);
		return () => URL.revokeObjectURL(u);
	}, [file]);
	return url ? <img src={url} alt={file.name} /> : null;
}

export function Composer({ onSend, busy = false, onStop, placeholder = 'Hỏi về vụ này…', autoFocus }: Props) {
	const { status, reloadStatus } = useShell();
	const toast = useToast();
	const [text, setText] = useState('');
	const [evid, setEvid] = useState('');
	const [files, setFiles] = useState<File[]>([]);
	const [prod, setProd] = useState<Set<File>>(new Set());
	const [lib, setLib] = useState(false);
	const [saving, setSaving] = useState(false);
	const area = useRef<HTMLTextAreaElement>(null);
	const evArea = useRef<HTMLTextAreaElement>(null);
	const picker = useRef<HTMLInputElement>(null);
	const net = !!status?.permissions?.allow_network;
	const empty = !text.trim() && !evid.trim() && !files.length;

	useEffect(() => grow(area.current, 240), [text]);
	useEffect(() => grow(evArea.current, 140), [evid]);
	useEffect(() => {
		if (!lib) return;
		const close = (e: MouseEvent) => {
			if (!(e.target as Element).closest?.('[data-lib]')) setLib(false);
		};
		document.addEventListener('click', close);
		return () => document.removeEventListener('click', close);
	}, [lib]);

	const submit = (e?: FormEvent) => {
		e?.preventDefault();
		if (busy) return onStop?.();
		if (empty) return;
		if (status && !status.available && text.trim() && !URLISH.test(text.trim()))
			return toast(net ? 'Trợ lý đang tắt nên chưa trả lời câu hỏi được. Bật trợ lý trong Cài đặt rồi gửi lại.' : 'Trợ lý cần kết nối mạng để trả lời câu hỏi. Bật nút 🌐 bên dưới rồi gửi lại.');
		prod.forEach((f) => productPhotos.add(f));
		onSend(text.trim(), evid.trim(), files);
		setText('');
		setEvid('');
		setFiles([]);
		setProd(new Set());
	};
	const add = (list: FileList | null) => {
		if (list?.length) setFiles((f) => [...f, ...Array.from(list)]);
	};
	const setNet = async (on: boolean) => {
		setSaving(true);
		try {
			await saveSettings({ allow_network: on });
			reloadStatus();
		} catch (e) {
			toast(errorText(e));
		} finally {
			setSaving(false);
		}
	};

	return (
		<div
			className={s.composer}
			onDragOver={(e) => e.preventDefault()}
			onDrop={(e) => {
				e.preventDefault();
				add(e.dataTransfer.files);
			}}
		>
			<form className={s.box} onSubmit={submit}>
				<div className={s.part}>
					<div className={s.evRow}>
						<button className={s.cb} type="button" aria-label="Thêm ảnh chụp hoặc tệp" title="Thêm ảnh chụp, tệp .eml hoặc .txt" onClick={() => picker.current?.click()}>
							<Icon name="plus" />
						</button>
						<input
							ref={picker}
							type="file"
							hidden
							multiple
							accept="image/*,.eml,.msg,.txt"
							onChange={(e) => {
								add(e.target.files);
								e.target.value = '';
							}}
						/>
						<textarea
							ref={evArea}
							rows={1}
							value={evid}
							placeholder="Bằng chứng: dán link tin đăng, đoạn chat người bán, hoặc bấm + để thêm ảnh"
							aria-label="Bằng chứng"
							onChange={(e) => setEvid(e.target.value)}
							onPaste={(e) => add(e.clipboardData.files)}
							onKeyDown={(e) => {
								if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
									e.preventDefault();
									submit();
								}
							}}
						/>
					</div>
					{files.length > 0 && (
						<div className={s.pending}>
							{files.map((f, i) => (
								<span key={`${f.name}-${i}`} className={f.type.startsWith('image/') ? s.thumb : undefined} title={f.name}>
									{f.type.startsWith('image/') ? <Thumb file={f} /> : f.name}
									{f.type.startsWith('image/') && (
										<button
											type="button"
											className={cx(s.prod, prod.has(f) && s.on)}
											aria-pressed={prod.has(f)}
											title="Ảnh sản phẩm: gửi ảnh này lên Google để tìm xem đã có trên mạng chưa. Đừng chọn với ảnh chụp đoạn chat."
											onClick={() => setProd((p) => (p.delete(f) ? new Set(p) : new Set(p).add(f)))}
										>
											Sản phẩm
										</button>
									)}
									<button type="button" aria-label={`Bỏ ${f.name}`} onClick={() => setFiles(files.filter((_, j) => j !== i))}>
										<Icon name="x" />
									</button>
								</span>
							))}
						</div>
					)}
				</div>
				<div className={s.part}>
					<textarea
						className={s.question}
						ref={area}
						rows={1}
						value={text}
						autoFocus={autoFocus}
						placeholder={placeholder}
						aria-label="Tin nhắn"
						onChange={(e) => setText(e.target.value)}
						onPaste={(e) => add(e.clipboardData.files)}
						onKeyDown={(e) => {
							if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
								e.preventDefault();
								submit();
							}
						}}
					/>
					<div className={s.row}>
						{net && (
							<span className={s.tags}>
								<button className={s.tag} type="button" title="Tắt kết nối mạng" aria-label="Tắt kết nối mạng" disabled={saving} onClick={() => setNet(false)}>
									<span className={s.tagI}>
										<Icon name="globe" />
										<Icon name="x" />
									</span>
									Mạng
								</button>
							</span>
						)}
						<span className={s.gap} />
						<button className={cx(s.send, empty && !busy && s.empty)} type="submit" aria-label={busy ? 'Dừng' : 'Gửi'} title={busy ? 'Dừng' : 'Gửi'}>
							<Icon name={busy ? 'stop-fill' : 'arrow-up-bold'} />
						</button>
					</div>
				</div>
			</form>
			<div className={s.tools}>
				<button
					className={cx(s.tool, s.round)}
					type="button"
					aria-pressed={net}
					aria-label="Kết nối mạng"
					title="Kết nối mạng: đọc chữ trong ảnh qua Datalab và tra cứu bên ngoài. Tắt thì mọi thứ chỉ chạy trên máy."
					disabled={saving || !status}
					onClick={() => setNet(!net)}
				>
					<Icon name="globe" />
				</button>
				<span className={s.gap} />
				<div className={s.libWrap} data-lib>
					<button className={cx(s.tool, s.wide)} type="button" aria-haspopup="menu" aria-expanded={lib} onClick={() => setLib(!lib)}>
						<Icon name="book-open" />
						<span className={s.tl}>Mẫu câu hỏi</span>
					</button>
					{lib && (
						<div className={s.libPop} role="menu">
							<p>Bấm để điền vào ô chat</p>
							{TEMPLATES.map((t) => (
								<button
									key={t}
									type="button"
									role="menuitem"
									onClick={() => {
										setText(t);
										setLib(false);
										area.current?.focus();
									}}
								>
									{t}
								</button>
							))}
						</div>
					)}
				</div>
			</div>
		</div>
	);
}
