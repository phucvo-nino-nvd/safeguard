'use client';

import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { GlassIcon, Icon } from '@/components/icon';
import { useToast } from '@/components/toast';
import { useShell } from '@/features/shell/shell';
import { URLISH, cx, errorText } from '@/lib/format';
import { compressImageIfNeeded, isImageFilenameOrMime } from '@/lib/image-compress';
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

const AUDIO_EXT = /\.(mp3|wav|m4a|ogg|webm)$/i;
const MAX_REC_SECONDS = 180;
const MAX_AUDIO_BYTES = 15 * 1024 * 1024;
const isAudioFile = (f: File) => f.type.startsWith('audio/') || AUDIO_EXT.test(f.name);
const formatSecs = (sec: number) => `${String(Math.floor(sec / 60)).padStart(2, '0')}:${String(sec % 60).padStart(2, '0')}`;

type Props = {
	onSend: (question: string, evidence: string, files: File[]) => void | boolean | Promise<void | boolean>;
	busy?: boolean;
	disabled?: boolean;
	onStop?: () => void;
	placeholder?: string;
	autoFocus?: boolean;
	head?: ReactNode;
};

const grow = (t: HTMLTextAreaElement | null, max: number) => {
	if (!t) return;
	t.style.height = 'auto';
	const h = t.scrollHeight;
	t.style.height = `${Math.min(h, max)}px`;
	t.style.overflowY = h > max ? 'auto' : 'hidden';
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

export function Composer({ onSend, busy = false, disabled = false, onStop, placeholder = 'Hỏi về vụ này…', autoFocus, head }: Props) {
	const { status, reloadStatus } = useShell();
	const toast = useToast();
	const [text, setText] = useState('');
	const [evid, setEvid] = useState('');
	const [files, setFiles] = useState<File[]>([]);
	const [prod, setProd] = useState<Set<File>>(new Set());
	const [lib, setLib] = useState(false);
	const [saving, setSaving] = useState(false);
	const [recording, setRecording] = useState(false);
	const [recSeconds, setRecSeconds] = useState(0);
	const area = useRef<HTMLTextAreaElement>(null);
	const evArea = useRef<HTMLTextAreaElement>(null);
	const picker = useRef<HTMLInputElement>(null);
	const mediaRecRef = useRef<MediaRecorder | null>(null);
	const streamRef = useRef<MediaStream | null>(null);
	const chunksRef = useRef<Blob[]>([]);
	const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
	const submittingRef = useRef(false);
	const net = !!status?.permissions?.allow_network;
	const empty = !text.trim() && !evid.trim() && !files.length;

	useEffect(() => grow(area.current, 240), [text]);
	useEffect(() => grow(evArea.current, 140), [evid]);
	useEffect(() => {
		if (!lib) return;
		const close = (e: MouseEvent) => {
			if (!(e.target as Element).closest?.('[data-lib]')) setLib(false);
		};
		const onKey = (e: KeyboardEvent) => {
			if (e.key === 'Escape') {
				e.preventDefault();
				e.stopPropagation();
				setLib(false);
			}
		};
		document.addEventListener('click', close);
		document.addEventListener('keydown', onKey);
		return () => {
			document.removeEventListener('click', close);
			document.removeEventListener('keydown', onKey);
		};
	}, [lib]);
	useEffect(() => {
		return () => {
			if (timerRef.current) clearInterval(timerRef.current);
			if (mediaRecRef.current) {
				mediaRecRef.current.onstop = null;
				if (mediaRecRef.current.state !== 'inactive') mediaRecRef.current.stop();
			}
			streamRef.current?.getTracks().forEach((t) => t.stop());
		};
	}, []);

	const submit = async (e?: FormEvent) => {
		e?.preventDefault();
		if (busy) {
			onStop?.();
			return;
		}
		if (disabled || submittingRef.current) return;
		if (empty) return;
		const t = text.trim();
		const ev = evid.trim();
		const fs = files;
		if (status === null && t && !URLISH.test(t) && !ev && !fs.length) {
			toast('Đang kiểm tra kết nối trợ lý, vui lòng thử gửi lại sau giây lát.');
			return;
		}
		if (status && !status.available && t && !URLISH.test(t)) {
			toast(net ? 'Trợ lý đang tắt nên chưa trả lời câu hỏi được. Bật trợ lý trong Cài đặt rồi gửi lại.' : 'Trợ lý cần kết nối mạng để trả lời câu hỏi. Bật nút 🌐 bên dưới rồi gửi lại.');
			return;
		}
		for (const f of fs) {
			if (prod.has(f)) productPhotos.add(f);
			else productPhotos.delete(f);
		}
		submittingRef.current = true;
		const sentText = text;
		const sentEvid = evid;
		const sentFiles = new Set(fs);
		try {
			const res = await onSend(t, ev, fs);
			if (res !== false) {
				setText((cur) => (cur === sentText ? '' : cur));
				setEvid((cur) => (cur === sentEvid ? '' : cur));
				setFiles((cur) => cur.filter((f) => !sentFiles.has(f)));
				setProd((cur) => {
					const next = new Set(cur);
					sentFiles.forEach((f) => next.delete(f));
					return next;
				});
			}
		} catch {
			// keep draft when onSend fails
		} finally {
			submittingRef.current = false;
		}
	};
	const add = async (list: FileList | null) => {
		const incoming = list ? Array.from(list) : [];
		if (!incoming.length) return;
		const accepted: File[] = [];
		let skippedAudio = 0;
		for (const f of incoming) {
			if (!isImageFilenameOrMime(f.name, f.type) && isAudioFile(f) && f.size > MAX_AUDIO_BYTES) {
				skippedAudio += 1;
				continue;
			}
			accepted.push(f);
		}
		if (skippedAudio > 0) {
			toast('Tệp ghi âm vượt quá 15MB. Vui lòng cắt ngắn hoặc nén nhỏ hơn trước khi gửi.');
		}
		if (!accepted.length) return;
		const processed = await Promise.all(accepted.map((f) => compressImageIfNeeded(f)));
		setFiles((prev) => [...prev, ...processed]);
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

	const toggleRecord = async () => {
		if (recording) {
			if (mediaRecRef.current && mediaRecRef.current.state !== 'inactive') {
				mediaRecRef.current.stop();
			}
			return;
		}
		if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
			toast('Không bật được micro (hoặc bị từ chối quyền). Hãy bấm nút + để tải file ghi âm .mp3/.wav/.m4a.');
			return;
		}
		try {
			const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
			streamRef.current = stream;
			chunksRef.current = [];
			const mime = MediaRecorder.isTypeSupported?.('audio/webm')
				? 'audio/webm'
				: MediaRecorder.isTypeSupported?.('audio/ogg')
					? 'audio/ogg'
					: 'audio/mp4';
			const ext = mime === 'audio/webm' ? 'webm' : mime === 'audio/ogg' ? 'ogg' : 'm4a';
			const rec = new MediaRecorder(stream, MediaRecorder.isTypeSupported?.(mime) ? { mimeType: mime } : undefined);
			mediaRecRef.current = rec;
			rec.ondataavailable = (e) => {
				if (e.data.size > 0) chunksRef.current.push(e.data);
			};
			rec.onstop = () => {
				if (timerRef.current) {
					clearInterval(timerRef.current);
					timerRef.current = null;
				}
				streamRef.current?.getTracks().forEach((t) => t.stop());
				streamRef.current = null;
				mediaRecRef.current = null;
				setRecording(false);
				setRecSeconds(0);
				const blob = new Blob(chunksRef.current, { type: mime });
				chunksRef.current = [];
				if (!blob.size) {
					toast('Không thu được âm thanh từ micro.');
					return;
				}
				const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
				const file = new File([blob], `ghi-am-cuoc-goi-${stamp}.${ext}`, { type: mime });
				setFiles((prev) => [...prev, file]);
				toast('Đã đính kèm file ghi âm cuộc gọi.', true);
			};
			rec.start();
			setRecording(true);
			setRecSeconds(0);
			let elapsed = 0;
			timerRef.current = setInterval(() => {
				elapsed += 1;
				setRecSeconds(elapsed);
				if (elapsed >= MAX_REC_SECONDS) {
					if (timerRef.current) {
						clearInterval(timerRef.current);
						timerRef.current = null;
					}
					if (mediaRecRef.current && mediaRecRef.current.state !== 'inactive') {
						mediaRecRef.current.stop();
					}
					toast(`Đã đạt giới hạn ghi âm ${formatSecs(MAX_REC_SECONDS)} và tự động dừng.`);
				}
			}, 1000);
		} catch {
			streamRef.current?.getTracks().forEach((t) => t.stop());
			streamRef.current = null;
			toast('Không bật được micro (hoặc bị từ chối quyền). Hãy bấm nút + để tải file ghi âm .mp3/.wav/.m4a.');
		}
	};

	return (
		<div
			className={s.composer}
			onDragOver={(e) => e.preventDefault()}
			onDrop={(e) => {
				e.preventDefault();
				void add(e.dataTransfer.files);
			}}
		>
			{head && <div className={s.head}>{head}</div>}
			<div className={s.inner}>
			<form className={s.box} onSubmit={submit}>
				<div className={s.part}>
					<div className={s.evRow}>
						<button
							className={s.cb}
							type="button"
							aria-label="Thêm ảnh chụp, ghi âm cuộc gọi hoặc tệp"
							title="Thêm ảnh chụp, ghi âm cuộc gọi (.mp3/.wav/.m4a), tệp .eml hoặc .txt"
							onClick={() => picker.current?.click()}
						>
							<Icon name="plus" />
						</button>
						<input
							ref={picker}
							type="file"
							hidden
							multiple
							accept="image/*,audio/*,.mp3,.wav,.m4a,.ogg,.webm,.eml,.msg,.txt"
							onChange={(e) => {
								void add(e.target.files);
								e.target.value = '';
							}}
						/>
						<textarea
							ref={evArea}
							className={!evid ? s.evEmpty : undefined}
							rows={1}
							value={evid}
							placeholder="Bằng chứng: dán link, đoạn chat, ảnh hoặc bấm +"
							aria-label="Bằng chứng"
							onChange={(e) => setEvid(e.target.value)}
							onPaste={(e) => void add(e.clipboardData.files)}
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
							{files.map((f, i) => {
								const isImg = isImageFilenameOrMime(f.name, f.type);
								const isAud = !isImg && isAudioFile(f);
								return (
									<span key={`${f.name}-${i}`} className={isImg ? s.thumb : isAud ? s.audioFile : undefined} title={f.name}>
										{isImg ? (
											<Thumb file={f} />
										) : isAud ? (
											<>
												<span className={s.audioBadge} aria-hidden="true">
													<Icon name="microphone" />
												</span>
												<span className={s.fileName}>{f.name}</span>
											</>
										) : (
											f.name
										)}
										{isImg && (
											<button
												type="button"
												className={cx(s.prod, prod.has(f) && s.on)}
												aria-pressed={prod.has(f)}
												title="Ảnh sản phẩm: gửi ảnh này lên Google để tìm xem đã có trên mạng chưa. Đừng chọn với ảnh chụp đoạn chat."
												onClick={() =>
													setProd((p) => {
														const next = new Set(p);
														if (next.has(f)) {
															next.delete(f);
															productPhotos.delete(f);
														} else {
															next.add(f);
														}
														return next;
													})
												}
											>
												Sản phẩm
											</button>
										)}
										<button
											type="button"
											aria-label={`Bỏ ${f.name}`}
											onClick={() => {
												productPhotos.delete(f);
												setProd((p) => {
													if (!p.has(f)) return p;
													const next = new Set(p);
													next.delete(f);
													return next;
												});
												setFiles((prev) => prev.filter((_, j) => j !== i));
											}}
										>
											<Icon name="x" />
										</button>
									</span>
								);
							})}
						</div>
					)}
				</div>
				<div className={cx(s.part, s.ask)}>
					<textarea
						className={s.question}
						ref={area}
						rows={1}
						value={text}
						autoFocus={autoFocus}
						placeholder={placeholder}
						aria-label="Tin nhắn"
						onChange={(e) => setText(e.target.value)}
						onPaste={(e) => void add(e.clipboardData.files)}
						onKeyDown={(e) => {
							if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
								e.preventDefault();
								submit();
							}
						}}
					/>
					<div className={s.row}>
						<button
							className={cx(s.send, (empty || disabled) && !busy && s.empty)}
							type="submit"
							disabled={disabled && !busy}
							aria-label={busy ? 'Dừng' : 'Gửi'}
							title={busy ? 'Dừng' : 'Gửi'}
						>
							{busy ? <Icon name="stop-fill" /> : <GlassIcon name="paper-plane-right-fill" />}
						</button>
					</div>
				</div>
			</form>
			<div className={s.tools}>
				<button
					className={cx(s.tool, s.wide, s.netBtn)}
					type="button"
					aria-pressed={net}
					aria-label="Kết nối mạng"
					title="Kết nối mạng: dùng AI trên mạng, đọc chữ qua Datalab và tra cứu bên ngoài. Tắt thì mọi thứ chạy trên máy bằng Ollama."
					disabled={saving || !status}
					onClick={() => setNet(!net)}
				>
					<GlassIcon name="globe" />
					<span className={s.tl}>{net ? 'Mạng' : 'Offline'}</span>
				</button>
				<button
					className={cx(s.tool, s.wide, s.recBtn, recording && s.recording)}
					type="button"
					aria-pressed={recording}
					aria-label={recording ? 'Dừng ghi âm cuộc gọi' : 'Ghi âm cuộc gọi'}
					title={recording ? 'Bấm để dừng ghi âm và đính kèm cuộc gọi' : 'Ghi âm trực tiếp cuộc gọi hoặc bật loa ngoài để phân tích'}
					disabled={busy}
					onClick={() => void toggleRecord()}
				>
					{recording ? <Icon name="stop-fill" /> : <GlassIcon name="microphone" />}
					<span className={recording ? undefined : s.tl}>{recording ? `Đang ghi ${formatSecs(recSeconds)} / ${formatSecs(MAX_REC_SECONDS)}` : 'Ghi âm'}</span>
				</button>
				<span className={s.gap} />
				<div className={s.libWrap} data-lib>
					<button className={cx(s.tool, s.wide, s.cta)} type="button" aria-haspopup="menu" aria-expanded={lib} onClick={() => setLib(!lib)}>
						<Icon name="sparkle" />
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
		</div>
	);
}
