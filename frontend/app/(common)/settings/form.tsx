'use client';

import { useEffect, useState } from 'react';
import { useToast } from '@/components/toast';
import { Foot, Header, Stage, useShell } from '@/features/shell/shell';
import { errorText } from '@/lib/format';
import { getSettings, getStatus, saveSettings, type AssistantSettings } from '@/shared/api/client';
import s from './settings.module.css';

const KEYS = {
	model: ['enable_assistant', 'backend', 'model', 'vision_model', 'base_url'],
	privacy: ['allow_network', 'allow_web_search', 'allow_web_fetch', 'allow_vision', 'allow_cloud_ocr', 'memory_enabled'],
};

const PRESETS: { id: 'cloud' | 'local'; title: string; desc: string; patch: AssistantSettings }[] = [
	{
		id: 'cloud',
		title: 'Chế độ Cloud Online (Khuyên dùng)',
		desc: 'Dùng OpenRouter + Datalab Cloud OCR + AI Vision & tra cứu giá trực tuyến.',
		patch: { enable_assistant: true, backend: 'openrouter', model: 'openai/gpt-oss-120b', allow_network: true, allow_web_search: true, allow_cloud_ocr: true, allow_vision: false },
	},
	{
		id: 'local',
		title: 'Chế độ Local 100% (Riêng tư tuyệt đối)',
		desc: 'Không gửi dữ liệu ra ngoài: dùng Ollama local + RapidOCR/Tesseract (cài qua backend/requirements-local.txt).',
		patch: { enable_assistant: true, backend: 'ollama', model: 'llama3.1', vision_model: 'llama3.2-vision', base_url: 'http://localhost:11434', allow_network: false, allow_web_search: false, allow_web_fetch: false, allow_cloud_ocr: false, allow_vision: true },
	},
];

export function SettingsForm({ privacy = false }: { privacy?: boolean }) {
	const toast = useToast();
	const { reloadStatus } = useShell();
	const [values, setValues] = useState<AssistantSettings | null>(null);
	const [error, setError] = useState('');
	const [busy, setBusy] = useState(false);
	const [hasKey, setHasKey] = useState(true);

	useEffect(() => {
		getSettings().then(setValues, (e) => setError(errorText(e)));
		getStatus().then((st) => setHasKey(st.datalab_key !== false), () => {});
	}, []);

	if (error || !values)
		return (
			<>
				<Header />
				<Stage>
					<div className={s.page}>{error && <div className={s.err}>Không tải được dữ liệu: {error}</div>}</div>
				</Stage>
				<Foot />
			</>
		);
	const set = (key: string, value: string | boolean) => setValues({ ...values, [key]: value });
	const netOff = !values.allow_network;

	const toggle = (key: string, title: string, desc: string, sub = false) =>
		key in values && (
			<label className={`${s.toggle} ${sub ? s.sub : ''}`}>
				<b>{title}</b>
				<small>{desc}</small>
				<span className={s.switch}>
					<input type="checkbox" aria-label={title} checked={!!values[key] && !(sub && netOff)} disabled={sub && netOff} onChange={(e) => set(key, e.target.checked)} />
					<span />
				</span>
			</label>
		);
	const field = (key: string, title: string, input: (value: string) => React.ReactNode) =>
		key in values && (
			<label className={s.field}>
				<span>{title}</span>
				{input(String(values[key] ?? ''))}
			</label>
		);
	const text = (key: string, type = 'text') => (value: string) => <input type={type} value={value} onChange={(e) => set(key, e.target.value)} />;

	const save = async () => {
		setBusy(true);
		try {
			await saveSettings(Object.fromEntries(KEYS[privacy ? 'privacy' : 'model'].filter((k) => k in values).map((k) => [k, values[k]])));
			reloadStatus();
			toast('Đã lưu.', true);
		} catch (e) {
			toast(errorText(e));
		} finally {
			setBusy(false);
		}
	};

	const applyPreset = async (title: string, patch: AssistantSettings) => {
		setBusy(true);
		try {
			await saveSettings(patch);
			setValues((prev) => (prev ? { ...prev, ...patch } : prev));
			reloadStatus();
			toast(`Đã chuyển sang ${title}`, true);
		} catch (e) {
			toast(errorText(e));
		} finally {
			setBusy(false);
		}
	};

	const isCloudActive = values.backend !== 'ollama' && !!values.allow_network;
	const isLocalActive = values.backend === 'ollama' && !values.allow_network;

	return (
		<>
			<Header />
			<Stage>
				<div className={s.page}>
					<header>
						<h1>{privacy ? 'Quyền riêng tư' : 'Cài đặt'}</h1>
						<p className={s.lead}>
							{privacy
								? 'Chọn những gì được rời khỏi máy này. Tắt truy cập mạng để mọi thứ chỉ chạy cục bộ.'
								: 'Mặc định trợ lý dùng gpt-oss-120b qua OpenRouter và ảnh được đọc bằng Datalab — cả hai gửi nội dung vụ ra ngoài. Quyền gửi dữ liệu ra ngoài nằm ở mục Quyền riêng tư.'}
						</p>
					</header>
					{!privacy && (
						<section className={s.card}>
							<h2>Chế độ vận hành nhanh</h2>
							<div className={s.presets}>
								{PRESETS.map((preset) => {
									const active = preset.id === 'cloud' ? isCloudActive : isLocalActive;
									return (
										<button
											key={preset.id}
											type="button"
											className={`${s.presetBtn} ${active ? s.presetActive : ''}`}
											disabled={busy}
											onClick={() => void applyPreset(preset.title, preset.patch)}
										>
											<b>{preset.title}</b>
											<small>{preset.desc}</small>
										</button>
									);
								})}
							</div>
						</section>
					)}
					{!privacy && (
						<section className={s.card}>
							<h2>Trợ lý & mô hình</h2>
							{toggle('enable_assistant', 'Bật trợ lý chat', 'Ollama chạy trên máy, hoặc OpenRouter/OpenAI qua API (gửi nội dung vụ ra ngoài, cần bật truy cập mạng và OPENROUTER_API_KEY/OPENAI_API_KEY). Dùng để trích xuất dữ kiện và giải thích kết luận.')}
							{field('backend', 'Backend', (value) => (
								<select value={value} onChange={(e) => set('backend', e.target.value)}>
									{['ollama', 'openrouter', 'openai', 'mock'].map((o) => (
										<option key={o} value={o}>
											{o}
										</option>
									))}
								</select>
							))}
							{field('model', 'Mô hình', text('model'))}
							{field('vision_model', 'Mô hình vision', text('vision_model'))}
							{field('base_url', 'Địa chỉ máy chủ', text('base_url', 'url'))}
						</section>
					)}
					{privacy && (
						<section className={s.card}>
							<h2>Quyền</h2>
							{toggle('allow_network', 'Cho phép truy cập mạng', 'Cổng chung cho mọi công cụ dùng mạng: GeoIP, tìm web, đọc trang.')}
							{toggle('allow_web_search', 'Tìm kiếm web', 'DuckDuckGo hoặc SearXNG. Cần bật truy cập mạng.', true)}
							{toggle('allow_web_fetch', 'Đọc trang web', 'Trợ lý được tải nội dung trang, kể cả link khả nghi — chỉ bật trong môi trường cô lập.', true)}
							{toggle('allow_cloud_ocr', 'Đọc ảnh bằng Datalab', `Ảnh chụp được tải lên máy chủ Datalab để đọc chữ — chỉ bật nếu bạn chấp nhận gửi đoạn chat ra ngoài. Cần bật truy cập mạng.${hasKey ? '' : ' Backend chưa có DATALAB_API_KEY.'}`, true)}
							{toggle('allow_vision', 'Vision', 'Lưu ảnh chụp và gửi cho mô hình vision cục bộ. Khi tắt, ảnh chỉ được OCR rồi bỏ.')}
							{toggle('memory_enabled', 'Ghi nhớ hội thoại', 'Lưu tin nhắn của vụ trong SQLite trên máy.')}
						</section>
					)}
					<div className={s.actions}>
						<button className="btn primary" type="button" disabled={busy} onClick={save}>
							Lưu
						</button>
					</div>
				</div>
			</Stage>
			<Foot />
		</>
	);
}
