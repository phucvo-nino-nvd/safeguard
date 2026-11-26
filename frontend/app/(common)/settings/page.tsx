'use client';

import { useEffect, useState } from 'react';
import { Panel } from '@/components/panel';
import { useToast } from '@/components/toast';
import { errorText } from '@/lib/format';
import { getSettings, getStatus, saveSettings, type AssistantSettings } from '@/shared/api/client';
import s from './settings.module.css';

// What this page edits; anything else the backend keeps is never sent back.
const KEYS = ['enable_assistant', 'backend', 'model', 'vision_model', 'base_url', 'allow_network', 'allow_web_search', 'allow_web_fetch', 'allow_vision', 'allow_cloud_ocr', 'memory_enabled'];

export default function SettingsPage() {
	const toast = useToast();
	const [values, setValues] = useState<AssistantSettings | null>(null);
	const [error, setError] = useState('');
	const [busy, setBusy] = useState(false);
	const [hasKey, setHasKey] = useState(true);

	useEffect(() => {
		getSettings().then(setValues, (e) => setError(errorText(e)));
		getStatus().then((st) => setHasKey(st.datalab_key !== false), () => {});
	}, []);

	if (error) return <div className="empty">Không tải được dữ liệu: {error}</div>;
	if (!values) return null;
	const set = (key: string, value: string | boolean) => setValues({ ...values, [key]: value });
	const netOff = !values.allow_network;

	// Only the keys the backend actually has are shown.
	const toggle = (key: string, title: string, desc: string, sub = false) =>
		key in values && (
			<label className={`${s.toggle} ${sub ? s.sub : ''}`}>
				<b>{title}</b>
				<small>{desc}</small>
				<span className={s.switch}>
					<input type="checkbox" aria-label={title} checked={!!values[key]} disabled={sub && netOff} onChange={(e) => set(key, e.target.checked)} />
					<span />
				</span>
			</label>
		);
	const field = (key: string, title: string, input: (value: string) => React.ReactNode) =>
		key in values && (
			<label className={s.field}>
				<span className="label">{title}</span>
				{input(String(values[key] ?? ''))}
			</label>
		);
	const text = (key: string, type = 'text') => (value: string) => <input type={type} value={value} onChange={(e) => set(key, e.target.value)} />;

	const save = async () => {
		setBusy(true);
		try {
			await saveSettings(Object.fromEntries(KEYS.filter((k) => k in values).map((k) => [k, values[k]])));
			toast('Đã lưu cài đặt.', true);
		} catch (e) {
			toast(errorText(e));
		} finally {
			setBusy(false);
		}
	};

	return (
		<div className="view">
			<header>
				<h1>Cài đặt</h1>
				<p className="lead">Mặc định trợ lý dùng gpt-oss-120b qua OpenRouter và ảnh được đọc bằng Datalab — cả hai gửi nội dung vụ ra ngoài. Tắt truy cập mạng để mọi thứ chỉ chạy trên máy.</p>
			</header>
			<Panel title="Trợ lý & mô hình">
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
			</Panel>
			<Panel title="Quyền">
				{toggle('allow_network', 'Cho phép truy cập mạng', 'Cổng chung cho mọi công cụ dùng mạng: GeoIP, tìm web, đọc trang.')}
				{toggle('allow_web_search', 'Tìm kiếm web', 'DuckDuckGo hoặc SearXNG. Cần bật truy cập mạng.', true)}
				{toggle('allow_web_fetch', 'Đọc trang web', 'Trợ lý được tải nội dung trang, kể cả link khả nghi — chỉ bật trong môi trường cô lập.', true)}
				{toggle('allow_cloud_ocr', 'Đọc ảnh bằng Datalab', `Ảnh chụp được tải lên máy chủ Datalab để đọc chữ — chỉ bật nếu bạn chấp nhận gửi đoạn chat ra ngoài. Cần bật truy cập mạng.${hasKey ? '' : ' Backend chưa có DATALAB_API_KEY.'}`, true)}
				{toggle('allow_vision', 'Vision', 'Lưu ảnh chụp và gửi cho mô hình vision cục bộ. Khi tắt, ảnh chỉ được OCR rồi bỏ.')}
				{toggle('memory_enabled', 'Ghi nhớ hội thoại', 'Lưu tin nhắn của vụ trong SQLite trên máy.')}
			</Panel>
			<div className="row">
				<button className="btn" type="button" disabled={busy} onClick={save}>
					Lưu cài đặt
				</button>
			</div>
		</div>
	);
}
