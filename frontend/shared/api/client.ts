// Typed calls to the FastAPI backend, proxied same-origin under /api (see next.config.mjs).

const BASE = '/api';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Verdict = 'high_risk' | 'suspicious' | 'verification_required' | 'low_risk';

type Location = { evidence_id: string; file: string | null; quote: string | null; note?: string | null };
type Reason = {
	finding_id: string;
	severity: Severity;
	title: string;
	explanation: string;
	advice: string | null;
	where: Location[];
};
export type Check = { target: string; kind: 'phone' | 'email' | 'domain' | 'link' | 'image' | 'address' | 'vietqr' | 'bank_account' | 'channel' | 'product'; check: 'blacklist' | 'domain_age' | 'safe_browsing' | 'urlhaus' | 'virustotal' | 'expand' | 'reverse_image' | 'web_search' | 'geocode' | 'same_area' | 'place_reviews' | 'vietqr' | 'bank_account_reputation' | 'channel_trust' | 'market_price' | 'product_vision' | 'deep_probe'; status: 'hit' | 'no_match' | 'not_checked' | 'tool_error' | 'miss' | 'ok'; detail?: string | null; reviews?: string[]; url?: string | null; evidence_ids?: string[] };
export type ToolRun = { name: string; status: 'ok' | 'skipped' | 'degraded' | 'error'; detail?: string | null; found: string[] };
type EvidenceSummary = { evidence_id: string; file: string | null; score: number | null; tools?: ToolRun[]; facts?: string[]; product_hint?: boolean };
export type ProbeReview = { category: string; summary: string; red_flags: string[]; complaints: number; one_star: string[]; risk: 'low' | 'medium' | 'high' };
export type Probe = {
	kind: 'url' | 'image';
	value: string;
	depth: number;
	root: string;
	parent: string | null;
	status: 'hit' | 'ok' | 'not_checked' | 'tool_error';
	detail?: string;
	score?: number;
	signs?: string[];
	review?: ProbeReview | null;
	reverse?: { status: string; detail?: string | null; pages: string[] };
};
export type TransferGate = {
	action: 'stop' | 'caution' | 'verify_and_cap';
	title: string;
	detail: string;
	bank_name?: string | null;
	account_number?: string | null;
	account_holder?: string | null;
	amount_vnd?: number | null;
	qr_amount_vnd?: number | null;
	purpose?: string | null;
};
export type Assessment = {
	verdict: Verdict;
	score: number;
	summary: string;
	facts_version: number | null;
	facts_stale: boolean;
	reasons: Reason[];
	evidence: EvidenceSummary[];
	missing: string[];
	not_checked: string[];
	checks?: Check[];
	transfer_gate?: TransferGate | null;
	findings?: { analyzer: string; title: string; severity: Severity }[];
};

export type OcrBox = { text: string; x: number; y: number; w: number; h: number };
export type Attachment = { id: string; artifact_id: string; kind: string | null; filename: string | null; text: string | null; image?: boolean; boxes?: OcrBox[] };
type Message = { role: string; content: string };
export type CaseSummary = { id: string; title: string; updated: string };
export type CaseDetail = { session: CaseSummary; messages: Message[]; attachments: Attachment[] };

export type AssistantStatus = { available: boolean; backend?: string; backends?: string[]; model?: string; datalab_key?: boolean; settings_locked?: boolean; permissions?: Record<string, boolean> };
export type AssistantSettings = Record<string, string | boolean | null>;
export type OllamaModelsInfo = {
	reachable: boolean;
	base_url: string;
	models: string[];
	recommended_model: string | null;
	recommended_vision_model: string | null;
};

export type ChatEvent =
	| { type: 'case'; assessment: Assessment }
	| { type: 'status'; stage: string; name?: string; detail?: string }
	| { type: 'tool_call'; name: string; arguments?: Record<string, unknown> }
	| { type: 'tool_result'; name: string; result: unknown }
	| { type: 'token'; text: string }
	| { type: 'done'; content?: string }
	| { type: 'error'; error: string };

const fail = async (res: Response) => {
	const detail = (await res.json().catch(() => null))?.detail || res.statusText;
	return new Error(`${res.status} · ${typeof detail === 'string' ? detail : JSON.stringify(detail)}`);
};

async function request<T>(path: string, init?: RequestInit, signal?: AbortSignal): Promise<T> {
	const res = await fetch(`${BASE}${path}`, { ...init, signal });
	if (!res.ok) throw await fail(res);
	return res.json() as Promise<T>;
}

const json = (method: string, body: unknown): RequestInit => ({
	method,
	headers: { 'Content-Type': 'application/json' },
	body: JSON.stringify(body),
});
const id = encodeURIComponent;

type Loaded = [CaseDetail, Assessment | null];
const cases = new Map<string, { at: number; p: Promise<Loaded>; v?: Loaded; err?: string }>();
export const peekCase = (caseId: string) => cases.get(caseId)?.v;
export const peekAssessError = (caseId: string) => cases.get(caseId)?.err;
const forget = <T>(caseId: string, p: Promise<T>) => {
	cases.delete(caseId);
	return p.finally(() => cases.delete(caseId));
};

export function loadCase(caseId: string, maxAge = 0, signal?: AbortSignal): Promise<Loaded> {
	const hit = cases.get(caseId);
	if (hit && Date.now() - hit.at <= maxAge) return hit.p;
	let err: string | undefined;
	const p: Promise<Loaded> = Promise.all([
		getCase(caseId, signal),
		assess(caseId, signal).catch((e) => {
			if (signal?.aborted) throw e;
			err = e instanceof Error ? e.message : String(e);
			return null;
		}),
	]);
	const entry: { at: number; p: Promise<Loaded>; v?: Loaded; err?: string } = { at: Date.now(), p, v: hit?.v };
	signal?.addEventListener('abort', () => void (entry.at = 0), { once: true });
	p.then(
		(v) => {
			entry.v = v;
			entry.err = err;
			if (err) entry.at = 0;
		},
		() => void (entry.at = 0),
	);
	cases.delete(caseId);
	cases.set(caseId, entry);
	if (cases.size > 30) cases.delete(cases.keys().next().value!);
	return p;
}

export const prefetchCase = (caseId: string) => void loadCase(caseId, 30_000).catch(() => null);

export const getStatus = (signal?: AbortSignal) => request<AssistantStatus>('/assistant/status', undefined, signal);
export const listCases = (signal?: AbortSignal) => request<{ sessions: CaseSummary[] }>('/assistant/sessions', undefined, signal).then((r) => r.sessions);
export const getCase = (caseId: string, signal?: AbortSignal) => request<CaseDetail>(`/assistant/session/${id(caseId)}`, undefined, signal);
export const deleteCase = (caseId: string) => forget(caseId, request<unknown>(`/assistant/session/${id(caseId)}`, { method: 'DELETE' }));
export const renameCase = (caseId: string, title: string) => forget(caseId, request<CaseSummary>(`/assistant/session/${id(caseId)}`, json('PATCH', { title })));
export const deleteEvidence = (caseId: string, attachmentId: string) =>
	forget(caseId, request<unknown>(`/assistant/session/${id(caseId)}/evidence/${id(attachmentId)}`, { method: 'DELETE' }));
export const explore = (caseId: string) => forget(caseId, request<{ nodes: Probe[] }>(`/cases/${id(caseId)}/explore`, { method: 'POST' }));
export const confirmProduct = (caseId: string, artifactId: string) =>
	forget(caseId, request<unknown>(`/cases/${id(caseId)}/evidence/${id(artifactId)}/product`, { method: 'POST' }));
export const assess = (caseId: string, signal?: AbortSignal) => request<Assessment>(`/assess/${id(caseId)}`, undefined, signal);
export const evidenceImageUrl = (caseId: string, attachmentId: string) => `${BASE}/assistant/session/${id(caseId)}/evidence/${id(attachmentId)}/image`;
export const staticReportUrl = (caseId: string) => `${BASE}/assess/${id(caseId)}/report`;
export const extract = (caseId: string, signal?: AbortSignal) => forget(caseId, request<unknown>('/extract', json('POST', { session_id: caseId }), signal));
export const getSettings = () => request<{ assistant: AssistantSettings }>('/settings').then((r) => r.assistant);
export const saveSettings = (patch: AssistantSettings) => request<unknown>('/settings', json('PATCH', { assistant: patch }));
export const getOllamaModels = () => request<OllamaModelsInfo>('/settings/ollama-models');

export function createCase(title: string, id?: string, signal?: AbortSignal) {
	const form = new FormData();
	form.append('title', title);
	if (id) form.append('id', id);
	return request<CaseSummary>('/assistant/sessions', { method: 'POST', body: form }, signal);
}

export type Added = { artifact_id: string; kind: string; verdict: string; score: number };
export const addEvidence = (caseId: string, form: FormData, signal?: AbortSignal) =>
	forget(caseId, request<Added>(`/cases/${id(caseId)}/evidence`, { method: 'POST', body: form }, signal));

/** POST a chat message and feed each server-sent event to `onEvent` as it arrives. */
export const streamChat = (caseId: string, message: string, onEvent: (event: ChatEvent) => void, signal?: AbortSignal, editTurn?: number) =>
	forget(caseId, chat(caseId, message, onEvent, signal, editTurn));

export const assessStream = (caseId: string, onEvent: (event: ChatEvent) => void, signal?: AbortSignal) =>
	forget(
		caseId,
		fetch(`${BASE}/assess/${id(caseId)}/stream`, { signal }).then(async (res) => {
			let a: Assessment | undefined;
			let error = '';
			await sse(res, (ev) => {
				if (ev.type === 'case') a = ev.assessment;
				else if (ev.type === 'error') error = ev.error;
				else onEvent(ev);
			});
			if (!a) throw new Error(error || 'Không chấm được vụ này');
			return a;
		}),
	);

async function chat(caseId: string, message: string, onEvent: (event: ChatEvent) => void, signal?: AbortSignal, editTurn?: number) {
	return sse(await fetch(`${BASE}/assistant/chat`, { ...json('POST', { session_id: caseId, message, edit_turn: editTurn }), signal }), onEvent);
}

async function sse(res: Response, onEvent: (event: ChatEvent) => void) {
	if (!res.ok || !res.body) throw await fail(res);
	const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
	let buffer = '';
	for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
		const frames = (buffer + chunk.value).split('\n\n');
		buffer = frames.pop() ?? '';
		for (const frame of frames)
			for (const line of frame.split('\n')) {
				if (!line.startsWith('data: ') || line === 'data: [DONE]') continue;
				try {
					onEvent(JSON.parse(line.slice(6)) as ChatEvent);
				} catch {
					// skip a malformed frame
				}
			}
	}
}
