import type { IconName } from '../../components/icon.tsx';
import type { LogoKey } from './logo.tsx';
import type { Assessment, Check } from '../../shared/api/client.ts';

export type Phase = 'wait' | 'run' | 'done';
export type Status = 'ok' | 'hit' | 'nomatch' | 'off' | 'err';
export type InputKind = 'image' | 'audio' | 'url' | 'text' | 'eml';
export type Step = { phase: Phase; st?: Status; note?: string };
export type Run = { uploading: boolean; extract: Step; scoring: Phase; a?: Assessment; failed?: string; assessing?: string; missed?: string[] };

export const INPUT_ICON: Record<InputKind, IconName> = { image: 'image', audio: 'microphone', url: 'link', text: 'chat-text', eml: 'envelope' };
const CHECK_ICON: Partial<Record<Check['check'], IconName>> = {
	blacklist: 'list-magnifying-glass', web_search: 'globe', bank_account_reputation: 'list-magnifying-glass', market_price: 'globe', reverse_image: 'image',
	product_vision: 'image', vietqr: 'scan', channel_trust: 'shield-check', deep_probe: 'globe',
};

export const inputKind = (kind: string | null): InputKind => (kind === 'image' || kind === 'audio' || kind === 'url' || kind === 'eml' ? kind : 'text');

export const hostOf = (url: string) => {
	try {
		return new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`).hostname.replace(/^www\./, '');
	} catch {
		return url;
	}
};

const KIND_ICON: Record<Check['kind'], IconName> = {
	phone: 'phone-call', email: 'envelope', domain: 'globe', link: 'link', image: 'image', address: 'globe',
	vietqr: 'scan', bank_account: 'list-magnifying-glass', channel: 'shield-check', product: 'image',
};

const LOGO: Record<string, LogoKey> = {
	blacklist: 'feed', threat_intel: 'feed', domain_age: 'whois', safe_browsing: 'safebrowsing', urlhaus: 'urlhaus', virustotal: 'virustotal',
	expand: 'link', url_analyzer: 'link', platform_verify: 'link', reverse_image: 'lens', web_search: 'search', market_price: 'search', bank_account_reputation: 'search',
	geocode: 'maps', same_area: 'maps', place_reviews: 'maps', vietqr: 'vietqr', product_vision: 'agent', deep_probe: 'agent', scam_patterns: 'agent',
	web_live: 'reader',
};

export const checkArt = (c: Check) => ({ icon: CHECK_ICON[c.check] ?? KIND_ICON[c.kind], logo: LOGO[c.check] });
export const toolArt = (name: string) => ({ icon: 'shield-check' as IconName, logo: LOGO[name] });
