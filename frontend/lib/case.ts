// The case being worked on, remembered per browser. A private window may refuse storage: then it
// simply lasts for this page load.
const KEY = 'sg.sid';
let memory: string | null = null;

export function readCaseId(): string | null {
	try {
		return localStorage.getItem(KEY) ?? memory;
	} catch {
		return memory;
	}
}

export function saveCaseId(id: string | null) {
	memory = id;
	try {
		if (id) localStorage.setItem(KEY, id);
		else localStorage.removeItem(KEY);
	} catch {
		// private mode
	}
}
