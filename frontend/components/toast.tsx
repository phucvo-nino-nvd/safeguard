'use client';

import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from 'react';
import s from './toast.module.css';

type Toast = (message: string, ok?: boolean) => void;
const ToastContext = createContext<Toast>(() => {});

export function ToastProvider({ children }: { children: ReactNode }) {
	const [state, setState] = useState({ message: '', ok: false, show: false });
	const timer = useRef<ReturnType<typeof setTimeout>>();
	const toast = useCallback<Toast>((message, ok = false) => {
		setState({ message, ok, show: true });
		clearTimeout(timer.current);
		timer.current = setTimeout(() => setState((prev) => ({ ...prev, show: false })), 4200);
	}, []);
	return (
		<ToastContext.Provider value={toast}>
			{children}
			<div role="status" aria-live="polite" className={`${s.toast} ${state.show ? s.show : ''} ${state.ok ? s.ok : ''}`}>
				{state.message}
			</div>
		</ToastContext.Provider>
	);
}

export const useToast = () => useContext(ToastContext);
