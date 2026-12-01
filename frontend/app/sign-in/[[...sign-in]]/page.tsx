import { SignIn } from '@clerk/nextjs';
import { AuthShell } from '@/features/auth/auth-shell';

export default function SignInPage() {
	return (
		<AuthShell>
			<SignIn />
		</AuthShell>
	);
}
