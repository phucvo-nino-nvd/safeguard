import { SignUp } from '@clerk/nextjs';
import { AuthShell } from '@/features/auth/auth-shell';

export default function SignUpPage() {
	return (
		<AuthShell>
			<SignUp />
		</AuthShell>
	);
}
