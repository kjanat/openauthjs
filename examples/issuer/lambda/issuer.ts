import { issuer } from '@kjanat/openauth';
import { PasswordProvider } from '@kjanat/openauth/provider/password';
import { PasswordUI } from '@kjanat/openauth/ui/password';
import { handle } from '@hono/aws-lambda';
import { subjects } from '../../subjects.js';

async function getUser(email: string) {
	// Get user from database
	// Return user ID
	return '123';
}

const app = issuer({
	subjects,
	providers: {
		password: PasswordProvider(
			PasswordUI({
				sendCode: async (email, code) => {
					console.log(email, code);
				},
			}),
		),
	},
	success: async (ctx, value) => {
		if (value.provider === 'password') {
			return ctx.subject('user', {
				id: await getUser(value.email),
			});
		}
		throw new Error('Invalid provider');
	},
});

// @ts-ignore
export const handler = handle(app);
