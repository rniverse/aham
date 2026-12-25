import { config } from '@config';
import { oauth$base } from './base.service';

export const service$oauth$google = oauth$base.create({
	url: {
		authorize: 'https://accounts.google.com/o/oauth2/v2/auth',
		token: 'https://oauth2.googleapis.com/token',
		jwks: 'https://www.googleapis.com/oauth2/v3/certs',
		redirect: config.google.redirectURI,
	},
	// Google issues both forms
	issuers: ['https://accounts.google.com', 'accounts.google.com'],
	client: {
		id: config.google.client.id,
		secret: config.google.client.secret,
	},
	scope: 'openid email profile',
	mapper: {
		profile: (claims) => {
			const email = typeof claims.email === 'string' ? claims.email : '';
			return {
				providerAccountId: String(claims.sub),
				email,
				// no email claim means nothing verified to link or create against
				emailVerified: claims.email_verified === true && email !== '',
				name: typeof claims.name === 'string' ? claims.name : undefined,
			};
		},
	},
});
