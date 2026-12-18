import { t } from '@rniverse/utils/valibot'; // = valibot

// Reusable valibot field pipes, shared across the request schemas.

// NFC first, so the same address typed with composed or decomposed accents
// is one address.
export const email = t.pipe(
	t.string(),
	t.normalize('NFC'),
	t.email(),
	t.toLowerCase(),
);

// NFC so the same passphrase typed on two keyboards hashes the same. 128
// leaves room for passphrases; argon2 cost doesn't depend on the length.
export const password = t.pipe(
	t.string(),
	t.normalize('NFC'),
	t.minLength(8),
	t.maxLength(128),
);

/** A password being checked (signin, current password): NFC, no length rules. */
export const passwordAttempt = t.pipe(t.string(), t.normalize('NFC'));

export const username = t.pipe(
	t.string(),
	t.minLength(3),
	t.maxLength(32),
	t.regex(/^[a-zA-Z0-9]+(?:[_.][a-zA-Z0-9]+)*$/),
	t.toLowerCase(),
);

// Letters of any script (with their combining marks) and digits, in words
// joined by a single space, ".", "-" or apostrophe: "José", "O'Brien",
// "Anne-Marie", "李雷", "J. R. R. Tolkien". No leading, doubled or trailing
// separator.
export const name = t.pipe(
	t.string(),
	t.normalize('NFC'),
	t.maxLength(64),
	t.regex(/^[\p{L}\p{M}\p{N}]+(?:(?:[ .'’-]|\. )[\p{L}\p{M}\p{N}]+)*$/u),
);
