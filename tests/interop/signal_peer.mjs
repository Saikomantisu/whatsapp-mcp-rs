// The other side of the `talks_to_the_javascript_libsignal` test: the npm package `libsignal`, version 7.
// Reads one JSON command per line and answers with one JSON line. Bytes are base64.
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { createInterface } from 'node:readline'

const signal = createRequire(join(process.env.LIBSIGNAL_JS, 'index.js'))('libsignal')
const text = bytes => Buffer.from(bytes).toString('base64')
const bytes = text => new Uint8Array(Buffer.from(text, 'base64'))

// WhatsApp sends public keys without the type byte that this library puts in front.
const withoutType = key => text(key.subarray(-32))
const withType = text => new Uint8Array([5, ...bytes(text)])

const identityKeyPair = signal.generateIdentityKeyPair()
const registrationId = signal.generateRegistrationId()
const signed = signal.generateSignedPreKey(identityKeyPair, 7)
const them = signal.createAddress('them', 0)
const rows = { sessions: {}, identities: {}, preKeys: {} }
const store = {
	getLocalIdentity: () => ({ identityKeyPair, registrationId }),
	loadSession: id => rows.sessions[id],
	loadIdentity: id => rows.identities[id],
	loadPreKey: id => rows.preKeys[id],
	loadSignedPreKey: id => (id === signed.keyId ? signed : undefined),
	commit: writes => Object.keys(writes).forEach(kind => Object.assign(rows[kind], writes[kind]))
}

const commands = {
	bundle({ oneTimeId }) {
		const key = signal.generatePreKey(oneTimeId)
		rows.preKeys[oneTimeId] = key.keyPair
		return {
			registration: registrationId,
			identity: withoutType(identityKeyPair.public),
			signedId: signed.keyId,
			signed: withoutType(signed.keyPair.public),
			signature: text(signed.signature),
			oneTime: withoutType(key.keyPair.public)
		}
	},
	async start({ registration, identity, signedId, signed, signature, oneTimeId, oneTime }) {
		await signal.processPreKeyBundle(store, them, {
			registrationId: registration,
			identityKey: withType(identity),
			signedPreKey: { keyId: signedId, publicKey: withType(signed), signature: bytes(signature) },
			preKey: { keyId: oneTimeId, publicKey: withType(oneTime) }
		})
		return {}
	},
	async encrypt({ plaintext }) {
		const { type, ciphertext } = await signal.encrypt(store, them, new TextEncoder().encode(plaintext))
		return { type, ciphertext: text(ciphertext) }
	},
	async decrypt({ type, ciphertext }) {
		const plaintext = await signal.decrypt(store, them, { type, ciphertext: bytes(ciphertext) })
		return { plaintext: new TextDecoder().decode(plaintext) }
	},
	preKeysLeft: () => ({ ids: Object.keys(rows.preKeys).filter(id => rows.preKeys[id]).map(Number) })
}

for await (const line of createInterface({ input: process.stdin })) {
	const { command, ...options } = JSON.parse(line)
	const answer = await Promise.resolve(options).then(commands[command]).catch(error => ({ error: error.code ?? String(error) }))
	console.log(JSON.stringify(answer))
}
