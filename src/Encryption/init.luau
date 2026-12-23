--!strict

local Lazy = require("./Lazy")

export type Cipher = {
	read Encrypt: (Plaintext: buffer, Nonce: buffer, AAD: buffer?) -> (buffer, buffer),
	read Decrypt: (Ciphertext: buffer, Nonce: buffer, Tag: buffer, AAD: buffer?) -> buffer?,
	read Clear: () -> (),
}

local Algorithms = Lazy.Group("Encryption", {
	ChaCha20Poly1305 = function()
		return require("@self/AEAD").ChaCha20Poly1305
	end,
	XChaCha20Poly1305 = function()
		return require("@self/AEAD").XChaCha20Poly1305
	end,
	AES = function()
		return require("@self/AES")
	end,
})

return Algorithms
