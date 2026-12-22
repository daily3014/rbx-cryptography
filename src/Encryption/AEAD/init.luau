--[=[
	Cryptography library: ChaCha20-Poly1305 and XChaCha20-Poly1305 AEAD

	Sizes:
		Key: 32 bytes
		Nonce: 12 bytes (ChaCha20Poly1305), 24 bytes (XChaCha20Poly1305)
		Tag: 16 bytes

	Return type: buffer, buffer (ciphertext, tag)
	Decrypt returns nil when authentication fails or untrusted inputs
	(Ciphertext, Nonce, Tag, AAD) have invalid types or lengths.

	Example usage:
		local Plaintext = buffer.fromstring("Hello World")
		local Key = CSPRNG.RandomBytes(32)
		local Nonce = CSPRNG.RandomBytes(12)
		local AAD = buffer.fromstring("additional data")

		local Ciphertext, Tag = ChaCha20Poly1305.Encrypt(Plaintext, Key, Nonce, AAD)
		local DecryptedText = ChaCha20Poly1305.Decrypt(Ciphertext, Key, Nonce, Tag, AAD)
--]=]

--!strict
--!optimize 2

local ChaCha = require("@self/ChaCha")
local Poly1305 = require("@self/Poly1305")
local AeadEncrypt = ChaCha.AeadEncrypt
local AeadKeySetup = ChaCha.AeadKeySetup
local AeadCrypt = ChaCha.AeadCrypt
local AeadTag = Poly1305.AeadTag
local AeadVerify = Poly1305.AeadVerify

local CHACHA20_KEY_SIZE = 32
local CHACHA20_NONCE_SIZE = 12
local XCHACHA20_NONCE_SIZE = 24
local POLY1305_TAG_SIZE = 16

-- stylua: ignore
@noinline
local function FormatEncryptError(Plaintext: unknown, Key: unknown, Nonce: unknown, AAD: unknown, NonceSize: number): string
	if Plaintext == nil then
		return "Plaintext cannot be nil"
	end
	if typeof(Plaintext) ~= "buffer" then
		return `Plaintext must be a buffer, got {typeof(Plaintext)}`
	end
	if Key == nil then
		return "Key cannot be nil"
	end
	if typeof(Key) ~= "buffer" then
		return `Key must be a buffer, got {typeof(Key)}`
	end
	if buffer.len(Key) ~= CHACHA20_KEY_SIZE then
		return `Key must be exactly {CHACHA20_KEY_SIZE} bytes long, got {buffer.len(Key)} bytes`
	end
	if Nonce == nil then
		return "Nonce cannot be nil"
	end
	if typeof(Nonce) ~= "buffer" then
		return `Nonce must be a buffer, got {typeof(Nonce)}`
	end
	if buffer.len(Nonce) ~= NonceSize then
		return `Nonce must be exactly {NonceSize} bytes long, got {buffer.len(Nonce)} bytes`
	end
	return `AAD must be a buffer or nil, got {typeof(AAD)}`
end

@noinline
local function FormatKeyError(Key: unknown): string
	if Key == nil then
		return "Key cannot be nil"
	end
	if typeof(Key) ~= "buffer" then
		return `Key must be a buffer, got {typeof(Key)}`
	end
	return `Key must be exactly {CHACHA20_KEY_SIZE} bytes long, got {buffer.len(Key)} bytes`
end

local function MakeCipher(NonceSize: number, UseXChaCha20: boolean)
	@native
	local function Encrypt(Plaintext: buffer, Key: buffer, Nonce: buffer, AAD: buffer?): (buffer, buffer)
		-- stylua: ignore
		if typeof(Plaintext) ~= "buffer" or typeof(Key) ~= "buffer" or typeof(Nonce) ~= "buffer" or (AAD ~= nil and typeof(AAD) ~= "buffer") or buffer.len(Key) ~= CHACHA20_KEY_SIZE or buffer.len(Nonce) ~= NonceSize then
			error(FormatEncryptError(Plaintext, Key, Nonce, AAD, NonceSize), 2)
		end

		local Ciphertext, AuthenticationKey = AeadEncrypt(Key, Nonce, UseXChaCha20, Plaintext)
		local Tag = AeadTag(AuthenticationKey, AAD, Ciphertext)

		return Ciphertext, Tag
	end

	@native
	local function Decrypt(Ciphertext: buffer, Key: buffer, Nonce: buffer, Tag: buffer, AAD: buffer?): buffer?
		if typeof(Key) ~= "buffer" or buffer.len(Key) ~= CHACHA20_KEY_SIZE then
			error(FormatKeyError(Key), 2)
		end

		-- stylua: ignore
		if typeof(Ciphertext) ~= "buffer" or typeof(Nonce) ~= "buffer" or typeof(Tag) ~= "buffer" or (AAD ~= nil and typeof(AAD) ~= "buffer") then
			return nil
		end

		if buffer.len(Nonce) ~= NonceSize or buffer.len(Tag) ~= POLY1305_TAG_SIZE then
			return nil
		end

		local State, AuthenticationKey = AeadKeySetup(Key, Nonce, UseXChaCha20)
		if not AeadVerify(AuthenticationKey, AAD, Ciphertext, Tag) then
			return nil
		end

		return AeadCrypt(State, Ciphertext)
	end

	return table.freeze({
		Encrypt = Encrypt,
		Decrypt = Decrypt,
	})
end

return table.freeze({
	ChaCha20Poly1305 = MakeCipher(CHACHA20_NONCE_SIZE, false),
	XChaCha20Poly1305 = MakeCipher(XCHACHA20_NONCE_SIZE, true),
})
