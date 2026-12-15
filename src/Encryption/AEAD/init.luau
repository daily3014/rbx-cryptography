--[=[
	Cryptography library: ChaCha20-Poly1305 AEAD

	Sizes:
		Key: 32 bytes
		Nonce: 12 bytes (24 with XChaCha20)
		Tag: 16 bytes

	Return type: buffer, buffer (ciphertext, tag)
	Decrypt returns nil when authentication fails or untrusted inputs
	(Ciphertext, Nonce, Tag, AAD) have invalid types or lengths.

	Example usage:
		local Plaintext = buffer.fromstring("Hello World")
		local Key = CSPRNG.RandomBytes(32)
		local Nonce = CSPRNG.RandomBytes(12)
		local AAD = buffer.fromstring("additional data")

		local Ciphertext, Tag = AEAD.Encrypt(Plaintext, Key, Nonce, AAD, UseXChaCha20)
		local DecryptedText = AEAD.Decrypt(Ciphertext, Key, Nonce, Tag, AAD, UseXChaCha20)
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

local AEAD = {
	ChaCha20 = ChaCha.ChaCha20,
	XChaCha20 = ChaCha.XChaCha20,
	Poly1305 = Poly1305.Tag,
	Internal = {
		HChaCha20 = ChaCha.HChaCha20,
	},
}

local FormatEncryptError: (unknown, unknown, unknown, unknown, unknown) -> string
-- stylua: ignore
FormatEncryptError = function(Plaintext: unknown, Key: unknown, Nonce: unknown, AAD: unknown, UseXChaCha20: unknown): string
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
	if UseXChaCha20 ~= nil and type(UseXChaCha20) ~= "boolean" then
		return `UseXChaCha20 must be a boolean or nil, got {typeof(UseXChaCha20)}`
	end
	local NonceSize = if UseXChaCha20 == true then XCHACHA20_NONCE_SIZE else CHACHA20_NONCE_SIZE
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

local FormatKeyError: (unknown) -> string
FormatKeyError = function(Key: unknown): string
	if Key == nil then
		return "Key cannot be nil"
	end
	if typeof(Key) ~= "buffer" then
		return `Key must be a buffer, got {typeof(Key)}`
	end
	return `Key must be exactly {CHACHA20_KEY_SIZE} bytes long, got {buffer.len(Key)} bytes`
end

local FormatXChaChaError: (unknown) -> string
FormatXChaChaError = function(UseXChaCha20: unknown): string
	return `UseXChaCha20 must be a boolean or nil, got {typeof(UseXChaCha20)}`
end

-- stylua: ignore
@native
function AEAD.Encrypt(Plaintext: buffer, Key: buffer, Nonce: buffer, AAD: buffer?, UseXChaCha20: boolean?): (buffer, buffer)
	local XChaCha = UseXChaCha20 == true
	local NonceSize = if XChaCha then XCHACHA20_NONCE_SIZE else CHACHA20_NONCE_SIZE
	-- stylua: ignore
	if typeof(Plaintext) ~= "buffer" or typeof(Key) ~= "buffer" or typeof(Nonce) ~= "buffer" or (UseXChaCha20 ~= nil and type(UseXChaCha20) ~= "boolean") or (AAD ~= nil and typeof(AAD) ~= "buffer") or buffer.len(Key) ~= CHACHA20_KEY_SIZE or buffer.len(Nonce) ~= NonceSize then
		error(FormatEncryptError(Plaintext, Key, Nonce, AAD, UseXChaCha20), 2)
	end

	local Ciphertext, AuthenticationKey = AeadEncrypt(Key, Nonce, XChaCha, Plaintext)
	local Tag = AeadTag(AuthenticationKey, AAD, Ciphertext)

	return Ciphertext, Tag
end

-- stylua: ignore
@native
function AEAD.Decrypt(Ciphertext: buffer, Key: buffer, Nonce: buffer, Tag: buffer, AAD: buffer?, UseXChaCha20: boolean?): buffer?
	if typeof(Key) ~= "buffer" or buffer.len(Key) ~= CHACHA20_KEY_SIZE then
		error(FormatKeyError(Key), 2)
	end

	-- stylua: ignore
	if typeof(Ciphertext) ~= "buffer" or typeof(Nonce) ~= "buffer" or typeof(Tag) ~= "buffer" or (AAD ~= nil and typeof(AAD) ~= "buffer") then
		return nil
	end

	if UseXChaCha20 ~= nil and type(UseXChaCha20) ~= "boolean" then
		error(FormatXChaChaError(UseXChaCha20), 2)
	end
	local XChaCha = UseXChaCha20 == true
	local RequiredNonceLength = if XChaCha then XCHACHA20_NONCE_SIZE else CHACHA20_NONCE_SIZE
	if buffer.len(Nonce) ~= RequiredNonceLength or buffer.len(Tag) ~= POLY1305_TAG_SIZE then
		return nil
	end

	local State, AuthenticationKey = AeadKeySetup(Key, Nonce, XChaCha)
	if not AeadVerify(AuthenticationKey, AAD, Ciphertext, Tag) then
		return nil
	end

	return AeadCrypt(State, Ciphertext)
end

return table.freeze(AEAD)
