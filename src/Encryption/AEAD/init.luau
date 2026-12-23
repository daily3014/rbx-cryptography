--!strict
--!optimize 2

--[=[
	Cryptography library: ChaCha20-Poly1305 and XChaCha20-Poly1305 AEAD

	Sizes:
		KeySize:   32 bytes
		NonceSize: 12 bytes (ChaCha20Poly1305), 24 bytes (XChaCha20Poly1305)
		TagSize:   16 bytes

	Return type: frozen table with ChaCha20Poly1305 and XChaCha20Poly1305
	Example usage:
		local Cipher = ChaCha20Poly1305.New(Key)
		local Ciphertext, Tag = Cipher.Encrypt(Plaintext, Nonce, AAD)
		local Plaintext = Cipher.Decrypt(Ciphertext, Nonce, Tag, AAD)
		Cipher.Clear()
--]=]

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

export type Cipher = {
	read Encrypt: (Plaintext: buffer, Nonce: buffer, AAD: buffer?) -> (buffer, buffer),
	read Decrypt: (Ciphertext: buffer, Nonce: buffer, Tag: buffer, AAD: buffer?) -> buffer?,
	read Clear: () -> (),
}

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

@noinline
local function FormatEncryptError(Plaintext: unknown, Nonce: unknown, AAD: unknown, NonceSize: number): string
	if Plaintext == nil then
		return "Plaintext cannot be nil"
	end
	if typeof(Plaintext) ~= "buffer" then
		return `Plaintext must be a buffer, got {typeof(Plaintext)}`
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

local function MakeScheme(NonceSize: number, UseXChaCha20: boolean)
	local function New(Key: buffer): Cipher
		if typeof(Key) ~= "buffer" or buffer.len(Key) ~= CHACHA20_KEY_SIZE then
			error(FormatKeyError(Key), 2)
		end

		local KeyCopy = buffer.create(CHACHA20_KEY_SIZE)
		buffer.copy(KeyCopy, 0, Key, 0, CHACHA20_KEY_SIZE)
		local Cleared = false

		return table.freeze({
			Encrypt = @native function(Plaintext: buffer, Nonce: buffer, AAD: buffer?): (buffer, buffer)
				if Cleared then
					error("AEAD cipher has been cleared", 2)
				end
				-- stylua: ignore
				if typeof(Plaintext) ~= "buffer" or typeof(Nonce) ~= "buffer" or (AAD ~= nil and typeof(AAD) ~= "buffer") or buffer.len(Nonce) ~= NonceSize then
					error(FormatEncryptError(Plaintext, Nonce, AAD, NonceSize), 2)
				end

				local Ciphertext, AuthenticationKey = AeadEncrypt(KeyCopy, Nonce, UseXChaCha20, Plaintext)
				local Tag = AeadTag(AuthenticationKey, AAD, Ciphertext)
				return Ciphertext, Tag
			end,

			Decrypt = @native function(Ciphertext: buffer, Nonce: buffer, Tag: buffer, AAD: buffer?): buffer?
				if Cleared then
					error("AEAD cipher has been cleared", 2)
				end
				-- stylua: ignore
				if typeof(Ciphertext) ~= "buffer" or typeof(Nonce) ~= "buffer" or typeof(Tag) ~= "buffer" or (AAD ~= nil and typeof(AAD) ~= "buffer") then
					return nil
				end
				if buffer.len(Nonce) ~= NonceSize or buffer.len(Tag) ~= POLY1305_TAG_SIZE then
					return nil
				end

				local State, AuthenticationKey = AeadKeySetup(KeyCopy, Nonce, UseXChaCha20)
				if not AeadVerify(AuthenticationKey, AAD, Ciphertext, Tag) then
					return nil
				end
				return AeadCrypt(State, Ciphertext)
			end,

			Clear = function(): ()
				buffer.fill(KeyCopy, 0, 0)
				Cleared = true
			end,
		})
	end

	return table.freeze({
		KeySize = CHACHA20_KEY_SIZE,
		NonceSize = NonceSize,
		TagSize = POLY1305_TAG_SIZE,
		New = New,
	})
end

return table.freeze({
	ChaCha20Poly1305 = MakeScheme(CHACHA20_NONCE_SIZE, false),
	XChaCha20Poly1305 = MakeScheme(XCHACHA20_NONCE_SIZE, true),
})
