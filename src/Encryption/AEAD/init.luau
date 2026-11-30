--[=[
	Cryptography library: ChaCha20-Poly1305 AEAD
	
	Sizes:
		Key: 32 bytes
		Nonce: 12 bytes (24 with XChaCha20)
		Tag: 16 bytes

	Return type: buffer, buffer (ciphertext, tag)
	Example usage:
		local Plaintext = buffer.fromstring("Hello World")
		local Key = buffer.fromstring(string.rep("k", 32))
		local Nonce = buffer.fromstring(string.rep("n", 12))
		local AAD = buffer.fromstring("additional data")

		local Ciphertext, Tag = AEAD.Encrypt(Plaintext, Key, Nonce, AAD, UseXChaCha20)
		local DecryptedText = AEAD.Decrypt(Ciphertext, Key, Nonce, Tag, AAD, UseXChaCha20)
--]=]

--!strict
--!optimize 2

local ChaCha = require("@self/ChaCha")
local Poly1305 = require("@self/Poly1305")
local AeadKeySetup = ChaCha.AeadKeySetup
local AeadCrypt = ChaCha.AeadCrypt
local AeadTag = Poly1305.AeadTag
local AeadVerify = Poly1305.AeadVerify

local CHACHA20_KEY_SIZE = 32
local CHACHA20_NONCE_SIZE = 12
local XCHACHA20_NONCE_SIZE = 24
local POLY1305_TAG_SIZE = 16

local EMPTY = buffer.create(0)

local AEAD = {
	ChaCha20 = ChaCha.ChaCha20,
	XChaCha20 = ChaCha.XChaCha20,
	Poly1305 = Poly1305.Tag,
	Internal = {
		HChaCha20 = ChaCha.HChaCha20,
	},
}

function AEAD.Encrypt(Message: buffer, Key: buffer, Nonce: buffer, AdditionalAuthData: buffer?, UseXChaCha20: boolean?): (buffer, buffer)
	if Message == nil then error("Message cannot be nil", 2) end
	if typeof(Message) ~= "buffer" then error(`Message must be a buffer, got {typeof(Message)}`, 2) end
	if Key == nil then error("Key cannot be nil", 2) end
	if typeof(Key) ~= "buffer" then error(`Key must be a buffer, got {typeof(Key)}`, 2) end
	if buffer.len(Key) ~= CHACHA20_KEY_SIZE then error(`Key must be exactly {CHACHA20_KEY_SIZE} bytes long, got {buffer.len(Key)} bytes`, 2) end
	local XChaCha = UseXChaCha20 == true
	local NonceSize = if XChaCha then XCHACHA20_NONCE_SIZE else CHACHA20_NONCE_SIZE
	if Nonce == nil then error("Nonce cannot be nil", 2) end
	if typeof(Nonce) ~= "buffer" then error(`Nonce must be a buffer, got {typeof(Nonce)}`, 2) end
	if buffer.len(Nonce) ~= NonceSize then error(`Nonce must be exactly {NonceSize} bytes long, got {buffer.len(Nonce)} bytes`, 2) end
	if AdditionalAuthData ~= nil and typeof(AdditionalAuthData) ~= "buffer" then error(`AdditionalAuthData must be a buffer, got {typeof(AdditionalAuthData)}`, 2) end

	local State, AuthenticationKey = AeadKeySetup(Key, Nonce, XChaCha)
	local Ciphertext = AeadCrypt(State, Message)
	local Tag = AeadTag(AuthenticationKey, AdditionalAuthData or EMPTY, Ciphertext)

	return Ciphertext, Tag
end

function AEAD.Decrypt(Ciphertext: buffer, Key: buffer, Nonce: buffer, Tag: buffer, AdditionalAuthData: buffer?, UseXChaCha20: boolean?): buffer?
	if Key == nil then error("Key cannot be nil", 2) end
	if typeof(Key) ~= "buffer" then error(`Key must be a buffer, got {typeof(Key)}`, 2) end
	if buffer.len(Key) ~= CHACHA20_KEY_SIZE then error(`Key must be exactly {CHACHA20_KEY_SIZE} bytes long, got {buffer.len(Key)} bytes`, 2) end

	if typeof(Ciphertext) ~= "buffer" or typeof(Nonce) ~= "buffer" or typeof(Tag) ~= "buffer" then
		return nil
	end

	if AdditionalAuthData ~= nil and typeof(AdditionalAuthData) ~= "buffer" then
		return nil
	end

	local XChaCha = UseXChaCha20 == true
	local RequiredNonceLength = if XChaCha then XCHACHA20_NONCE_SIZE else CHACHA20_NONCE_SIZE
	if buffer.len(Nonce) ~= RequiredNonceLength or buffer.len(Tag) ~= POLY1305_TAG_SIZE then
		return nil
	end

	local State, AuthenticationKey = AeadKeySetup(Key, Nonce, XChaCha)
	if not AeadVerify(AuthenticationKey, AdditionalAuthData or EMPTY, Ciphertext, Tag) then
		return nil
	end

	return AeadCrypt(State, Ciphertext)
end

return AEAD
