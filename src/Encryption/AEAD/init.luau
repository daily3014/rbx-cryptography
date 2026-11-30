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

local function ValidateBuffer(Name: string, Value: unknown, Length: number?): ()
	if Value == nil then
		error(`{Name} cannot be nil`, 3)
	end

	if typeof(Value) ~= "buffer" then
		error(`{Name} must be a buffer, got {typeof(Value)}`, 3)
	end

	local ValueLength = buffer.len(Value)
	if Length ~= nil and ValueLength ~= Length then
		error(`{Name} must be exactly {Length} bytes long, got {ValueLength} bytes`, 3)
	end
end

local AEAD = {
	ChaCha20 = ChaCha.ChaCha20,
	XChaCha20 = ChaCha.XChaCha20,
	Poly1305 = Poly1305.Tag,
	Internal = {
		HChaCha20 = ChaCha.HChaCha20,
	},
}

function AEAD.Encrypt(Message: buffer, Key: buffer, Nonce: buffer, AdditionalAuthData: buffer?, UseXChaCha20: boolean?): (buffer, buffer)
	ValidateBuffer("Message", Message)
	ValidateBuffer("Key", Key, CHACHA20_KEY_SIZE)
	local XChaCha = UseXChaCha20 == true
	ValidateBuffer("Nonce", Nonce, if XChaCha then XCHACHA20_NONCE_SIZE else CHACHA20_NONCE_SIZE)
	if AdditionalAuthData ~= nil and typeof(AdditionalAuthData) ~= "buffer" then
		error(`AdditionalAuthData must be a buffer, got {typeof(AdditionalAuthData)}`, 2)
	end

	local State, AuthenticationKey = AeadKeySetup(Key, Nonce, XChaCha)
	local Ciphertext = AeadCrypt(State, Message)
	local Tag = AeadTag(AuthenticationKey, AdditionalAuthData or EMPTY, Ciphertext)

	return Ciphertext, Tag
end

function AEAD.Decrypt(Ciphertext: buffer, Key: buffer, Nonce: buffer, Tag: buffer, AdditionalAuthData: buffer?, UseXChaCha20: boolean?): buffer?
	ValidateBuffer("Key", Key, CHACHA20_KEY_SIZE)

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
