--!strict
--!optimize 2

--[=[
	Cryptography library: SHA256

	Sizes:
		DigestSize: 32 bytes
		BlockSize:  64 bytes

	Return type: buffer
	Example usage:
		local Message = buffer.fromstring("Hello World")
		local HashBuffer = SHA256.Digest(Message)
--]=]

local Lazy = require("../../Lazy")
local Core = require("./Internal/SHA256")

local Digest = Core.Digest
local IV_256 = Core.IV_256

@noinline
local function FormatMessageError(Message: unknown): string
	return `Message must be a buffer, got {typeof(Message)}`
end

@native
local function SHA256(Message: buffer): buffer
	if typeof(Message) ~= "buffer" then
		error(FormatMessageError(Message), 2)
	end

	return Digest(Message, IV_256, 32)
end

local SPEC = {
	Hash = SHA256,
	BlockBytes = 64,
	OutputBytes = 32,
	State = { Digest = Digest, Compress = Core.Compress, IV = IV_256, StateBytes = 32 },
}

local Exports = {
	DigestSize = 32,
	BlockSize = 64,
	Digest = SHA256,
}

return Lazy.Attach(Exports, {
	NewHMAC = function()
		return require("../HMAC").NewFor(SPEC)
	end,
	HKDF = function()
		return require("../HKDF").For(SPEC)
	end,
})
