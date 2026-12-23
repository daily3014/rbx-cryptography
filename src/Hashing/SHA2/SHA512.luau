--!strict
--!optimize 2

--[=[
	Cryptography library: SHA512

	Sizes:
		DigestSize: 64 bytes
		BlockSize:  128 bytes

	Return type: buffer
	Example usage:
		local Message = buffer.fromstring("Hello World")
		local HashBuffer = SHA512.Digest(Message)
--]=]

local Lazy = require("../../Lazy")
local Core = require("./Internal/SHA512")

local Digest = Core.Digest
local IV_512 = Core.IV_512

@native
local function SHA512(Message: buffer): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end

	return Digest(Message, IV_512, 64)
end

local SPEC = {
	Hash = SHA512,
	BlockBytes = 128,
	OutputBytes = 64,
	State = { Digest = Digest, Compress = Core.Compress, IV = IV_512, StateBytes = 64 },
}

local Exports = {
	DigestSize = 64,
	BlockSize = 128,
	Digest = SHA512,
}

return Lazy.Attach(Exports, {
	NewHMAC = function()
		return require("../HMAC").NewFor(SPEC)
	end,
	HKDF = function()
		return require("../HKDF").For(SPEC)
	end,
})
