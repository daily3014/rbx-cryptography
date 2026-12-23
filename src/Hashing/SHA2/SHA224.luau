--!strict
--!optimize 2

--[=[
	Cryptography library: SHA224

	Sizes:
		DigestSize: 28 bytes
		BlockSize:  64 bytes

	Return type: buffer
	Example usage:
		local Message = buffer.fromstring("Hello World")
		local HashBuffer = SHA224.Digest(Message)
--]=]

local Lazy = require("../../Lazy")
local Core = require("./Internal/SHA256")

local Digest = Core.Digest
local IV_224 = Core.IV_224

@native
local function SHA224(Message: buffer): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end

	return Digest(Message, IV_224, 28)
end

local SPEC = {
	Hash = SHA224,
	BlockBytes = 64,
	OutputBytes = 28,
	State = { Digest = Digest, Compress = Core.Compress, IV = IV_224, StateBytes = 32 },
}

local Exports = {
	DigestSize = 28,
	BlockSize = 64,
	Digest = SHA224,
}

return Lazy.Attach(Exports, {
	NewHMAC = function()
		return require("../HMAC").NewFor(SPEC)
	end,
	HKDF = function()
		return require("../HKDF").For(SPEC)
	end,
})
