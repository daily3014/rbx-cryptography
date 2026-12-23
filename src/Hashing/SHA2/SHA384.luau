--!strict
--!optimize 2

--[=[
	Cryptography library: SHA384

	Sizes:
		DigestSize: 48 bytes
		BlockSize:  128 bytes

	Return type: buffer
	Example usage:
		local Message = buffer.fromstring("Hello World")
		local HashBuffer = SHA384.Digest(Message)
--]=]

local Lazy = require("../../Lazy")
local Core = require("./Internal/SHA512")

local Digest = Core.Digest
local IV_384 = Core.IV_384

@native
local function SHA384(Message: buffer): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end

	return Digest(Message, IV_384, 48)
end

local SPEC = {
	Hash = SHA384,
	BlockBytes = 128,
	OutputBytes = 48,
	State = { Digest = Digest, Compress = Core.Compress, IV = IV_384, StateBytes = 64 },
}

local Exports = {
	DigestSize = 48,
	BlockSize = 128,
	Digest = SHA384,
}

return Lazy.Attach(Exports, {
	NewHMAC = function()
		return require("../HMAC").NewFor(SPEC)
	end,
	HKDF = function()
		return require("../HKDF").For(SPEC)
	end,
})
