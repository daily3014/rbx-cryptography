--[=[
	Cryptography library: SHA224
	
	Sizes:
		Digest: 28 bytes

	Return type: buffer
	Example usage:
		local Message = buffer.fromstring("Hello World")
		local HashBuffer = SHA224.Digest(Message)
--]=]

--!strict
--!optimize 2

local Lazy = require("../../Lazy")
local SHA256 = require("./SHA256")
local Digest = SHA256.Digest_Internal
local IV_224 = SHA256.IV_224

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
	State = { Digest = Digest, Compress = SHA256.Compress_Internal, IV = IV_224, StateBytes = 32 },
}

local Exports = {
	Digest = SHA224,
}

local Module = Lazy.Attach(Exports, {
	HMAC = function()
		return require("../HMAC").For(SPEC)
	end,
	KeyedHMAC = function()
		return require("../HMAC").KeyedFor(SPEC)
	end,
	HKDF = function()
		return require("../HKDF").For(SPEC)
	end,
})

return Module
