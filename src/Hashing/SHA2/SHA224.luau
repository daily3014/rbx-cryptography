--[=[
	Cryptography library: SHA224
	
	Sizes:
		Digest: 28 bytes

	Return type: buffer, hex characters when AsHex is true
	Example usage:
		local Message = buffer.fromstring("Hello World")
		local HashBuffer = SHA224.Digest(Message)
		local HexBuffer = SHA224.Digest(Message, true)
--]=]

--!strict
--!optimize 2

local Conversions = require("../../Utilities/Conversions")
local Lazy = require("../../Lazy")
local SHA256 = require("./SHA256")
local ToHexBuffer = Conversions.ToHexBuffer
local Digest = SHA256.Digest_Internal
local IV_224 = SHA256.IV_224

@native
local function SHA224(Message: buffer, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end

	local Result = Digest(Message, IV_224, 28)
	if AsHex then
		return ToHexBuffer(Result)
	end
	return Result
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
