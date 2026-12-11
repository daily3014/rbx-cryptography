--[=[
	Cryptography library: SHA384

	Sizes:
		Digest: 48 bytes

	Return type: buffer, hex characters when AsHex is true
	Example usage:
		local Message = buffer.fromstring("Hello World")
		local HashBuffer = SHA384.Digest(Message)
		local HexBuffer = SHA384.Digest(Message, true)
--]=]

--!strict
--!optimize 2

local Conversions = require("../../Utilities/Conversions")
local Lazy = require("../../Lazy")
local SHA512 = require("./SHA512")
local ToHexBuffer = Conversions.ToHexBuffer
local Digest = SHA512.Digest_Internal
local IV_384 = SHA512.IV_384

@native
local function SHA384(Message: buffer, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end

	local Result = Digest(Message, IV_384, 48)
	if AsHex then
		return ToHexBuffer(Result)
	end
	return Result
end

local SPEC = {
	Hash = SHA384,
	BlockBytes = 128,
	OutputBytes = 48,
	State = { Digest = Digest, Compress = SHA512.Compress_Internal, IV = IV_384, StateBytes = 64 },
}

local Exports = {
	Digest = SHA384,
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
