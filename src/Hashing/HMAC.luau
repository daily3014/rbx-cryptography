--[=[
	Cryptography library: HMAC

	Return type: buffer, hex characters when AsHex is true
	Example usage:
		local Message = buffer.fromstring("Hello World")
		local Key = buffer.fromstring("Key")
		local BlockSize = 64 -- SHA256 block length (= string.len(SHA256(...)))

		local Result = HMAC(Message, Key, SHA2.SHA256, BlockSize)
		local HexResult = HMAC(Message, Key, SHA2.SHA256, BlockSize, true)
--]=]

--!strict
--!optimize 2

local Conversions = require("../Utilities/Conversions")
local HMACCore = require("./HMACCore")

local ToHexBuffer = Conversions.ToHexBuffer
local Compute = HMACCore.Compute

export type HashFunction = HMACCore.HashFunction

@native
local function HMAC(Message: buffer, Key: buffer, HashFunction: HashFunction, BlockSizeBytes: number, AsHex: boolean?): buffer
	local Digest = Compute(Message, Key, HashFunction, BlockSizeBytes)
	if AsHex then
		return ToHexBuffer(Digest)
	end
	return Digest
end

return HMAC
