--[=[
	Cryptography library: HMAC

	Return type: buffer, hex characters when AsHex is true
	Example usage:
		local Message = buffer.fromstring("Hello World")
		local Key = buffer.fromstring("Key")
		local BlockSize = 64 -- SHA256 block length in bytes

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
	if typeof(Message) ~= "buffer" then error(`Message must be a buffer, got {typeof(Message)}`, 2) end
	if typeof(Key) ~= "buffer" then error(`Key must be a buffer, got {typeof(Key)}`, 2) end
	if type(HashFunction) ~= "function" then error(`HashFunction must be a function, got {typeof(HashFunction)}`, 2) end
	if type(BlockSizeBytes) ~= "number" or BlockSizeBytes < 1 or BlockSizeBytes ~= math.floor(BlockSizeBytes) or BlockSizeBytes == math.huge then error(`BlockSizeBytes must be a positive integer, got {BlockSizeBytes}`, 2) end

	local Digest = Compute(Message, Key, HashFunction, BlockSizeBytes)
	if AsHex then
		return ToHexBuffer(Digest)
	end
	return Digest
end

return HMAC
