--[=[
	Cryptography library: KeyedHMAC

	HMAC with the key prepared once, for many messages under one key. With SHA224, SHA256, SHA384
	and SHA512, each message runs two compressions fewer than HMAC
	(HMACCore says when). The returned function keeps no reference to the key buffer.

	Return type: (Message: buffer, AsHex: boolean?) -> buffer, hex characters when AsHex is true
	Example usage:
		local Key = buffer.fromstring("Key")
		local Mac = KeyedHMAC(Key, SHA2.SHA512, 128)

		local Tag = Mac(buffer.fromstring("Hello World"))
		local HexTag = Mac(buffer.fromstring("Hello World"), true)
--]=]

--!strict
--!optimize 2

local Conversions = require("../Utilities/Conversions")
local HMACCore = require("./HMACCore")

local ToHexBuffer = Conversions.ToHexBuffer
local Prepare = HMACCore.Prepare

export type HashFunction = HMACCore.HashFunction

local function KeyedHMAC(Key: buffer, HashFunction: HashFunction, BlockSizeBytes: number): (Message: buffer, AsHex: boolean?) -> buffer
	if typeof(Key) ~= "buffer" then error(`Key must be a buffer, got {typeof(Key)}`, 2) end
	if type(HashFunction) ~= "function" then error(`HashFunction must be a function, got {typeof(HashFunction)}`, 2) end
	if type(BlockSizeBytes) ~= "number" or BlockSizeBytes < 1 or BlockSizeBytes ~= math.floor(BlockSizeBytes) or BlockSizeBytes == math.huge then error(`BlockSizeBytes must be a positive integer, got {BlockSizeBytes}`, 2) end

	local Mac = Prepare(Key, HashFunction, BlockSizeBytes)

	return @native function(Message: buffer, AsHex: boolean?): buffer
		if typeof(Message) ~= "buffer" then error(`Message must be a buffer, got {typeof(Message)}`, 2) end

		local Digest = Mac(Message)
		if AsHex then
			return ToHexBuffer(Digest)
		end
		return Digest
	end
end

return KeyedHMAC
