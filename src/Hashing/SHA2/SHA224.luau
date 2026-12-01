--[=[
	Cryptography library: SHA224
	
	Sizes:
		Digest: 28 bytes

	Return type: buffer, hex characters when AsHex is true
	Example usage:
		local Message = buffer.fromstring("Hello World")
		local HashBuffer = SHA224(Message)
		local HexBuffer = SHA224(Message, true)
--]=]

--!strict
--!optimize 2

local Conversions = require("../../Utilities/Conversions")
local SHA256 = require("./SHA256")
local ToHexBuffer = Conversions.ToHexBuffer
local Digest = SHA256.Digest_Internal
local IV_224 = SHA256.IV_224

@native
local function SHA224(Message: buffer, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then error(`Message must be a buffer, got {typeof(Message)}`, 2) end

	local Result = Digest(Message, IV_224, 28)
	if AsHex then
		return ToHexBuffer(Result)
	end
	return Result
end

return SHA224
