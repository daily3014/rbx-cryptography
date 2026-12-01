--[=[
	Cryptography library: KMAC (Keccak Message Authentication Code)

	KMAC128 and KMAC256 are keyed hash functions based on cSHAKE128 and cSHAKE256.
	They give variable length output and strong authentication.

	Unlike SHAKE and cSHAKE, changing the output length generates a new,
	unrelated output. Both variants support up to 256 bits of security strength.

	Key Derivation Usage:
		For key derivation, use information related to the derived keying material
		as input data. Include identities and optionally a nonce.

	Return type: buffer, hex characters when AsHex is true
	Example usage:
		local Key = buffer.fromstring("my-secret-key")
		local Message = buffer.fromstring("Hello World")
		local Output = buffer.create(32)

		-- KMAC128 with 32-byte output
		local HexBuffer = KMAC.KMAC128(Message, Key, Output, buffer.create(0), true)

		-- KMAC256 with custom string
		local HexBuffer2 = KMAC.KMAC256(Message, Key, Output, buffer.fromstring("super-code"), true)
--]=]

--!strict
--!optimize 2

local Caches = require("../Caches")
local Conversions = require("../Utilities/Conversions")
local ToHexBuffer = Conversions.ToHexBuffer
local SHA3 = require("./SHA3")
local Keccak = SHA3.Keccak_Internal
local Permute = SHA3.Permute_Internal
local Extract = SHA3.Extract_Internal

local KMAC = {}

local LEFT_ENCODE_RESULT: buffer = buffer.create(6)
local RIGHT_ENCODE_RESULT: buffer = buffer.create(6)

@native
local function LeftEncode(Value: number): (buffer, number)
	local Result = LEFT_ENCODE_RESULT

	if Value <= 0xFF then
		buffer.writeu8(Result, 0, 1)
		buffer.writeu8(Result, 1, Value)
		return Result, 2
	end

	if Value <= 0xFFFF then
		buffer.writeu8(Result, 0, 2)
		buffer.writeu16(Result, 1, bit32.byteswap(bit32.lshift(Value, 16)))
		return Result, 3
	end

	if Value > 0xFFFFFFFF then
		buffer.writeu8(Result, 0, 5)
		buffer.writeu8(Result, 1, Value // 0x100000000)
		buffer.writeu32(Result, 2, bit32.byteswap(Value % 0x100000000))
		return Result, 6
	end

	local ByteLength = if Value > 0xFFFFFF then 4 else 3
	buffer.writeu8(Result, 0, ByteLength)
	buffer.writeu32(Result, 1, bit32.byteswap(bit32.lshift(Value, (4 - ByteLength) * 8)))
	return Result, ByteLength + 1
end

@native
local function RightEncode(Value: number): (buffer, number)
	local Result = RIGHT_ENCODE_RESULT

	if Value <= 0xFF then
		buffer.writeu8(Result, 0, Value)
		buffer.writeu8(Result, 1, 1)
		return Result, 2
	end

	if Value <= 0xFFFF then
		buffer.writeu16(Result, 0, bit32.byteswap(bit32.lshift(Value, 16)))
		buffer.writeu8(Result, 2, 2)
		return Result, 3
	end

	if Value > 0xFFFFFFFF then
		buffer.writeu8(Result, 0, Value // 0x100000000)
		buffer.writeu32(Result, 1, bit32.byteswap(Value % 0x100000000))
		buffer.writeu8(Result, 5, 5)
		return Result, 6
	end

	local ByteLength = if Value > 0xFFFFFF then 4 else 3
	buffer.writeu32(Result, 0, bit32.byteswap(bit32.lshift(Value, (4 - ByteLength) * 8)))
	buffer.writeu8(Result, ByteLength, ByteLength)
	return Result, ByteLength + 1
end

local STATE_A: buffer = buffer.create(100)
local STATE_B: buffer = buffer.create(100)
local TAIL: buffer = buffer.create(2 * 168)
local PAD_BLOCK: buffer = buffer.create(2 * 168)

@native
local function KMACCore(Data: buffer, Key: buffer, Output: buffer, CustomBuffer: buffer?, RateBytes: number): ()
	local LanesLow = STATE_A
	local LanesHigh = STATE_B

	local OutputBytes: number = buffer.len(Output)

	local CustomLength = if CustomBuffer then buffer.len(CustomBuffer) else 0
	local CustomEncoding, CustomEncodingSize = LeftEncode(CustomLength * 8)
	local PrefixSize = 8 + CustomEncodingSize + CustomLength
	local PrefixPadded = PrefixSize + -PrefixSize % RateBytes
	local Prefix = if PrefixPadded <= 336 then PAD_BLOCK else buffer.create(PrefixPadded)
	buffer.fill(Prefix, 0, 0, PrefixPadded)
	buffer.writeu8(Prefix, 0, 1)
	buffer.writeu8(Prefix, 1, RateBytes)
	buffer.writeu16(Prefix, 2, 0x2001)
	buffer.writeu32(Prefix, 4, 0x43414D4B)
	buffer.copy(Prefix, 8, CustomEncoding, 0, CustomEncodingSize)
	if CustomBuffer and CustomLength > 0 then
		buffer.copy(Prefix, 8 + CustomEncodingSize, CustomBuffer, 0, CustomLength)
	end
	Keccak(LanesLow, LanesHigh, Prefix, 0, PrefixPadded, RateBytes, true)

	local KeyLength: number = buffer.len(Key)
	local KeyEncoding, KeyEncodingSize = LeftEncode(KeyLength * 8)
	local KeySize = 2 + KeyEncodingSize + KeyLength
	local KeyPadded = KeySize + -KeySize % RateBytes
	local KeyBlock = if KeyPadded <= 336 then PAD_BLOCK else buffer.create(KeyPadded)
	buffer.fill(KeyBlock, 0, 0, KeyPadded)
	buffer.writeu8(KeyBlock, 0, 1)
	buffer.writeu8(KeyBlock, 1, RateBytes)
	buffer.copy(KeyBlock, 2, KeyEncoding, 0, KeyEncodingSize)
	buffer.copy(KeyBlock, 2 + KeyEncodingSize, Key, 0, KeyLength)
	Keccak(LanesLow, LanesHigh, KeyBlock, 0, KeyPadded, RateBytes)

	local DataSize: number = buffer.len(Data)
	local FullBytes = DataSize - DataSize % RateBytes
	if FullBytes > 0 then
		Keccak(LanesLow, LanesHigh, Data, 0, FullBytes, RateBytes)
	end

	local RightEncodedLength, RightEncodedLengthSize = RightEncode(OutputBytes * 8)
	local Remaining = DataSize - FullBytes
	local TailInputSize = Remaining + RightEncodedLengthSize

	local TailLength = TailInputSize + 1
	local Remainder = TailLength % RateBytes
	if Remainder ~= 0 then
		TailLength += (RateBytes - Remainder)
	end

	buffer.fill(TAIL, 0, 0, TailLength)
	buffer.copy(TAIL, 0, Data, FullBytes, Remaining)
	buffer.copy(TAIL, Remaining, RightEncodedLength, 0, RightEncodedLengthSize)

	local DomainSeparator = 0x04
	if TailLength - TailInputSize == 1 then
		buffer.writeu8(TAIL, TailInputSize, bit32.bor(DomainSeparator, 0x80))
	else
		buffer.writeu8(TAIL, TailInputSize, DomainSeparator)
		buffer.writeu8(TAIL, TailLength - 1, 0x80)
	end

	Keccak(LanesLow, LanesHigh, TAIL, 0, TailLength, RateBytes)

	local OutputOffset = 0
	while true do
		local BytesThisRound = math.min(RateBytes, OutputBytes - OutputOffset)
		Extract(LanesLow, LanesHigh, Output, OutputOffset, BytesThisRound)
		OutputOffset += BytesThisRound

		if OutputOffset >= OutputBytes then
			break
		end

		Permute(LanesLow, LanesHigh)
	end
end

@native
function KMAC.KMAC128(Message: buffer, Key: buffer, Output: buffer, Customization: buffer?, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then error(`Message must be a buffer, got {typeof(Message)}`, 2) end
	if typeof(Key) ~= "buffer" then error(`Key must be a buffer, got {typeof(Key)}`, 2) end
	if typeof(Output) ~= "buffer" then error(`Output must be a buffer, got {typeof(Output)}`, 2) end
	if Customization ~= nil and typeof(Customization) ~= "buffer" then error(`Customization must be a buffer or nil, got {typeof(Customization)}`, 2) end

	KMACCore(Message, Key, Output, Customization, 168)

	if AsHex then
		return ToHexBuffer(Output)
	end
	return Output
end

@native
function KMAC.KMAC256(Message: buffer, Key: buffer, Output: buffer, Customization: buffer?, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then error(`Message must be a buffer, got {typeof(Message)}`, 2) end
	if typeof(Key) ~= "buffer" then error(`Key must be a buffer, got {typeof(Key)}`, 2) end
	if typeof(Output) ~= "buffer" then error(`Output must be a buffer, got {typeof(Output)}`, 2) end
	if Customization ~= nil and typeof(Customization) ~= "buffer" then error(`Customization must be a buffer or nil, got {typeof(Customization)}`, 2) end

	KMACCore(Message, Key, Output, Customization, 136)

	if AsHex then
		return ToHexBuffer(Output)
	end
	return Output
end

local function ClearCaches(): ()
	buffer.fill(STATE_A, 0, 0)
	buffer.fill(STATE_B, 0, 0)
	buffer.fill(TAIL, 0, 0)
	buffer.fill(PAD_BLOCK, 0, 0)
end

Caches.Register(ClearCaches)

return table.freeze(KMAC)
