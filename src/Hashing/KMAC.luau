--[=[
	Cryptography library: KMAC (Keccak Message Authentication Code)

	KMAC128 and KMAC256 are keyed hash functions based on cSHAKE128 and cSHAKE256.
	They give variable length output and strong authentication.

	Unlike SHAKE and cSHAKE, changing the output length generates a new,
	unrelated output. Both variants support up to 256 bits of security strength.

	Key Derivation Usage:
		For key derivation, use information related to the derived keying material
		as input data. Include identities and optionally a nonce.

	Return type: buffer
	Example usage:
		local Key = CSPRNG.RandomBytes(32)
		local Message = buffer.fromstring("Hello World")

		local Mac128 = KMAC.NewKMAC128(Key)
		local Tag = Mac128.Compute(Message, 32)
		Mac128.Clear()

		local Mac256 = KMAC.NewKMAC256(Key, buffer.fromstring("super-code"))
		local Tag2 = Mac256.Compute(Message, 32)
		Mac256.Clear()
--]=]

--!strict
--!optimize 2

local Caches = require("../Caches")
local KeccakLib = require("./SHA3/Keccak")
local ZeroState = KeccakLib.ZeroState
local CopyState = KeccakLib.CopyState
local Keccak = KeccakLib.Keccak
local Permute = KeccakLib.Permute
local Extract = KeccakLib.Extract

local KMAC = {}

local LEFT_ENCODE_RESULT: buffer = buffer.create(6)
local RIGHT_ENCODE_RESULT: buffer = buffer.create(6)

local STATE: buffer = buffer.create(200)
local TAIL: buffer = buffer.create(2 * 168)
local PAD_BLOCK: buffer = buffer.create(2 * 168)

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

-- stylua: ignore start
@native
local function AbsorbPartial(State: buffer, Input: buffer, Length: number): ()
	local Lanes = bit32.rshift(Length, 3); local Pos = 0; local StateOff = 0; local EndAll = bit32.lshift(Lanes, 2)
	while StateOff < EndAll do
		local Lo = buffer.readu32(Input, Pos); local Hi = buffer.readu32(Input, Pos + 4); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8))
		T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8))
		buffer.writeu32(State, StateOff, bit32.bxor(buffer.readu32(State, StateOff), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, StateOff + 100, bit32.bxor(buffer.readu32(State, StateOff + 100), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))); Pos += 8; StateOff += 4
	end
	local Rem = Length - Lanes * 8
	if Rem == 0 then
		return
	end
	local Lo = 0; local Hi = 0
	if Rem >= 4 then
		Lo = buffer.readu32(Input, Pos); local Shift = 0
		for Index = 4, Rem - 1 do
			Hi = bit32.bor(Hi, bit32.lshift(buffer.readu8(Input, Pos + Index), Shift)); Shift += 8
		end
	else
		local Shift = 0
		for Index = 0, Rem - 1 do
			Lo = bit32.bor(Lo, bit32.lshift(buffer.readu8(Input, Pos + Index), Shift)); Shift += 8
		end
	end
	local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8))
	if Rem > 4 then
		T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8))
		buffer.writeu32(State, EndAll, bit32.bxor(buffer.readu32(State, EndAll), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, EndAll + 100, bit32.bxor(buffer.readu32(State, EndAll + 100), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000)))
	else
		buffer.writeu32(State, EndAll, bit32.bxor(buffer.readu32(State, EndAll), bit32.band(Lo, 0xFFFF))); buffer.writeu32(State, EndAll + 100, bit32.bxor(buffer.readu32(State, EndAll + 100), bit32.rshift(Lo, 16)))
	end
end
-- stylua: ignore end

local function BuildEmptyCustomState(RateBytes: number): buffer
	local InitState = buffer.create(200)
	local Block = buffer.create(10)
	buffer.writeu8(Block, 0, 1)
	buffer.writeu8(Block, 1, RateBytes)
	buffer.writeu16(Block, 2, 0x2001)
	buffer.writeu32(Block, 4, 0x43414D4B)
	buffer.writeu8(Block, 8, 1)
	buffer.writeu8(Block, 9, 0)
	ZeroState(InitState)
	AbsorbPartial(InitState, Block, 10)
	Permute(InitState)
	return InitState
end

local EMPTY_CUSTOM_STATE_128: buffer = BuildEmptyCustomState(168)
local EMPTY_CUSTOM_STATE_256: buffer = BuildEmptyCustomState(136)

local MAX_OUTPUT = 2 ^ 30

export type KeyedMac = {
	read Compute: (Message: buffer, OutputLength: number) -> buffer,
	read ComputeInto: (Message: buffer, Output: buffer) -> buffer,
	read Clear: () -> (),
}

-- stylua: ignore
@native
local function PrepareInitState(Key: buffer, CustomBuffer: buffer?, RateBytes: number, EmptyCustomState: buffer, InitState: buffer): ()
	local PadBlock = PAD_BLOCK
	local CustomLength = if CustomBuffer then buffer.len(CustomBuffer) else 0
	if CustomLength == 0 then
		CopyState(InitState, EmptyCustomState)
	else
		local CustomEncoding, CustomEncodingSize = LeftEncode(CustomLength * 8)
		local PrefixSize = 8 + CustomEncodingSize + CustomLength
		local PrefixPadded = PrefixSize + -PrefixSize % RateBytes
		local Prefix = if PrefixPadded <= 336 then PadBlock else buffer.create(PrefixPadded)
		buffer.writeu8(Prefix, 0, 1)
		buffer.writeu8(Prefix, 1, RateBytes)
		buffer.writeu16(Prefix, 2, 0x2001)
		buffer.writeu32(Prefix, 4, 0x43414D4B)
		buffer.copy(Prefix, 8, CustomEncoding, 0, CustomEncodingSize)
		buffer.copy(Prefix, 8 + CustomEncodingSize, CustomBuffer :: buffer, 0, CustomLength)
		if PrefixSize <= RateBytes then
			ZeroState(InitState)
			AbsorbPartial(InitState, Prefix, PrefixSize)
			Permute(InitState)
		else
			buffer.fill(Prefix, PrefixSize, 0, PrefixPadded - PrefixSize)
			Keccak(InitState, Prefix, 0, PrefixPadded, RateBytes, true)
		end
	end

	local KeyLength: number = buffer.len(Key)
	local KeyEncoding, KeyEncodingSize = LeftEncode(KeyLength * 8)
	local KeySize = 2 + KeyEncodingSize + KeyLength
	local KeyPadded = KeySize + -KeySize % RateBytes
	local KeyBlock = if KeyPadded <= 336 then PadBlock else buffer.create(KeyPadded)
	buffer.writeu8(KeyBlock, 0, 1)
	buffer.writeu8(KeyBlock, 1, RateBytes)
	buffer.copy(KeyBlock, 2, KeyEncoding, 0, KeyEncodingSize)
	buffer.copy(KeyBlock, 2 + KeyEncodingSize, Key, 0, KeyLength)
	if KeySize <= RateBytes then
		AbsorbPartial(InitState, KeyBlock, KeySize)
		Permute(InitState)
	else
		buffer.fill(KeyBlock, KeySize, 0, KeyPadded - KeySize)
		Keccak(InitState, KeyBlock, 0, KeyPadded, RateBytes)
	end
end

@native
local function KMACFromPrepared(InitState: buffer, Data: buffer, Output: buffer, RateBytes: number): ()
	local State = STATE
	CopyState(State, InitState)
	local OutputBytes: number = buffer.len(Output)

	local DataSize: number = buffer.len(Data)
	local FullBytes = DataSize - DataSize % RateBytes
	if FullBytes > 0 then
		Keccak(State, Data, 0, FullBytes, RateBytes)
	end

	local RightEncodedLength, RightEncodedLengthSize = RightEncode(OutputBytes * 8)
	local Remaining = DataSize - FullBytes
	local TailInputSize = Remaining + RightEncodedLengthSize
	local TailBuf = TAIL
	buffer.copy(TailBuf, 0, Data, FullBytes, Remaining)
	buffer.copy(TailBuf, Remaining, RightEncodedLength, 0, RightEncodedLengthSize)

	if TailInputSize < RateBytes then
		buffer.writeu8(TailBuf, TailInputSize, 0x04)
		AbsorbPartial(State, TailBuf, TailInputSize + 1)
		local LastOff = bit32.rshift(RateBytes, 1) + 96
		buffer.writeu32(State, LastOff, bit32.bxor(buffer.readu32(State, LastOff), 0x80000000))
		Permute(State)
	else
		local TailLength = TailInputSize + 1
		local Remainder = TailLength % RateBytes
		if Remainder ~= 0 then
			TailLength += (RateBytes - Remainder)
		end

		if TailLength > TailInputSize + 1 then
			buffer.fill(TailBuf, TailInputSize + 1, 0, TailLength - TailInputSize - 1)
		end

		if TailLength - TailInputSize == 1 then
			buffer.writeu8(TailBuf, TailInputSize, 0x84)
		else
			buffer.writeu8(TailBuf, TailInputSize, 0x04)
			buffer.writeu8(TailBuf, TailLength - 1, 0x80)
		end

		Keccak(State, TailBuf, 0, TailLength, RateBytes)
	end

	if OutputBytes <= RateBytes then
		Extract(State, Output, 0, OutputBytes)
		return
	end

	local OutputOffset = 0
	while true do
		local BytesThisRound = math.min(RateBytes, OutputBytes - OutputOffset)
		Extract(State, Output, OutputOffset, BytesThisRound)
		OutputOffset += BytesThisRound

		if OutputOffset >= OutputBytes then
			break
		end

		Permute(State)
	end
end

local function MakeHandle(Key: buffer, Customization: buffer?, RateBytes: number, EmptyCustomState: buffer): KeyedMac
	local InitState = buffer.create(200)
	PrepareInitState(Key, Customization, RateBytes, EmptyCustomState, InitState)
	local Cleared = false

	return table.freeze({
		Compute = @native function(Message: buffer, OutputLength: number): buffer
			if Cleared then
				error("KMAC handle has been cleared", 2)
			end
			if typeof(Message) ~= "buffer" then
				error(`Message must be a buffer, got {typeof(Message)}`, 2)
			end
			-- stylua: ignore
			if type(OutputLength) ~= "number" or OutputLength < 0 or OutputLength > MAX_OUTPUT or OutputLength ~= math.floor(OutputLength) then
				error(`OutputLength must be an integer in 0..{MAX_OUTPUT}, got {OutputLength}`, 2)
			end

			local Output = buffer.create(OutputLength)
			KMACFromPrepared(InitState, Message, Output, RateBytes)
			return Output
		end,

		ComputeInto = @native function(Message: buffer, Output: buffer): buffer
			if Cleared then
				error("KMAC handle has been cleared", 2)
			end
			if typeof(Message) ~= "buffer" then
				error(`Message must be a buffer, got {typeof(Message)}`, 2)
			end
			if typeof(Output) ~= "buffer" then
				error(`Output must be a buffer, got {typeof(Output)}`, 2)
			end

			KMACFromPrepared(InitState, Message, Output, RateBytes)
			return Output
		end,

		Clear = function(): ()
			buffer.fill(InitState, 0, 0)
			Cleared = true
		end,
	})
end

function KMAC.NewKMAC128(Key: buffer, Customization: buffer?): KeyedMac
	if typeof(Key) ~= "buffer" then
		error(`Key must be a buffer, got {typeof(Key)}`, 2)
	end
	if Customization ~= nil and typeof(Customization) ~= "buffer" then
		error(`Customization must be a buffer or nil, got {typeof(Customization)}`, 2)
	end
	return MakeHandle(Key, Customization, 168, EMPTY_CUSTOM_STATE_128)
end

function KMAC.NewKMAC256(Key: buffer, Customization: buffer?): KeyedMac
	if typeof(Key) ~= "buffer" then
		error(`Key must be a buffer, got {typeof(Key)}`, 2)
	end
	if Customization ~= nil and typeof(Customization) ~= "buffer" then
		error(`Customization must be a buffer or nil, got {typeof(Customization)}`, 2)
	end
	return MakeHandle(Key, Customization, 136, EMPTY_CUSTOM_STATE_256)
end

local function ClearCaches(): ()
	buffer.fill(STATE, 0, 0)
	buffer.fill(TAIL, 0, 0)
	buffer.fill(PAD_BLOCK, 0, 0)
end

Caches.Register(ClearCaches)

return table.freeze(KMAC)
