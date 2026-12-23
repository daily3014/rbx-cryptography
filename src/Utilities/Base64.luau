--[=[
	Cryptography library: Base64

	Return type: buffer

	Layout notes:
		ENCODE_12 (8 KB) maps 12-bit pairs to 2 ASCII characters lazily.
		DECODE_PAIR (64 KB) maps 7-bit character pairs (0..0x7f7f) to 12-bit
		values lazily by bulk-filling INVALID_ENTRY then writing only the 4096
		valid pairs. Short decode bodies (< 128 B) mask with 0x7f7f / 0xfefe
		and accumulate high bits inline with zero pcall overhead; large bodies
		(>= 128 B) call DecodeBodyLarge under pcall, where DecodeBlocks uses an
		inlined quartet helper so temporaries die immediately and Input/Output
		stay in registers across all 32 quartets.

	Example usage:
		local Input = buffer.fromstring("Hello World")
		local Encoded = Base64.Encode(Input)
		local Decoded = Base64.Decode(Encoded)
--]=]

--!strict
--!optimize 2

local Lazy = require("../Lazy")

local PADDING_CHARACTER = 61
local INVALID_ENTRY = 0x8000
local INVALID_PAIR_WORD = 0x80008000
local INVALID_SEXTET = 255
local DECODE_TABLE_SIZE = (0x7f7f + 1) * 2
local ALPHABET_BYTES: buffer = buffer.fromstring("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")

local DECODE_TET: buffer = buffer.create(256)
do
	buffer.fill(DECODE_TET, 0, INVALID_SEXTET)
	for Index = 0, 63 do
		buffer.writeu8(DECODE_TET, buffer.readu8(ALPHABET_BYTES, Index), Index)
	end
end

local DECODE_PAIR: buffer? = nil
local ENCODE_12: buffer? = nil

@noinline
local function FormatInputError(Input: unknown): string
	return `Input must be a buffer, got {typeof(Input)}`
end

@native
local function GetEncode12(): buffer
	local Table = ENCODE_12
	if Table then
		return Table
	end

	local Built = buffer.create(8192)
	local Alphabet: buffer = ALPHABET_BYTES
	for Pair = 0, 4095 do
		-- stylua: ignore
		buffer.writeu16(Built, Pair * 2, buffer.readu8(Alphabet, bit32.rshift(Pair, 6)) + bit32.lshift(buffer.readu8(Alphabet, bit32.band(Pair, 63)), 8))
	end

	ENCODE_12 = Built
	return Built
end

@native
local function GetDecodePair(): buffer
	local Pair = DECODE_PAIR
	if Pair then
		return Pair
	end

	local Built = buffer.create(DECODE_TABLE_SIZE)
	for Key = 0, DECODE_TABLE_SIZE - 4, 4 do
		buffer.writeu32(Built, Key, INVALID_PAIR_WORD)
	end

	local Alphabet: buffer = ALPHABET_BYTES
	for Sextet1 = 0, 63 do
		local Char1 = buffer.readu8(Alphabet, Sextet1)
		local Row = Char1 * 512
		for Sextet0 = 0, 63 do
			local Char0 = buffer.readu8(Alphabet, Sextet0)
			buffer.writeu16(Built, Row + Char0 * 2, bit32.bor(bit32.lshift(Sextet0, 6), Sextet1))
		end
	end

	DECODE_PAIR = Built
	return Built
end

@native
local function Encode(Input: buffer): buffer
	if typeof(Input) ~= "buffer" then
		error(FormatInputError(Input), 2)
	end

	local InputLength: number = buffer.len(Input)
	if InputLength == 0 then
		return buffer.create(0)
	end

	local Output = buffer.create(((InputLength + 2) // 3) * 4)
	local Table: buffer = ENCODE_12 or GetEncode12()
	local AlphabetBytes: buffer = ALPHABET_BYTES
	local InputIndex = 0
	local OutputIndex = 0

	-- stylua: ignore start
	if InputLength >= 97 then
		local Chunks = (InputLength - 1) // 96
		local StopOut = (Chunks - 1) * 128
		for Out = 0, StopOut, 128 do
			local In = Out * 0.75
			do local S = bit32.byteswap(buffer.readu32(Input, In)); buffer.writeu16(Output, Out, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 2, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 3)); buffer.writeu16(Output, Out + 4, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 6, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 6)); buffer.writeu16(Output, Out + 8, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 10, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 9)); buffer.writeu16(Output, Out + 12, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 14, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end
			do local S = bit32.byteswap(buffer.readu32(Input, In + 12)); buffer.writeu16(Output, Out + 16, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 18, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 15)); buffer.writeu16(Output, Out + 20, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 22, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 18)); buffer.writeu16(Output, Out + 24, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 26, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 21)); buffer.writeu16(Output, Out + 28, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 30, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end
			do local S = bit32.byteswap(buffer.readu32(Input, In + 24)); buffer.writeu16(Output, Out + 32, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 34, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 27)); buffer.writeu16(Output, Out + 36, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 38, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 30)); buffer.writeu16(Output, Out + 40, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 42, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 33)); buffer.writeu16(Output, Out + 44, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 46, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end
			do local S = bit32.byteswap(buffer.readu32(Input, In + 36)); buffer.writeu16(Output, Out + 48, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 50, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 39)); buffer.writeu16(Output, Out + 52, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 54, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 42)); buffer.writeu16(Output, Out + 56, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 58, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 45)); buffer.writeu16(Output, Out + 60, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 62, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end
			do local S = bit32.byteswap(buffer.readu32(Input, In + 48)); buffer.writeu16(Output, Out + 64, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 66, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 51)); buffer.writeu16(Output, Out + 68, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 70, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 54)); buffer.writeu16(Output, Out + 72, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 74, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 57)); buffer.writeu16(Output, Out + 76, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 78, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end
			do local S = bit32.byteswap(buffer.readu32(Input, In + 60)); buffer.writeu16(Output, Out + 80, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 82, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 63)); buffer.writeu16(Output, Out + 84, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 86, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 66)); buffer.writeu16(Output, Out + 88, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 90, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 69)); buffer.writeu16(Output, Out + 92, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 94, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end
			do local S = bit32.byteswap(buffer.readu32(Input, In + 72)); buffer.writeu16(Output, Out + 96, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 98, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 75)); buffer.writeu16(Output, Out + 100, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 102, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 78)); buffer.writeu16(Output, Out + 104, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 106, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 81)); buffer.writeu16(Output, Out + 108, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 110, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end
			do local S = bit32.byteswap(buffer.readu32(Input, In + 84)); buffer.writeu16(Output, Out + 112, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 114, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 87)); buffer.writeu16(Output, Out + 116, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 118, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 90)); buffer.writeu16(Output, Out + 120, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 122, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, In + 93)); buffer.writeu16(Output, Out + 124, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, Out + 126, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end
		end
		InputIndex = Chunks * 96
		OutputIndex = Chunks * 128
	end
	while InputIndex <= InputLength - 13 do
		do local S = bit32.byteswap(buffer.readu32(Input, InputIndex)); buffer.writeu16(Output, OutputIndex, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, OutputIndex + 2, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, InputIndex + 3)); buffer.writeu16(Output, OutputIndex + 4, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, OutputIndex + 6, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, InputIndex + 6)); buffer.writeu16(Output, OutputIndex + 8, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, OutputIndex + 10, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end; do local S = bit32.byteswap(buffer.readu32(Input, InputIndex + 9)); buffer.writeu16(Output, OutputIndex + 12, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe))); buffer.writeu16(Output, OutputIndex + 14, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe))) end
		InputIndex += 12; OutputIndex += 16
	end
	-- stylua: ignore end

	while InputIndex <= InputLength - 4 do
		local S = bit32.byteswap(buffer.readu32(Input, InputIndex))
		buffer.writeu16(Output, OutputIndex, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe)))
		buffer.writeu16(Output, OutputIndex + 2, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe)))
		InputIndex += 3
		OutputIndex += 4
	end

	local Remainder = InputLength - InputIndex
	if Remainder == 3 then
		-- stylua: ignore
		local S = bit32.bor(bit32.lshift(buffer.readu8(Input, InputIndex), 24), bit32.lshift(buffer.readu8(Input, InputIndex + 1), 16), bit32.lshift(buffer.readu8(Input, InputIndex + 2), 8))
		buffer.writeu16(Output, OutputIndex, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe)))
		buffer.writeu16(Output, OutputIndex + 2, buffer.readu16(Table, bit32.band(bit32.rshift(S, 7), 0x1ffe)))
	elseif Remainder == 2 then
		local Byte0 = buffer.readu8(Input, InputIndex)
		local Byte1 = buffer.readu8(Input, InputIndex + 1)
		local S = bit32.bor(bit32.lshift(Byte0, 24), bit32.lshift(Byte1, 16))
		buffer.writeu16(Output, OutputIndex, buffer.readu16(Table, bit32.band(bit32.rshift(S, 19), 0x1ffe)))
		buffer.writeu8(Output, OutputIndex + 2, buffer.readu8(AlphabetBytes, bit32.lshift(bit32.band(Byte1, 15), 2)))
		buffer.writeu8(Output, OutputIndex + 3, PADDING_CHARACTER)
	elseif Remainder == 1 then
		local Byte0 = buffer.readu8(Input, InputIndex)
		buffer.writeu8(Output, OutputIndex, buffer.readu8(AlphabetBytes, bit32.rshift(Byte0, 2)))
		buffer.writeu8(Output, OutputIndex + 1, buffer.readu8(AlphabetBytes, bit32.lshift(bit32.band(Byte0, 3), 4)))
		buffer.writeu16(Output, OutputIndex + 2, 0x3d3d)
	end

	return Output
end

-- stylua: ignore
@native
local function DecodeQuartet(Input: buffer, Output: buffer, Pair: buffer, InOff: number, OutOff: number): number
	local P0 = buffer.readu16(Pair, bit32.lshift(buffer.readu16(Input, InOff), 1))
	local P1 = buffer.readu16(Pair, bit32.lshift(buffer.readu16(Input, InOff + 2), 1))
	buffer.writeu32(Output, OutOff, bit32.byteswap(bit32.bor(bit32.lshift(P0, 20), bit32.lshift(P1, 8))))
	return bit32.bor(P0, P1)
end

@native
local function DecodeBlocks(Input: buffer, Output: buffer, Pair: buffer, StopIn: number): boolean
	-- stylua: ignore start
	for InputIndex = 0, StopIn, 128 do
		local OutputIndex = InputIndex * 0.75; local Invalid = DecodeQuartet(Input, Output, Pair, InputIndex + 0, OutputIndex + 0); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 4, OutputIndex + 3)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 8, OutputIndex + 6)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 12, OutputIndex + 9))
		Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 16, OutputIndex + 12)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 20, OutputIndex + 15)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 24, OutputIndex + 18)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 28, OutputIndex + 21))
		Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 32, OutputIndex + 24)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 36, OutputIndex + 27)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 40, OutputIndex + 30)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 44, OutputIndex + 33))
		Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 48, OutputIndex + 36)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 52, OutputIndex + 39)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 56, OutputIndex + 42)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 60, OutputIndex + 45))
		Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 64, OutputIndex + 48)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 68, OutputIndex + 51)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 72, OutputIndex + 54)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 76, OutputIndex + 57))
		Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 80, OutputIndex + 60)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 84, OutputIndex + 63)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 88, OutputIndex + 66)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 92, OutputIndex + 69))
		Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 96, OutputIndex + 72)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 100, OutputIndex + 75)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 104, OutputIndex + 78)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 108, OutputIndex + 81))
		Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 112, OutputIndex + 84)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 116, OutputIndex + 87)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 120, OutputIndex + 90)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 124, OutputIndex + 93))
		if bit32.btest(Invalid, INVALID_ENTRY) then
			return false
		end
	end
	-- stylua: ignore end
	return true
end

@native
local function DecodeBodyLarge(Input: buffer, Output: buffer, Pair: buffer, BodyEnd: number): boolean
	local StopIn = bit32.band(BodyEnd - 128, 0xffffff80)
	if not DecodeBlocks(Input, Output, Pair, StopIn) then
		return false
	end

	local InputIndex = StopIn + 128
	local OutputIndex = InputIndex * 0.75
	local Invalid = 0

	-- stylua: ignore start
	while InputIndex <= BodyEnd - 16 do
		Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 0, OutputIndex + 0)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 4, OutputIndex + 3)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 8, OutputIndex + 6)); Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex + 12, OutputIndex + 9)); InputIndex += 16; OutputIndex += 12
	end
	-- stylua: ignore end

	while InputIndex < BodyEnd do
		Invalid = bit32.bor(Invalid, DecodeQuartet(Input, Output, Pair, InputIndex, OutputIndex))
		InputIndex += 4
		OutputIndex += 3
	end

	return not bit32.btest(Invalid, INVALID_ENTRY)
end

@native
local function Decode(Input: buffer): buffer?
	if typeof(Input) ~= "buffer" then
		return nil
	end

	local InputLength: number = buffer.len(Input)
	if InputLength == 0 then
		return buffer.create(0)
	end

	if bit32.band(InputLength, 3) ~= 0 then
		return nil
	end

	local Padding = 0
	if buffer.readu8(Input, InputLength - 1) == PADDING_CHARACTER then
		Padding = 1
		if buffer.readu8(Input, InputLength - 2) == PADDING_CHARACTER then
			Padding = 2
		end
	end

	local BodyEnd = InputLength - 4
	local Output = buffer.create(bit32.rshift(InputLength, 2) * 3 - Padding)

	if BodyEnd > 0 then
		local PairTable: buffer = DECODE_PAIR or GetDecodePair()
		if BodyEnd >= 128 then
			local Ok, Valid = pcall(DecodeBodyLarge, Input, Output, PairTable, BodyEnd)
			if not Ok or not Valid then
				return nil
			end
		else
			local InputIndex = 0
			local OutputIndex = 0
			local Invalid = 0
			local HighBits = 0
			-- stylua: ignore start
			while InputIndex <= BodyEnd - 16 do
				do local Word = buffer.readu32(Input, InputIndex); HighBits = bit32.bor(HighBits, Word); local P0 = buffer.readu16(PairTable, bit32.lshift(bit32.band(Word, 0x7f7f), 1)); local P1 = buffer.readu16(PairTable, bit32.band(bit32.rshift(Word, 15), 0xfefe)); Invalid = bit32.bor(Invalid, P0, P1); buffer.writeu32(Output, OutputIndex, bit32.byteswap(bit32.bor(bit32.lshift(P0, 20), bit32.lshift(P1, 8)))) end; do local Word = buffer.readu32(Input, InputIndex + 4); HighBits = bit32.bor(HighBits, Word); local P0 = buffer.readu16(PairTable, bit32.lshift(bit32.band(Word, 0x7f7f), 1)); local P1 = buffer.readu16(PairTable, bit32.band(bit32.rshift(Word, 15), 0xfefe)); Invalid = bit32.bor(Invalid, P0, P1); buffer.writeu32(Output, OutputIndex + 3, bit32.byteswap(bit32.bor(bit32.lshift(P0, 20), bit32.lshift(P1, 8)))) end; do local Word = buffer.readu32(Input, InputIndex + 8); HighBits = bit32.bor(HighBits, Word); local P0 = buffer.readu16(PairTable, bit32.lshift(bit32.band(Word, 0x7f7f), 1)); local P1 = buffer.readu16(PairTable, bit32.band(bit32.rshift(Word, 15), 0xfefe)); Invalid = bit32.bor(Invalid, P0, P1); buffer.writeu32(Output, OutputIndex + 6, bit32.byteswap(bit32.bor(bit32.lshift(P0, 20), bit32.lshift(P1, 8)))) end; do local Word = buffer.readu32(Input, InputIndex + 12); HighBits = bit32.bor(HighBits, Word); local P0 = buffer.readu16(PairTable, bit32.lshift(bit32.band(Word, 0x7f7f), 1)); local P1 = buffer.readu16(PairTable, bit32.band(bit32.rshift(Word, 15), 0xfefe)); Invalid = bit32.bor(Invalid, P0, P1); buffer.writeu32(Output, OutputIndex + 9, bit32.byteswap(bit32.bor(bit32.lshift(P0, 20), bit32.lshift(P1, 8)))) end
				InputIndex += 16; OutputIndex += 12
			end
			-- stylua: ignore end
			while InputIndex < BodyEnd do
				local Word = buffer.readu32(Input, InputIndex)
				HighBits = bit32.bor(HighBits, Word)
				local P0 = buffer.readu16(PairTable, bit32.lshift(bit32.band(Word, 0x7f7f), 1))
				local P1 = buffer.readu16(PairTable, bit32.band(bit32.rshift(Word, 15), 0xfefe))
				Invalid = bit32.bor(Invalid, P0, P1)
				buffer.writeu32(Output, OutputIndex, bit32.byteswap(bit32.bor(bit32.lshift(P0, 20), bit32.lshift(P1, 8))))
				InputIndex += 4
				OutputIndex += 3
			end
			if bit32.btest(Invalid, INVALID_ENTRY) or bit32.btest(HighBits, 0x80808080) then
				return nil
			end
		end
	end

	local DecodeTet: buffer = DECODE_TET
	local Decoded0 = buffer.readu8(DecodeTet, buffer.readu8(Input, BodyEnd))
	local Decoded1 = buffer.readu8(DecodeTet, buffer.readu8(Input, BodyEnd + 1))
	local Decoded2 = 0
	local Decoded3 = 0
	local Spare = 0

	if Padding == 0 then
		Decoded2 = buffer.readu8(DecodeTet, buffer.readu8(Input, BodyEnd + 2))
		Decoded3 = buffer.readu8(DecodeTet, buffer.readu8(Input, BodyEnd + 3))
	elseif Padding == 1 then
		Decoded2 = buffer.readu8(DecodeTet, buffer.readu8(Input, BodyEnd + 2))
		Spare = bit32.band(Decoded2, 0x03)
	else
		Spare = bit32.band(Decoded1, 0x0f)
	end

	if bit32.bor(Decoded0, Decoded1, Decoded2, Decoded3) >= 64 or Spare ~= 0 then
		return nil
	end

	local OutputIndex = bit32.rshift(BodyEnd, 2) * 3
	buffer.writeu8(Output, OutputIndex, bit32.bor(bit32.lshift(Decoded0, 2), bit32.rshift(Decoded1, 4)))
	if Padding < 2 then
		buffer.writeu8(Output, OutputIndex + 1, bit32.bor(bit32.lshift(Decoded1, 4), bit32.rshift(Decoded2, 2)))
	end
	if Padding == 0 then
		buffer.writeu8(Output, OutputIndex + 2, bit32.bor(bit32.lshift(Decoded2, 6), Decoded3))
	end

	return Output
end

local Base64 = table.freeze({
	Encode = Encode,
	Decode = Decode,
})

Lazy.RegisterWarmup(Base64, function()
	GetEncode12()
	GetDecodePair()
end)

return Base64
