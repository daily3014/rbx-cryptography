--[=[
	Cryptography library: Conversions

	Return type: string / buffer

	Layout notes:
		ENCODE_LOOKUP maps each byte to its 2-byte lowercase ASCII hex pair (512 B).
		DECODE_PAIR is built lazily on first FromHex call (128 KB, 0x0100 for invalid
		pairs) by bulk-filling invalid markers then writing only the 484 valid hex
		pairs. EncodeHex (16 B/iter) and FromHexCore (32 hex chars/iter) stream
		ascending u32 words so buffer bounds checks merge cleanly, and FromHexCore
		reuses a single word/pair temporary to stay within x64 GPR budget.
		HEX_SCRATCH and FROM_HEX_SCRATCH are 2 KB module buffers cleared by
		ClearCaches.

	Example usage:
		local HexString = Conversions.ToHex(buffer.fromstring("Hello World"))
		local HexBuffer = Conversions.ToHexBuffer(buffer.fromstring("Hello World"))
		local OriginalBuffer = Conversions.FromHex("48656c6c6f20576f726c64")
--]=]

--!strict
--!optimize 2

local Caches = require("../Caches")

local HEX_SCRATCH_MAX_INPUT = 1024
local HEX_SCRATCH_BYTES = HEX_SCRATCH_MAX_INPUT * 2
local FROM_HEX_SCRATCH_BYTES = 2048

local ENCODE_LOOKUP: buffer = buffer.create(512)
do
	local HexChars = "0123456789abcdef"
	for Byte = 0, 255 do
		local HighChar = string.byte(HexChars, bit32.rshift(Byte, 4) + 1)
		local LowChar = string.byte(HexChars, bit32.band(Byte, 15) + 1)
		buffer.writeu16(ENCODE_LOOKUP, Byte * 2, bit32.bor(HighChar, bit32.lshift(LowChar, 8)))
	end
end

local DECODE_PAIR: buffer? = nil
local HEX_SCRATCH: buffer = buffer.create(HEX_SCRATCH_BYTES)
local FROM_HEX_SCRATCH: buffer = buffer.create(FROM_HEX_SCRATCH_BYTES)

local Conversions = {}

local FormatBufferError: (unknown) -> string
FormatBufferError = function(Buffer: unknown): string
	return `Buffer must be a buffer, got {typeof(Buffer)}`
end

@native
local function GetDecodePair(): buffer
	local Table = DECODE_PAIR
	if Table then
		return Table
	end

	local Pairs = buffer.create(131072)
	for Offset = 0, 131068, 4 do
		buffer.writeu32(Pairs, Offset, 0x01000100)
	end

	local ValidChars: { number } = {}
	local ValidValues: { number } = {}
	for Char = 48, 57 do
		table.insert(ValidChars, Char)
		table.insert(ValidValues, Char - 48)
	end
	for Char = 65, 70 do
		table.insert(ValidChars, Char)
		table.insert(ValidValues, Char - 55)
	end
	for Char = 97, 102 do
		table.insert(ValidChars, Char)
		table.insert(ValidValues, Char - 87)
	end

	local Count = #ValidChars
	for SecondIndex = 1, Count do
		local Row = ValidChars[SecondIndex] * 512
		local Low = ValidValues[SecondIndex]
		for FirstIndex = 1, Count do
			buffer.writeu16(Pairs, Row + ValidChars[FirstIndex] * 2, ValidValues[FirstIndex] * 16 + Low)
		end
	end

	DECODE_PAIR = Pairs
	return Pairs
end

@native
local function EncodeHex(Buffer: buffer, Length: number, Hex: buffer): ()
	local Lookup: buffer = ENCODE_LOOKUP
	local Body = bit32.band(Length, 0xfffffff0)
	-- stylua: ignore start
	for Index = 0, Body - 16, 16 do
		local Cursor = Index * 2
		do local W = buffer.readu32(Buffer, Index); buffer.writeu32(Hex, Cursor, bit32.bor(buffer.readu16(Lookup, bit32.lshift(bit32.band(W, 0xff), 1)), bit32.lshift(buffer.readu16(Lookup, bit32.band(bit32.rshift(W, 7), 0x1fe)), 16))); buffer.writeu32(Hex, Cursor + 4, bit32.bor(buffer.readu16(Lookup, bit32.band(bit32.rshift(W, 15), 0x1fe)), bit32.lshift(buffer.readu16(Lookup, bit32.lshift(bit32.rshift(W, 24), 1)), 16))) end
		do local W = buffer.readu32(Buffer, Index + 4); buffer.writeu32(Hex, Cursor + 8, bit32.bor(buffer.readu16(Lookup, bit32.lshift(bit32.band(W, 0xff), 1)), bit32.lshift(buffer.readu16(Lookup, bit32.band(bit32.rshift(W, 7), 0x1fe)), 16))); buffer.writeu32(Hex, Cursor + 12, bit32.bor(buffer.readu16(Lookup, bit32.band(bit32.rshift(W, 15), 0x1fe)), bit32.lshift(buffer.readu16(Lookup, bit32.lshift(bit32.rshift(W, 24), 1)), 16))) end
		do local W = buffer.readu32(Buffer, Index + 8); buffer.writeu32(Hex, Cursor + 16, bit32.bor(buffer.readu16(Lookup, bit32.lshift(bit32.band(W, 0xff), 1)), bit32.lshift(buffer.readu16(Lookup, bit32.band(bit32.rshift(W, 7), 0x1fe)), 16))); buffer.writeu32(Hex, Cursor + 20, bit32.bor(buffer.readu16(Lookup, bit32.band(bit32.rshift(W, 15), 0x1fe)), bit32.lshift(buffer.readu16(Lookup, bit32.lshift(bit32.rshift(W, 24), 1)), 16))) end
		do local W = buffer.readu32(Buffer, Index + 12); buffer.writeu32(Hex, Cursor + 24, bit32.bor(buffer.readu16(Lookup, bit32.lshift(bit32.band(W, 0xff), 1)), bit32.lshift(buffer.readu16(Lookup, bit32.band(bit32.rshift(W, 7), 0x1fe)), 16))); buffer.writeu32(Hex, Cursor + 28, bit32.bor(buffer.readu16(Lookup, bit32.band(bit32.rshift(W, 15), 0x1fe)), bit32.lshift(buffer.readu16(Lookup, bit32.lshift(bit32.rshift(W, 24), 1)), 16))) end
	end
	-- stylua: ignore end
	for Index = Body, Length - 1 do
		buffer.writeu16(Hex, Index * 2, buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index), 1)))
	end
end

@native
function Conversions.ToHex(Buffer: buffer): string
	if typeof(Buffer) ~= "buffer" then
		error(FormatBufferError(Buffer), 2)
	end

	local Length: number = buffer.len(Buffer)
	if Length <= HEX_SCRATCH_MAX_INPUT then
		local Hex: buffer = HEX_SCRATCH
		EncodeHex(Buffer, Length, Hex)
		return buffer.readstring(Hex, 0, Length * 2)
	end

	local Hex = buffer.create(Length * 2)
	EncodeHex(Buffer, Length, Hex)
	return buffer.tostring(Hex)
end

@native
function Conversions.ToHexBuffer(Buffer: buffer): buffer
	if typeof(Buffer) ~= "buffer" then
		error(FormatBufferError(Buffer), 2)
	end

	local Length: number = buffer.len(Buffer)
	local Hex = buffer.create(Length * 2)
	EncodeHex(Buffer, Length, Hex)
	return Hex
end

@native
local function FromHexCore(BufferHex: buffer, Table: buffer, Length: number): buffer?
	local Buffer = buffer.create(bit32.rshift(Length, 1))
	local Body = bit32.band(Length, 0xffffffe0)
	local Invalid = 0
	-- stylua: ignore start
	for Index = 0, Body - 32, 32 do
		local Cursor = Index * 0.5
		do local W = buffer.readu32(BufferHex, Index); local P = buffer.readu16(Table, bit32.lshift(bit32.band(W, 0xffff), 1)); local Out = P; Invalid = bit32.bor(Invalid, P); P = buffer.readu16(Table, bit32.band(bit32.rshift(W, 15), 0x1fffe)); Out = bit32.bor(Out, bit32.lshift(P, 8)); Invalid = bit32.bor(Invalid, P); W = buffer.readu32(BufferHex, Index + 4); P = buffer.readu16(Table, bit32.lshift(bit32.band(W, 0xffff), 1)); Out = bit32.bor(Out, bit32.lshift(P, 16)); Invalid = bit32.bor(Invalid, P); P = buffer.readu16(Table, bit32.band(bit32.rshift(W, 15), 0x1fffe)); buffer.writeu32(Buffer, Cursor, bit32.bor(Out, bit32.lshift(P, 24))); Invalid = bit32.bor(Invalid, P) end
		do local W = buffer.readu32(BufferHex, Index + 8); local P = buffer.readu16(Table, bit32.lshift(bit32.band(W, 0xffff), 1)); local Out = P; Invalid = bit32.bor(Invalid, P); P = buffer.readu16(Table, bit32.band(bit32.rshift(W, 15), 0x1fffe)); Out = bit32.bor(Out, bit32.lshift(P, 8)); Invalid = bit32.bor(Invalid, P); W = buffer.readu32(BufferHex, Index + 12); P = buffer.readu16(Table, bit32.lshift(bit32.band(W, 0xffff), 1)); Out = bit32.bor(Out, bit32.lshift(P, 16)); Invalid = bit32.bor(Invalid, P); P = buffer.readu16(Table, bit32.band(bit32.rshift(W, 15), 0x1fffe)); buffer.writeu32(Buffer, Cursor + 4, bit32.bor(Out, bit32.lshift(P, 24))); Invalid = bit32.bor(Invalid, P) end
		do local W = buffer.readu32(BufferHex, Index + 16); local P = buffer.readu16(Table, bit32.lshift(bit32.band(W, 0xffff), 1)); local Out = P; Invalid = bit32.bor(Invalid, P); P = buffer.readu16(Table, bit32.band(bit32.rshift(W, 15), 0x1fffe)); Out = bit32.bor(Out, bit32.lshift(P, 8)); Invalid = bit32.bor(Invalid, P); W = buffer.readu32(BufferHex, Index + 20); P = buffer.readu16(Table, bit32.lshift(bit32.band(W, 0xffff), 1)); Out = bit32.bor(Out, bit32.lshift(P, 16)); Invalid = bit32.bor(Invalid, P); P = buffer.readu16(Table, bit32.band(bit32.rshift(W, 15), 0x1fffe)); buffer.writeu32(Buffer, Cursor + 8, bit32.bor(Out, bit32.lshift(P, 24))); Invalid = bit32.bor(Invalid, P) end
		do local W = buffer.readu32(BufferHex, Index + 24); local P = buffer.readu16(Table, bit32.lshift(bit32.band(W, 0xffff), 1)); local Out = P; Invalid = bit32.bor(Invalid, P); P = buffer.readu16(Table, bit32.band(bit32.rshift(W, 15), 0x1fffe)); Out = bit32.bor(Out, bit32.lshift(P, 8)); Invalid = bit32.bor(Invalid, P); W = buffer.readu32(BufferHex, Index + 28); P = buffer.readu16(Table, bit32.lshift(bit32.band(W, 0xffff), 1)); Out = bit32.bor(Out, bit32.lshift(P, 16)); Invalid = bit32.bor(Invalid, P); P = buffer.readu16(Table, bit32.band(bit32.rshift(W, 15), 0x1fffe)); buffer.writeu32(Buffer, Cursor + 12, bit32.bor(Out, bit32.lshift(P, 24))); Invalid = bit32.bor(Invalid, P) end
	end
	-- stylua: ignore end
	for Index = Body, Length - 2, 2 do
		local Pair = buffer.readu16(Table, bit32.lshift(buffer.readu16(BufferHex, Index), 1))
		buffer.writeu8(Buffer, bit32.rshift(Index, 1), Pair)
		Invalid = bit32.bor(Invalid, Pair)
	end

	if Invalid >= 0x100 then
		return nil
	end

	return Buffer
end

@native
function Conversions.FromHex(Hex: string | buffer): buffer?
	local BufferHex: buffer
	local Length: number
	if type(Hex) == "string" then
		Length = string.len(Hex)
		if bit32.band(Length, 1) ~= 0 then
			return nil
		end
		if Length <= FROM_HEX_SCRATCH_BYTES then
			BufferHex = FROM_HEX_SCRATCH
			buffer.writestring(BufferHex, 0, Hex)
		else
			BufferHex = buffer.fromstring(Hex)
		end
	elseif typeof(Hex) == "buffer" then
		BufferHex = Hex
		Length = buffer.len(BufferHex)
		if bit32.band(Length, 1) ~= 0 then
			return nil
		end
	else
		return nil
	end

	local Table: buffer = DECODE_PAIR or GetDecodePair()
	return FromHexCore(BufferHex, Table, Length)
end

local function ClearCaches(): ()
	buffer.fill(HEX_SCRATCH, 0, 0)
	buffer.fill(FROM_HEX_SCRATCH, 0, 0)
end

Caches.Register(ClearCaches)

return table.freeze(Conversions)
