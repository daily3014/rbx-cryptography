--[=[
	Cryptography library: Conversions

	Return type: string / buffer

	Layout notes:
		ENCODE_LOOKUP maps each byte to its 2-byte lowercase ASCII hex pair (512 B).
		DECODE_HI and DECODE_LO map each ASCII byte to its high/low nibble value
		(512 B each, 1 KB total; 0x0100 marks invalid bytes so Invalid >= 0x100
		validates every character branchlessly with zero nibble shifts).
		EncodeHex (16 B/iter) and FromHexCore (32 hex chars/iter) stream ascending
		words so buffer bounds checks merge cleanly.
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

local DECODE_HI: buffer = buffer.create(512)
local DECODE_LO: buffer = buffer.create(512)
do
	for Offset = 0, 508, 4 do
		buffer.writeu32(DECODE_HI, Offset, 0x01000100)
		buffer.writeu32(DECODE_LO, Offset, 0x01000100)
	end
	for Char = 48, 57 do
		local Value = Char - 48
		buffer.writeu16(DECODE_HI, Char * 2, Value * 16)
		buffer.writeu16(DECODE_LO, Char * 2, Value)
	end
	for Char = 65, 70 do
		local Value = Char - 55
		buffer.writeu16(DECODE_HI, Char * 2, Value * 16)
		buffer.writeu16(DECODE_LO, Char * 2, Value)
	end
	for Char = 97, 102 do
		local Value = Char - 87
		buffer.writeu16(DECODE_HI, Char * 2, Value * 16)
		buffer.writeu16(DECODE_LO, Char * 2, Value)
	end
end

local HEX_SCRATCH: buffer = buffer.create(HEX_SCRATCH_BYTES)
local FROM_HEX_SCRATCH: buffer = buffer.create(FROM_HEX_SCRATCH_BYTES)

local Conversions = {}

local FormatBufferError: (unknown) -> string
FormatBufferError = function(Buffer: unknown): string
	return `Buffer must be a buffer, got {typeof(Buffer)}`
end

local FormatOutputTypeError: (unknown) -> string
FormatOutputTypeError = function(Output: unknown): string
	return `Output must be a buffer, got {typeof(Output)}`
end

local FormatOutputSizeError: (number, number) -> string
FormatOutputSizeError = function(Required: number, Actual: number): string
	return `Output buffer must be at least {Required} bytes long, got {Actual}`
end

@native
local function EncodeHex(Buffer: buffer, Length: number, Hex: buffer): ()
	local Lookup: buffer = ENCODE_LOOKUP
	local Body = bit32.band(Length, 0xfffffff0)
	-- stylua: ignore start
	for Index = 0, Body - 16, 16 do
		local Cursor = Index * 2
		buffer.writeu32(Hex, Cursor, bit32.bor(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index), 1)), bit32.lshift(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 1), 1)), 16))); buffer.writeu32(Hex, Cursor + 4, bit32.bor(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 2), 1)), bit32.lshift(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 3), 1)), 16)))
		buffer.writeu32(Hex, Cursor + 8, bit32.bor(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 4), 1)), bit32.lshift(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 5), 1)), 16))); buffer.writeu32(Hex, Cursor + 12, bit32.bor(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 6), 1)), bit32.lshift(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 7), 1)), 16)))
		buffer.writeu32(Hex, Cursor + 16, bit32.bor(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 8), 1)), bit32.lshift(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 9), 1)), 16))); buffer.writeu32(Hex, Cursor + 20, bit32.bor(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 10), 1)), bit32.lshift(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 11), 1)), 16)))
		buffer.writeu32(Hex, Cursor + 24, bit32.bor(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 12), 1)), bit32.lshift(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 13), 1)), 16))); buffer.writeu32(Hex, Cursor + 28, bit32.bor(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 14), 1)), bit32.lshift(buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index + 15), 1)), 16)))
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
function Conversions.ToHexBuffer(Buffer: buffer, Output: buffer?): buffer
	if typeof(Buffer) ~= "buffer" then
		error(FormatBufferError(Buffer), 2)
	end

	local Length: number = buffer.len(Buffer)
	local Required = Length * 2
	local Hex: buffer
	if Output ~= nil then
		if typeof(Output) ~= "buffer" then
			error(FormatOutputTypeError(Output), 2)
		end
		if buffer.len(Output) < Required then
			error(FormatOutputSizeError(Required, buffer.len(Output)), 2)
		end
		Hex = Output
	else
		Hex = buffer.create(Required)
	end
	EncodeHex(Buffer, Length, Hex)
	return Hex
end

@native
local function FromHexCore(BufferHex: buffer, Length: number, Buffer: buffer): buffer?
	local Hi: buffer = DECODE_HI
	local Lo: buffer = DECODE_LO
	local Body = bit32.band(Length, 0xffffffe0)
	local Invalid = 0
	-- stylua: ignore start
	for Index = 0, Body - 32, 32 do
		local Cursor = Index * 0.5
		do local P0 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 1), 1))); local P1 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 2), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 3), 1))); local P2 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 4), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 5), 1))); local P3 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 6), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 7), 1))); Invalid = bit32.bor(Invalid, P0, P1, P2, P3); buffer.writeu32(Buffer, Cursor, bit32.bor(P0, bit32.lshift(P1, 8), bit32.lshift(P2, 16), bit32.lshift(P3, 24))) end
		do local P0 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 8), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 9), 1))); local P1 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 10), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 11), 1))); local P2 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 12), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 13), 1))); local P3 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 14), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 15), 1))); Invalid = bit32.bor(Invalid, P0, P1, P2, P3); buffer.writeu32(Buffer, Cursor + 4, bit32.bor(P0, bit32.lshift(P1, 8), bit32.lshift(P2, 16), bit32.lshift(P3, 24))) end
		do local P0 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 16), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 17), 1))); local P1 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 18), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 19), 1))); local P2 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 20), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 21), 1))); local P3 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 22), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 23), 1))); Invalid = bit32.bor(Invalid, P0, P1, P2, P3); buffer.writeu32(Buffer, Cursor + 8, bit32.bor(P0, bit32.lshift(P1, 8), bit32.lshift(P2, 16), bit32.lshift(P3, 24))) end
		do local P0 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 24), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 25), 1))); local P1 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 26), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 27), 1))); local P2 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 28), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 29), 1))); local P3 = bit32.bor(buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index + 30), 1)), buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 31), 1))); Invalid = bit32.bor(Invalid, P0, P1, P2, P3); buffer.writeu32(Buffer, Cursor + 12, bit32.bor(P0, bit32.lshift(P1, 8), bit32.lshift(P2, 16), bit32.lshift(P3, 24))) end
	end
	-- stylua: ignore end
	for Index = Body, Length - 2, 2 do
		local Pair = bit32.bor(
			buffer.readu16(Hi, bit32.lshift(buffer.readu8(BufferHex, Index), 1)),
			buffer.readu16(Lo, bit32.lshift(buffer.readu8(BufferHex, Index + 1), 1))
		)
		buffer.writeu8(Buffer, bit32.rshift(Index, 1), Pair)
		Invalid = bit32.bor(Invalid, Pair)
	end

	if Invalid >= 0x100 then
		return nil
	end

	return Buffer
end

@native
function Conversions.FromHex(Hex: string | buffer, Output: buffer?): buffer?
	if Output ~= nil and typeof(Output) ~= "buffer" then
		error(FormatOutputTypeError(Output), 2)
	end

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

	local OutLength = bit32.rshift(Length, 1)
	local Target: buffer
	if Output ~= nil then
		if buffer.len(Output) < OutLength then
			error(FormatOutputSizeError(OutLength, buffer.len(Output)), 2)
		end
		Target = Output
	else
		Target = buffer.create(OutLength)
	end

	return FromHexCore(BufferHex, Length, Target)
end

local function ClearCaches(): ()
	buffer.fill(HEX_SCRATCH, 0, 0)
	buffer.fill(FROM_HEX_SCRATCH, 0, 0)
end

Caches.Register(ClearCaches)

return table.freeze(Conversions)
