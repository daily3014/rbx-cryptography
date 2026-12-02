--[=[
	Cryptography library: Conversions

	Return type: string / buffer
	Example Usage:
		local HexString = Conversions.ToHex(buffer.fromstring("Hello World"))
		local HexBuffer = Conversions.ToHexBuffer(buffer.fromstring("Hello World"))
		local OriginalBuffer = Conversions.FromHex("48656c6c6f20576f726c64")
--]=]

--!strict
--!optimize 2

local Caches = require("../Caches")

local ENCODE_LOOKUP = buffer.create(256 * 2) do
	local HexChars = "0123456789abcdef"
	for Byte = 0, 255 do
		local HighChar = string.byte(HexChars, bit32.rshift(Byte, 4) + 1)
		local LowChar = string.byte(HexChars, bit32.band(Byte, 15) + 1)
		buffer.writeu16(ENCODE_LOOKUP, Byte * 2, bit32.bor(HighChar, bit32.lshift(LowChar, 8)))
	end
end

local DECODE_PAIR: buffer? = nil

@native
local function GetDecodePair(): buffer
	local Table = DECODE_PAIR
	if Table then
		return Table
	end

	local Pairs = buffer.create(131072)
	local INVALID_NIBBLE = 255
	local Nibbles = buffer.create(256)
	buffer.fill(Nibbles, 0, INVALID_NIBBLE)
	for Char = 48, 57 do
		buffer.writeu8(Nibbles, Char, Char - 48)
	end
	for Char = 65, 70 do
		buffer.writeu8(Nibbles, Char, Char - 55)
	end
	for Char = 97, 102 do
		buffer.writeu8(Nibbles, Char, Char - 87)
	end

	for Second = 0, 255 do
		local Low = buffer.readu8(Nibbles, Second)
		local Base = Second * 512
		if Low == INVALID_NIBBLE then
			for First = 0, 255 do
				buffer.writeu16(Pairs, Base + First * 2, 0x100)
			end
		else
			for First = 0, 255 do
				local High = buffer.readu8(Nibbles, First)
				if High == INVALID_NIBBLE then
					buffer.writeu16(Pairs, Base + First * 2, 0x100)
				else
					buffer.writeu16(Pairs, Base + First * 2, High * 16 + Low)
				end
			end
		end
	end

	DECODE_PAIR = Pairs
	return Pairs
end

local HEX_SCRATCH = buffer.create(128)
local FROM_HEX_SCRATCH = buffer.create(512)

local Conversions = {}

@native
local function EncodeHex(Buffer: buffer, Length: number, Hex: buffer)
	local Lookup: buffer = ENCODE_LOOKUP
	local Body = Length - Length % 8
	for Index = 0, Body - 8, 8 do
		local Word0 = buffer.readu32(Buffer, Index)
		local Word1 = buffer.readu32(Buffer, Index + 4)
		local Cursor = Index * 2
		buffer.writeu32(Hex, Cursor, bit32.bor(
			buffer.readu16(Lookup, bit32.lshift(bit32.band(Word0, 0xff), 1)),
			bit32.lshift(buffer.readu16(Lookup, bit32.band(bit32.rshift(Word0, 7), 0x1fe)), 16)
		))
		buffer.writeu32(Hex, Cursor + 4, bit32.bor(
			buffer.readu16(Lookup, bit32.band(bit32.rshift(Word0, 15), 0x1fe)),
			bit32.lshift(buffer.readu16(Lookup, bit32.lshift(bit32.rshift(Word0, 24), 1)), 16)
		))
		buffer.writeu32(Hex, Cursor + 8, bit32.bor(
			buffer.readu16(Lookup, bit32.lshift(bit32.band(Word1, 0xff), 1)),
			bit32.lshift(buffer.readu16(Lookup, bit32.band(bit32.rshift(Word1, 7), 0x1fe)), 16)
		))
		buffer.writeu32(Hex, Cursor + 12, bit32.bor(
			buffer.readu16(Lookup, bit32.band(bit32.rshift(Word1, 15), 0x1fe)),
			bit32.lshift(buffer.readu16(Lookup, bit32.lshift(bit32.rshift(Word1, 24), 1)), 16)
		))
	end
	for Index = Body, Length - 1 do
		buffer.writeu16(Hex, Index * 2, buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index), 1)))
	end
end

@native
function Conversions.ToHex(Buffer: buffer): string
	if typeof(Buffer) ~= "buffer" then error(`Buffer must be a buffer, got {typeof(Buffer)}`, 2) end

	local Length: number = buffer.len(Buffer)
	if Length <= 64 then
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
	if typeof(Buffer) ~= "buffer" then error(`Buffer must be a buffer, got {typeof(Buffer)}`, 2) end

	local Length: number = buffer.len(Buffer)
	local Hex = buffer.create(Length * 2)
	EncodeHex(Buffer, Length, Hex)
	return Hex
end

@native
local function FromHexCore(BufferHex: buffer, Table: buffer, Length: number): buffer?
	local Buffer = buffer.create(bit32.rshift(Length, 1))
	local Leftover = Length % 16
	local Body = Length - Leftover
	local Invalid = 0

	for Index = 0, Body - 16, 16 do
		local Cursor = bit32.rshift(Index, 1)
		do
			local Word0 = buffer.readu32(BufferHex, Index)
			local Word1 = buffer.readu32(BufferHex, Index + 4)
			local Pair0 = buffer.readu16(Table, bit32.lshift(bit32.band(Word0, 0xffff), 1))
			local Pair1 = buffer.readu16(Table, bit32.band(bit32.rshift(Word0, 15), 0x1fffe))
			local Pair2 = buffer.readu16(Table, bit32.lshift(bit32.band(Word1, 0xffff), 1))
			local Pair3 = buffer.readu16(Table, bit32.band(bit32.rshift(Word1, 15), 0x1fffe))
			buffer.writeu32(Buffer, Cursor, bit32.bor(Pair0, bit32.lshift(Pair1, 8), bit32.lshift(Pair2, 16), bit32.lshift(Pair3, 24)))
			Invalid = bit32.bor(Invalid, Pair0, Pair1, Pair2, Pair3)
		end
		do
			local Word2 = buffer.readu32(BufferHex, Index + 8)
			local Word3 = buffer.readu32(BufferHex, Index + 12)
			local Pair0 = buffer.readu16(Table, bit32.lshift(bit32.band(Word2, 0xffff), 1))
			local Pair1 = buffer.readu16(Table, bit32.band(bit32.rshift(Word2, 15), 0x1fffe))
			local Pair2 = buffer.readu16(Table, bit32.lshift(bit32.band(Word3, 0xffff), 1))
			local Pair3 = buffer.readu16(Table, bit32.band(bit32.rshift(Word3, 15), 0x1fffe))
			buffer.writeu32(Buffer, Cursor + 4, bit32.bor(Pair0, bit32.lshift(Pair1, 8), bit32.lshift(Pair2, 16), bit32.lshift(Pair3, 24)))
			Invalid = bit32.bor(Invalid, Pair0, Pair1, Pair2, Pair3)
		end
	end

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
		if Length % 2 ~= 0 then
			return nil
		end
		if Length <= 512 then
			BufferHex = FROM_HEX_SCRATCH
			buffer.writestring(BufferHex, 0, Hex)
		else
			BufferHex = buffer.fromstring(Hex)
		end
	elseif typeof(Hex) == "buffer" then
		BufferHex = Hex
		Length = buffer.len(BufferHex)
		if Length % 2 ~= 0 then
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
