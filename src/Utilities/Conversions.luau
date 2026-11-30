--[=[
	Cryptography library: Conversions

	Return type: string / buffer
	Example Usage:
		local HexString = Conversions.ToHex(buffer.fromstring("Hello World"))
		local OriginalBuffer = Conversions.FromHex("48656c6c6f20576f726c64")
--]=]

--!strict
--!optimize 2
--!native

local ENCODE_PAIR = buffer.create(65536 * 4)
local ENCODE_LOOKUP = buffer.create(256 * 2) do
	local HexChars = "0123456789abcdef"
	for Byte = 0, 255 do
		local HighChar = string.byte(HexChars, bit32.rshift(Byte, 4) + 1)
		local LowChar = string.byte(HexChars, bit32.band(Byte, 15) + 1)
		buffer.writeu16(ENCODE_LOOKUP, Byte * 2, bit32.bor(HighChar, bit32.lshift(LowChar, 8)))
	end

	for High = 0, 255 do
		local HighPair = bit32.lshift(buffer.readu16(ENCODE_LOOKUP, High * 2), 16)
		for Low = 0, 255 do
			buffer.writeu32(ENCODE_PAIR, (High * 256 + Low) * 4, bit32.bor(buffer.readu16(ENCODE_LOOKUP, Low * 2), HighPair))
		end
	end
end

local DECODE_PAIR = buffer.create(131072) do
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
		for First = 0, 255 do
			local High = buffer.readu8(Nibbles, First)
			if Low == INVALID_NIBBLE or High == INVALID_NIBBLE then
				buffer.writeu16(DECODE_PAIR, (Second * 256 + First) * 2, 0x100)
			else
				buffer.writeu16(DECODE_PAIR, (Second * 256 + First) * 2, High * 16 + Low)
			end
		end
	end
end

local HEX_SCRATCH = buffer.create(128)

local Conversions = {}

function Conversions.ToHex(Buffer: buffer): string
	local Length: number = buffer.len(Buffer)
	local HexLength = Length * 2
	local UseScratch = HexLength <= 128
	local Hex = if UseScratch then HEX_SCRATCH else buffer.create(HexLength)
	local Pairs = ENCODE_PAIR

	local Leftover = Length % 16
	local Body = Length - Leftover

	for Index = 0, Body - 16, 16 do
		local Word0 = buffer.readu32(Buffer, Index)
		local Word1 = buffer.readu32(Buffer, Index + 4)
		local Word2 = buffer.readu32(Buffer, Index + 8)
		local Word3 = buffer.readu32(Buffer, Index + 12)
		local Cursor = Index * 2

		buffer.writeu32(Hex, Cursor, buffer.readu32(Pairs, bit32.lshift(bit32.band(Word0, 0xffff), 2)))
		buffer.writeu32(Hex, Cursor + 4, buffer.readu32(Pairs, bit32.band(bit32.rshift(Word0, 14), 0x3fffc)))
		buffer.writeu32(Hex, Cursor + 8, buffer.readu32(Pairs, bit32.lshift(bit32.band(Word1, 0xffff), 2)))
		buffer.writeu32(Hex, Cursor + 12, buffer.readu32(Pairs, bit32.band(bit32.rshift(Word1, 14), 0x3fffc)))
		buffer.writeu32(Hex, Cursor + 16, buffer.readu32(Pairs, bit32.lshift(bit32.band(Word2, 0xffff), 2)))
		buffer.writeu32(Hex, Cursor + 20, buffer.readu32(Pairs, bit32.band(bit32.rshift(Word2, 14), 0x3fffc)))
		buffer.writeu32(Hex, Cursor + 24, buffer.readu32(Pairs, bit32.lshift(bit32.band(Word3, 0xffff), 2)))
		buffer.writeu32(Hex, Cursor + 28, buffer.readu32(Pairs, bit32.band(bit32.rshift(Word3, 14), 0x3fffc)))
	end

	local Lookup = ENCODE_LOOKUP
	for Index = Body, Length - 1 do
		buffer.writeu16(Hex, Index * 2, buffer.readu16(Lookup, bit32.lshift(buffer.readu8(Buffer, Index), 1)))
	end

	return if UseScratch then buffer.readstring(Hex, 0, HexLength) else buffer.tostring(Hex)
end

function Conversions.FromHex(Hex: string | buffer): buffer?
	if type(Hex) ~= "string" and typeof(Hex) ~= "buffer" then
		return nil
	end

	local BufferHex = if type(Hex) == "string" then buffer.fromstring(Hex) else Hex
	local Length: number = buffer.len(BufferHex)
	if Length % 2 ~= 0 then
		return nil
	end

	local Buffer = buffer.create(bit32.rshift(Length, 1))
	local Leftover = Length % 16
	local Body = Length - Leftover
	local Table = DECODE_PAIR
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

return Conversions
