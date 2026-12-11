--[=[
	Cryptography library: SHA512

	Sizes:
		Digest: 64 bytes

	Return type: buffer, hex characters when AsHex is true
	Example usage:
		local Message = buffer.fromstring("Hello World")
		local HashBuffer = SHA512.Digest(Message)
		local HexBuffer = SHA512.Digest(Message, true)
--]=]

--!strict
--!optimize 2

local Conversions = require("../../Utilities/Conversions")
local Lazy = require("../../Lazy")
local Caches = require("../../Caches")
local ToHexBuffer = Conversions.ToHexBuffer

local CARRY = 2 ^ -32

local BUF: buffer = buffer.create(2624)
buffer.writestring(
	BUF,
	1344,
	"\x98\x2F\x8A\x42\x22\xAE\x28\xD7\x91\x44\x37\x71\xCD\x65\xEF\x23"
		.. "\xCF\xFB\xC0\xB5\x2F\x3B\x4D\xEC\xA5\xDB\xB5\xE9\xBC\xDB\x89\x81"
		.. "\x5B\xC2\x56\x39\x38\xB5\x48\xF3\xF1\x11\xF1\x59\x19\xD0\x05\xB6"
		.. "\xA4\x82\x3F\x92\x9B\x4F\x19\xAF\xD5\x5E\x1C\xAB\x18\x81\x6D\xDA"
		.. "\x98\xAA\x07\xD8\x42\x02\x03\xA3\x01\x5B\x83\x12\xBE\x6F\x70\x45"
		.. "\xBE\x85\x31\x24\x8C\xB2\xE4\x4E\xC3\x7D\x0C\x55\xE2\xB4\xFF\xD5"
		.. "\x74\x5D\xBE\x72\x6F\x89\x7B\xF2\xFE\xB1\xDE\x80\xB1\x96\x16\x3B"
		.. "\xA7\x06\xDC\x9B\x35\x12\xC7\x25\x74\xF1\x9B\xC1\x94\x26\x69\xCF"
		.. "\xC1\x69\x9B\xE4\xD2\x4A\xF1\x9E\x86\x47\xBE\xEF\xE3\x25\x4F\x38"
		.. "\xC6\x9D\xC1\x0F\xB5\xD5\x8C\x8B\xCC\xA1\x0C\x24\x65\x9C\xAC\x77"
		.. "\x6F\x2C\xE9\x2D\x75\x02\x2B\x59\xAA\x84\x74\x4A\x83\xE4\xA6\x6E"
		.. "\xDC\xA9\xB0\x5C\xD4\xFB\x41\xBD\xDA\x88\xF9\x76\xB5\x53\x11\x83"
		.. "\x52\x51\x3E\x98\xAB\xDF\x66\xEE\x6D\xC6\x31\xA8\x10\x32\xB4\x2D"
		.. "\xC8\x27\x03\xB0\x3F\x21\xFB\x98\xC7\x7F\x59\xBF\xE4\x0E\xEF\xBE"
		.. "\xF3\x0B\xE0\xC6\xC2\x8F\xA8\x3D\x47\x91\xA7\xD5\x25\xA7\x0A\x93"
		.. "\x51\x63\xCA\x06\x6F\x82\x03\xE0\x67\x29\x29\x14\x70\x6E\x0E\x0A"
		.. "\x85\x0A\xB7\x27\xFC\x2F\xD2\x46\x38\x21\x1B\x2E\x26\xC9\x26\x5C"
		.. "\xFC\x6D\x2C\x4D\xED\x2A\xC4\x5A\x13\x0D\x38\x53\xDF\xB3\x95\x9D"
		.. "\x54\x73\x0A\x65\xDE\x63\xAF\x8B\xBB\x0A\x6A\x76\xA8\xB2\x77\x3C"
		.. "\x2E\xC9\xC2\x81\xE6\xAE\xED\x47\x85\x2C\x72\x92\x3B\x35\x82\x14"
		.. "\xA1\xE8\xBF\xA2\x64\x03\xF1\x4C\x4B\x66\x1A\xA8\x01\x30\x42\xBC"
		.. "\x70\x8B\x4B\xC2\x91\x97\xF8\xD0\xA3\x51\x6C\xC7\x30\xBE\x54\x06"
		.. "\x19\xE8\x92\xD1\x18\x52\xEF\xD6\x24\x06\x99\xD6\x10\xA9\x65\x55"
		.. "\x85\x35\x0E\xF4\x2A\x20\x71\x57\x70\xA0\x6A\x10\xB8\xD1\xBB\x32"
		.. "\x16\xC1\xA4\x19\xC8\xD0\xD2\xB8\x08\x6C\x37\x1E\x53\xAB\x41\x51"
		.. "\x4C\x77\x48\x27\x99\xEB\x8E\xDF\xB5\xBC\xB0\x34\xA8\x48\x9B\xE1"
		.. "\xB3\x0C\x1C\x39\x63\x5A\xC9\xC5\x4A\xAA\xD8\x4E\xCB\x8A\x41\xE3"
		.. "\x4F\xCA\x9C\x5B\x73\xE3\x63\x77\xF3\x6F\x2E\x68\xA3\xB8\xB2\xD6"
		.. "\xEE\x82\x8F\x74\xFC\xB2\xEF\x5D\x6F\x63\xA5\x78\x60\x2F\x17\x43"
		.. "\x14\x78\xC8\x84\x72\xAB\xF0\xA1\x08\x02\xC7\x8C\xEC\x39\x64\x1A"
		.. "\xFA\xFF\xBE\x90\x28\x1E\x63\x23\xEB\x6C\x50\xA4\xE9\xBD\x82\xDE"
		.. "\xF7\xA3\xF9\xBE\x15\x79\xC6\xB2\xF2\x78\x71\xC6\x2B\x53\x72\xE3"
		.. "\xCE\x3E\x27\xCA\x9C\x61\x26\xEA\xC7\xB8\x86\xD1\x07\xC2\xC0\x21"
		.. "\xD6\x7D\xDA\xEA\x1E\xEB\xE0\xCD\x7F\x4F\x7D\xF5\x78\xD1\x6E\xEE"
		.. "\xAA\x67\xF0\x06\xBA\x6F\x17\x72\xC5\x7D\x63\x0A\xA6\x98\xC8\xA2"
		.. "\x04\x98\x3F\x11\xAE\x0D\xF9\xBE\x35\x0B\x71\x1B\x1B\x47\x1C\x13"
		.. "\xF5\x77\xDB\x28\x84\x7D\x04\x23\x7B\xAB\xCA\x32\x93\x24\xC7\x40"
		.. "\x0A\xBE\x9E\x3C\xBC\xBE\xC9\x15\xC4\x67\x1D\x43\x4C\x0D\x10\x9C"
		.. "\xBE\xD4\xC5\x4C\xB6\x42\x3E\xCB\x9C\x29\x7F\x59\x2A\x7E\x65\xFC"
		.. "\xAB\x6F\xCB\x5F\xEC\xFA\xD6\x3A\x8C\x19\x44\x6C\x17\x58\x47\x4A"
)
for Index = 79, 0, -1 do
	local High, Low = buffer.readu32(BUF, 1344 + Index * 8), buffer.readu32(BUF, 1348 + Index * 8)
	buffer.writeu32(BUF, 1344 + Index * 16, High)
	buffer.writeu32(BUF, 1348 + Index * 16, 0)
	buffer.writef64(BUF, 1352 + Index * 16, Low)
end

local IV_512: buffer = buffer.fromstring(
	"\x67\xE6\x09\x6A\x08\xC9\xBC\xF3\x85\xAE\x67\xBB\x3B\xA7\xCA\x84"
		.. "\x72\xF3\x6E\x3C\x2B\xF8\x94\xFE\x3A\xF5\x4F\xA5\xF1\x36\x1D\x5F"
		.. "\x7F\x52\x0E\x51\xD1\x82\xE6\xAD\x8C\x68\x05\x9B\x1F\x6C\x3E\x2B"
		.. "\xAB\xD9\x83\x1F\x6B\xBD\x41\xFB\x19\xCD\xE0\x5B\x79\x21\x7E\x13"
)

local IV_384: buffer = buffer.fromstring(
	"\x5D\x9D\xBB\xCB\xD8\x9E\x05\xC1\x2A\x29\x9A\x62\x07\xD5\x7C\x36"
		.. "\x5A\x01\x59\x91\x17\xDD\x70\x30\xD8\xEC\x2F\x15\x39\x59\x0E\xF7"
		.. "\x67\x26\x33\x67\x31\x0B\xC0\xFF\x87\x4A\xB4\x8E\x11\x15\x58\x68"
		.. "\x0D\x2E\x0C\xDB\xA7\x8F\xF9\x64\x1D\x48\xB5\x47\xA4\x4F\xFA\xBE"
)

local STATE: buffer = buffer.create(64)
local TAIL: buffer = buffer.create(128)

-- stylua: ignore start
@native
local function CompressBlocks(Blocks: buffer, Offset: number, Length: number, State: buffer, Carry: number): ()
	local Buf: buffer = BUF
	for Position = Offset, Offset + Length - 1, 128 do
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 4)); buffer.writeu32(Buf, 64, bit32.byteswap(buffer.readu32(Blocks, Position + 0))); buffer.writeu32(Buf, 68, Low); buffer.writef64(Buf, 72, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 12)); buffer.writeu32(Buf, 80, bit32.byteswap(buffer.readu32(Blocks, Position + 8))); buffer.writeu32(Buf, 84, Low); buffer.writef64(Buf, 88, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 20)); buffer.writeu32(Buf, 96, bit32.byteswap(buffer.readu32(Blocks, Position + 16))); buffer.writeu32(Buf, 100, Low); buffer.writef64(Buf, 104, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 28)); buffer.writeu32(Buf, 112, bit32.byteswap(buffer.readu32(Blocks, Position + 24))); buffer.writeu32(Buf, 116, Low); buffer.writef64(Buf, 120, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 36)); buffer.writeu32(Buf, 128, bit32.byteswap(buffer.readu32(Blocks, Position + 32))); buffer.writeu32(Buf, 132, Low); buffer.writef64(Buf, 136, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 44)); buffer.writeu32(Buf, 144, bit32.byteswap(buffer.readu32(Blocks, Position + 40))); buffer.writeu32(Buf, 148, Low); buffer.writef64(Buf, 152, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 52)); buffer.writeu32(Buf, 160, bit32.byteswap(buffer.readu32(Blocks, Position + 48))); buffer.writeu32(Buf, 164, Low); buffer.writef64(Buf, 168, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 60)); buffer.writeu32(Buf, 176, bit32.byteswap(buffer.readu32(Blocks, Position + 56))); buffer.writeu32(Buf, 180, Low); buffer.writef64(Buf, 184, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 68)); buffer.writeu32(Buf, 192, bit32.byteswap(buffer.readu32(Blocks, Position + 64))); buffer.writeu32(Buf, 196, Low); buffer.writef64(Buf, 200, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 76)); buffer.writeu32(Buf, 208, bit32.byteswap(buffer.readu32(Blocks, Position + 72))); buffer.writeu32(Buf, 212, Low); buffer.writef64(Buf, 216, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 84)); buffer.writeu32(Buf, 224, bit32.byteswap(buffer.readu32(Blocks, Position + 80))); buffer.writeu32(Buf, 228, Low); buffer.writef64(Buf, 232, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 92)); buffer.writeu32(Buf, 240, bit32.byteswap(buffer.readu32(Blocks, Position + 88))); buffer.writeu32(Buf, 244, Low); buffer.writef64(Buf, 248, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 100)); buffer.writeu32(Buf, 256, bit32.byteswap(buffer.readu32(Blocks, Position + 96))); buffer.writeu32(Buf, 260, Low); buffer.writef64(Buf, 264, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 108)); buffer.writeu32(Buf, 272, bit32.byteswap(buffer.readu32(Blocks, Position + 104))); buffer.writeu32(Buf, 276, Low); buffer.writef64(Buf, 280, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 116)); buffer.writeu32(Buf, 288, bit32.byteswap(buffer.readu32(Blocks, Position + 112))); buffer.writeu32(Buf, 292, Low); buffer.writef64(Buf, 296, Low) end
		do local Low = bit32.byteswap(buffer.readu32(Blocks, Position + 124)); buffer.writeu32(Buf, 304, bit32.byteswap(buffer.readu32(Blocks, Position + 120))); buffer.writeu32(Buf, 308, Low); buffer.writef64(Buf, 312, Low) end
		for T = 320, 1216, 128 do
			do local P15H, P15L = buffer.readu32(Buf, T - 240), buffer.readu32(Buf, T - 236); local C7 = bit32.rshift(P15H, 7); local L7 = bit32.bor(bit32.rshift(P15L, 7), bit32.lshift(P15H, 25)); local YH = bit32.bxor(bit32.bor(bit32.lshift(P15L, 25), C7), P15H); local YL = bit32.bxor(P15L, L7); local XY = bit32.rshift(bit32.bxor(YH, YL), 1); local Lo = buffer.readf64(Buf, T - 248) + buffer.readf64(Buf, T - 104) + bit32.bxor(bit32.bxor(bit32.rrotate(YH, 1), XY), L7); local Hi = bit32.bor(bit32.bor(buffer.readu32(Buf, T - 256) + buffer.readu32(Buf, T - 112), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(YL, 1), XY), C7), 0); local P2H, P2L = buffer.readu32(Buf, T - 32), buffer.readu32(Buf, T - 28); local X2 = bit32.bxor(P2H, P2L); local N2 = bit32.rshift(bit32.bxor(bit32.rshift(X2, 10), X2), 19); Lo += bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2H, 19), bit32.rrotate(P2L, 29)), N2), bit32.rshift(P2L, 6)), bit32.lshift(P2H, 26)); Hi = bit32.bor(bit32.bor(Hi + bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2L, 19), bit32.rrotate(P2H, 29)), N2), bit32.rshift(P2H, 6)), 0) + bit32.bor(Lo * Carry, 0), 0); buffer.writeu32(Buf, T, Hi); local LoWord = bit32.bor(Lo, 0); buffer.writeu32(Buf, T + 4, LoWord); buffer.writef64(Buf, T + 8, LoWord) end
			do local P15H, P15L = buffer.readu32(Buf, T - 224), buffer.readu32(Buf, T - 220); local C7 = bit32.rshift(P15H, 7); local L7 = bit32.bor(bit32.rshift(P15L, 7), bit32.lshift(P15H, 25)); local YH = bit32.bxor(bit32.bor(bit32.lshift(P15L, 25), C7), P15H); local YL = bit32.bxor(P15L, L7); local XY = bit32.rshift(bit32.bxor(YH, YL), 1); local Lo = buffer.readf64(Buf, T - 232) + buffer.readf64(Buf, T - 88) + bit32.bxor(bit32.bxor(bit32.rrotate(YH, 1), XY), L7); local Hi = bit32.bor(bit32.bor(buffer.readu32(Buf, T - 240) + buffer.readu32(Buf, T - 96), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(YL, 1), XY), C7), 0); local P2H, P2L = buffer.readu32(Buf, T - 16), buffer.readu32(Buf, T - 12); local X2 = bit32.bxor(P2H, P2L); local N2 = bit32.rshift(bit32.bxor(bit32.rshift(X2, 10), X2), 19); Lo += bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2H, 19), bit32.rrotate(P2L, 29)), N2), bit32.rshift(P2L, 6)), bit32.lshift(P2H, 26)); Hi = bit32.bor(bit32.bor(Hi + bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2L, 19), bit32.rrotate(P2H, 29)), N2), bit32.rshift(P2H, 6)), 0) + bit32.bor(Lo * Carry, 0), 0); buffer.writeu32(Buf, T + 16, Hi); local LoWord = bit32.bor(Lo, 0); buffer.writeu32(Buf, T + 20, LoWord); buffer.writef64(Buf, T + 24, LoWord) end
			do local P15H, P15L = buffer.readu32(Buf, T - 208), buffer.readu32(Buf, T - 204); local C7 = bit32.rshift(P15H, 7); local L7 = bit32.bor(bit32.rshift(P15L, 7), bit32.lshift(P15H, 25)); local YH = bit32.bxor(bit32.bor(bit32.lshift(P15L, 25), C7), P15H); local YL = bit32.bxor(P15L, L7); local XY = bit32.rshift(bit32.bxor(YH, YL), 1); local Lo = buffer.readf64(Buf, T - 216) + buffer.readf64(Buf, T - 72) + bit32.bxor(bit32.bxor(bit32.rrotate(YH, 1), XY), L7); local Hi = bit32.bor(bit32.bor(buffer.readu32(Buf, T - 224) + buffer.readu32(Buf, T - 80), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(YL, 1), XY), C7), 0); local P2H, P2L = buffer.readu32(Buf, T), buffer.readu32(Buf, T + 4); local X2 = bit32.bxor(P2H, P2L); local N2 = bit32.rshift(bit32.bxor(bit32.rshift(X2, 10), X2), 19); Lo += bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2H, 19), bit32.rrotate(P2L, 29)), N2), bit32.rshift(P2L, 6)), bit32.lshift(P2H, 26)); Hi = bit32.bor(bit32.bor(Hi + bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2L, 19), bit32.rrotate(P2H, 29)), N2), bit32.rshift(P2H, 6)), 0) + bit32.bor(Lo * Carry, 0), 0); buffer.writeu32(Buf, T + 32, Hi); local LoWord = bit32.bor(Lo, 0); buffer.writeu32(Buf, T + 36, LoWord); buffer.writef64(Buf, T + 40, LoWord) end
			do local P15H, P15L = buffer.readu32(Buf, T - 192), buffer.readu32(Buf, T - 188); local C7 = bit32.rshift(P15H, 7); local L7 = bit32.bor(bit32.rshift(P15L, 7), bit32.lshift(P15H, 25)); local YH = bit32.bxor(bit32.bor(bit32.lshift(P15L, 25), C7), P15H); local YL = bit32.bxor(P15L, L7); local XY = bit32.rshift(bit32.bxor(YH, YL), 1); local Lo = buffer.readf64(Buf, T - 200) + buffer.readf64(Buf, T - 56) + bit32.bxor(bit32.bxor(bit32.rrotate(YH, 1), XY), L7); local Hi = bit32.bor(bit32.bor(buffer.readu32(Buf, T - 208) + buffer.readu32(Buf, T - 64), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(YL, 1), XY), C7), 0); local P2H, P2L = buffer.readu32(Buf, T + 16), buffer.readu32(Buf, T + 20); local X2 = bit32.bxor(P2H, P2L); local N2 = bit32.rshift(bit32.bxor(bit32.rshift(X2, 10), X2), 19); Lo += bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2H, 19), bit32.rrotate(P2L, 29)), N2), bit32.rshift(P2L, 6)), bit32.lshift(P2H, 26)); Hi = bit32.bor(bit32.bor(Hi + bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2L, 19), bit32.rrotate(P2H, 29)), N2), bit32.rshift(P2H, 6)), 0) + bit32.bor(Lo * Carry, 0), 0); buffer.writeu32(Buf, T + 48, Hi); local LoWord = bit32.bor(Lo, 0); buffer.writeu32(Buf, T + 52, LoWord); buffer.writef64(Buf, T + 56, LoWord) end
			do local P15H, P15L = buffer.readu32(Buf, T - 176), buffer.readu32(Buf, T - 172); local C7 = bit32.rshift(P15H, 7); local L7 = bit32.bor(bit32.rshift(P15L, 7), bit32.lshift(P15H, 25)); local YH = bit32.bxor(bit32.bor(bit32.lshift(P15L, 25), C7), P15H); local YL = bit32.bxor(P15L, L7); local XY = bit32.rshift(bit32.bxor(YH, YL), 1); local Lo = buffer.readf64(Buf, T - 184) + buffer.readf64(Buf, T - 40) + bit32.bxor(bit32.bxor(bit32.rrotate(YH, 1), XY), L7); local Hi = bit32.bor(bit32.bor(buffer.readu32(Buf, T - 192) + buffer.readu32(Buf, T - 48), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(YL, 1), XY), C7), 0); local P2H, P2L = buffer.readu32(Buf, T + 32), buffer.readu32(Buf, T + 36); local X2 = bit32.bxor(P2H, P2L); local N2 = bit32.rshift(bit32.bxor(bit32.rshift(X2, 10), X2), 19); Lo += bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2H, 19), bit32.rrotate(P2L, 29)), N2), bit32.rshift(P2L, 6)), bit32.lshift(P2H, 26)); Hi = bit32.bor(bit32.bor(Hi + bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2L, 19), bit32.rrotate(P2H, 29)), N2), bit32.rshift(P2H, 6)), 0) + bit32.bor(Lo * Carry, 0), 0); buffer.writeu32(Buf, T + 64, Hi); local LoWord = bit32.bor(Lo, 0); buffer.writeu32(Buf, T + 68, LoWord); buffer.writef64(Buf, T + 72, LoWord) end
			do local P15H, P15L = buffer.readu32(Buf, T - 160), buffer.readu32(Buf, T - 156); local C7 = bit32.rshift(P15H, 7); local L7 = bit32.bor(bit32.rshift(P15L, 7), bit32.lshift(P15H, 25)); local YH = bit32.bxor(bit32.bor(bit32.lshift(P15L, 25), C7), P15H); local YL = bit32.bxor(P15L, L7); local XY = bit32.rshift(bit32.bxor(YH, YL), 1); local Lo = buffer.readf64(Buf, T - 168) + buffer.readf64(Buf, T - 24) + bit32.bxor(bit32.bxor(bit32.rrotate(YH, 1), XY), L7); local Hi = bit32.bor(bit32.bor(buffer.readu32(Buf, T - 176) + buffer.readu32(Buf, T - 32), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(YL, 1), XY), C7), 0); local P2H, P2L = buffer.readu32(Buf, T + 48), buffer.readu32(Buf, T + 52); local X2 = bit32.bxor(P2H, P2L); local N2 = bit32.rshift(bit32.bxor(bit32.rshift(X2, 10), X2), 19); Lo += bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2H, 19), bit32.rrotate(P2L, 29)), N2), bit32.rshift(P2L, 6)), bit32.lshift(P2H, 26)); Hi = bit32.bor(bit32.bor(Hi + bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2L, 19), bit32.rrotate(P2H, 29)), N2), bit32.rshift(P2H, 6)), 0) + bit32.bor(Lo * Carry, 0), 0); buffer.writeu32(Buf, T + 80, Hi); local LoWord = bit32.bor(Lo, 0); buffer.writeu32(Buf, T + 84, LoWord); buffer.writef64(Buf, T + 88, LoWord) end
			do local P15H, P15L = buffer.readu32(Buf, T - 144), buffer.readu32(Buf, T - 140); local C7 = bit32.rshift(P15H, 7); local L7 = bit32.bor(bit32.rshift(P15L, 7), bit32.lshift(P15H, 25)); local YH = bit32.bxor(bit32.bor(bit32.lshift(P15L, 25), C7), P15H); local YL = bit32.bxor(P15L, L7); local XY = bit32.rshift(bit32.bxor(YH, YL), 1); local Lo = buffer.readf64(Buf, T - 152) + buffer.readf64(Buf, T - 8) + bit32.bxor(bit32.bxor(bit32.rrotate(YH, 1), XY), L7); local Hi = bit32.bor(bit32.bor(buffer.readu32(Buf, T - 160) + buffer.readu32(Buf, T - 16), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(YL, 1), XY), C7), 0); local P2H, P2L = buffer.readu32(Buf, T + 64), buffer.readu32(Buf, T + 68); local X2 = bit32.bxor(P2H, P2L); local N2 = bit32.rshift(bit32.bxor(bit32.rshift(X2, 10), X2), 19); Lo += bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2H, 19), bit32.rrotate(P2L, 29)), N2), bit32.rshift(P2L, 6)), bit32.lshift(P2H, 26)); Hi = bit32.bor(bit32.bor(Hi + bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2L, 19), bit32.rrotate(P2H, 29)), N2), bit32.rshift(P2H, 6)), 0) + bit32.bor(Lo * Carry, 0), 0); buffer.writeu32(Buf, T + 96, Hi); local LoWord = bit32.bor(Lo, 0); buffer.writeu32(Buf, T + 100, LoWord); buffer.writef64(Buf, T + 104, LoWord) end
			do local P15H, P15L = buffer.readu32(Buf, T - 128), buffer.readu32(Buf, T - 124); local C7 = bit32.rshift(P15H, 7); local L7 = bit32.bor(bit32.rshift(P15L, 7), bit32.lshift(P15H, 25)); local YH = bit32.bxor(bit32.bor(bit32.lshift(P15L, 25), C7), P15H); local YL = bit32.bxor(P15L, L7); local XY = bit32.rshift(bit32.bxor(YH, YL), 1); local Lo = buffer.readf64(Buf, T - 136) + buffer.readf64(Buf, T + 8) + bit32.bxor(bit32.bxor(bit32.rrotate(YH, 1), XY), L7); local Hi = bit32.bor(bit32.bor(buffer.readu32(Buf, T - 144) + buffer.readu32(Buf, T), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(YL, 1), XY), C7), 0); local P2H, P2L = buffer.readu32(Buf, T + 80), buffer.readu32(Buf, T + 84); local X2 = bit32.bxor(P2H, P2L); local N2 = bit32.rshift(bit32.bxor(bit32.rshift(X2, 10), X2), 19); Lo += bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2H, 19), bit32.rrotate(P2L, 29)), N2), bit32.rshift(P2L, 6)), bit32.lshift(P2H, 26)); Hi = bit32.bor(bit32.bor(Hi + bit32.bxor(bit32.bxor(bit32.bxor(bit32.rrotate(P2L, 19), bit32.rrotate(P2H, 29)), N2), bit32.rshift(P2H, 6)), 0) + bit32.bor(Lo * Carry, 0), 0); buffer.writeu32(Buf, T + 112, Hi); local LoWord = bit32.bor(Lo, 0); buffer.writeu32(Buf, T + 116, LoWord); buffer.writef64(Buf, T + 120, LoWord) end
		end
		buffer.writef64(Buf, 0, buffer.readf64(State, 0))
		buffer.writef64(Buf, 8, buffer.readf64(State, 8))
		buffer.writef64(Buf, 16, buffer.readf64(State, 16))
		buffer.writef64(Buf, 24, buffer.readf64(State, 24))
		buffer.writef64(Buf, 32, buffer.readf64(State, 32))
		buffer.writef64(Buf, 40, buffer.readf64(State, 40))
		buffer.writef64(Buf, 48, buffer.readf64(State, 48))
		buffer.writef64(Buf, 56, buffer.readf64(State, 56))
		for Base = 64, 1216, 128 do
			local S0H, S0L = buffer.readu32(Buf, 0), buffer.readu32(Buf, 4)
			local S1H, S1L = buffer.readu32(Buf, 8), buffer.readu32(Buf, 12)
			local S2H, S2L = buffer.readu32(Buf, 16), buffer.readu32(Buf, 20)
			local S3H, S3L = buffer.readu32(Buf, 24), buffer.readu32(Buf, 28)
			local S4H, S4L = buffer.readu32(Buf, 32), buffer.readu32(Buf, 36)
			local S5H, S5L = buffer.readu32(Buf, 40), buffer.readu32(Buf, 44)
			local S6H, S6L = buffer.readu32(Buf, 48), buffer.readu32(Buf, 52)
			local S7H, S7L = buffer.readu32(Buf, 56), buffer.readu32(Buf, 60)
			local BCH, BCL = bit32.bxor(S1H, S2H), bit32.bxor(S1L, S2L)
			do local XE = bit32.bxor(S4H, S4L); local ME = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XE, 4), XE), 14), bit32.rshift(XE, 9)); local DL = S3L; local EL = DL + S7L + buffer.readf64(Buf, Base + 1288) + buffer.readf64(Buf, Base + 8) + bit32.bxor(bit32.band(bit32.bxor(S5L, S6L), S4L), S6L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S4H, 4), S4H), 14), bit32.rrotate(S4L, 9)), ME); local T1L = EL - DL; local T1H = bit32.bor(bit32.bor(bit32.bor(bit32.bor(S7H + buffer.readu32(Buf, Base + 1280), 0) + buffer.readu32(Buf, Base), 0) + bit32.bxor(bit32.band(bit32.bxor(S5H, S6H), S4H), S6H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S4L, 4), S4L), 14), bit32.rrotate(S4H, 9)), ME), 0); S3H = bit32.bor(bit32.bor(S3H + T1H, 0) + bit32.bor(EL * Carry, 0), 0); S3L = bit32.bor(EL, 0); local XA = bit32.bxor(S0H, S0L); local MA = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XA, 5), XA), 2), bit32.rshift(XA, 28)); local ABL = bit32.bxor(S0L, S1L); local AL = T1L + bit32.bxor(bit32.band(BCL, ABL), S1L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S0L, 5), S0L), 2), bit32.rrotate(S0H, 28)), MA); local ABH = bit32.bxor(S0H, S1H); S7H = bit32.bor(bit32.bor(bit32.bor(T1H + bit32.bxor(bit32.band(BCH, ABH), S1H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S0H, 5), S0H), 2), bit32.rrotate(S0L, 28)), MA), 0) + bit32.bor(AL * Carry, 0), 0); S7L = bit32.bor(AL, 0); BCH, BCL = ABH, ABL end
			do local XE = bit32.bxor(S3H, S3L); local ME = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XE, 4), XE), 14), bit32.rshift(XE, 9)); local DL = S2L; local EL = DL + S6L + buffer.readf64(Buf, Base + 1304) + buffer.readf64(Buf, Base + 24) + bit32.bxor(bit32.band(bit32.bxor(S4L, S5L), S3L), S5L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S3H, 4), S3H), 14), bit32.rrotate(S3L, 9)), ME); local T1L = EL - DL; local T1H = bit32.bor(bit32.bor(bit32.bor(bit32.bor(S6H + buffer.readu32(Buf, Base + 1296), 0) + buffer.readu32(Buf, Base + 16), 0) + bit32.bxor(bit32.band(bit32.bxor(S4H, S5H), S3H), S5H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S3L, 4), S3L), 14), bit32.rrotate(S3H, 9)), ME), 0); S2H = bit32.bor(bit32.bor(S2H + T1H, 0) + bit32.bor(EL * Carry, 0), 0); S2L = bit32.bor(EL, 0); local XA = bit32.bxor(S7H, S7L); local MA = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XA, 5), XA), 2), bit32.rshift(XA, 28)); local ABL = bit32.bxor(S7L, S0L); local AL = T1L + bit32.bxor(bit32.band(BCL, ABL), S0L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S7L, 5), S7L), 2), bit32.rrotate(S7H, 28)), MA); local ABH = bit32.bxor(S7H, S0H); S6H = bit32.bor(bit32.bor(bit32.bor(T1H + bit32.bxor(bit32.band(BCH, ABH), S0H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S7H, 5), S7H), 2), bit32.rrotate(S7L, 28)), MA), 0) + bit32.bor(AL * Carry, 0), 0); S6L = bit32.bor(AL, 0); BCH, BCL = ABH, ABL end
			do local XE = bit32.bxor(S2H, S2L); local ME = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XE, 4), XE), 14), bit32.rshift(XE, 9)); local DL = S1L; local EL = DL + S5L + buffer.readf64(Buf, Base + 1320) + buffer.readf64(Buf, Base + 40) + bit32.bxor(bit32.band(bit32.bxor(S3L, S4L), S2L), S4L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S2H, 4), S2H), 14), bit32.rrotate(S2L, 9)), ME); local T1L = EL - DL; local T1H = bit32.bor(bit32.bor(bit32.bor(bit32.bor(S5H + buffer.readu32(Buf, Base + 1312), 0) + buffer.readu32(Buf, Base + 32), 0) + bit32.bxor(bit32.band(bit32.bxor(S3H, S4H), S2H), S4H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S2L, 4), S2L), 14), bit32.rrotate(S2H, 9)), ME), 0); S1H = bit32.bor(bit32.bor(S1H + T1H, 0) + bit32.bor(EL * Carry, 0), 0); S1L = bit32.bor(EL, 0); local XA = bit32.bxor(S6H, S6L); local MA = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XA, 5), XA), 2), bit32.rshift(XA, 28)); local ABL = bit32.bxor(S6L, S7L); local AL = T1L + bit32.bxor(bit32.band(BCL, ABL), S7L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S6L, 5), S6L), 2), bit32.rrotate(S6H, 28)), MA); local ABH = bit32.bxor(S6H, S7H); S5H = bit32.bor(bit32.bor(bit32.bor(T1H + bit32.bxor(bit32.band(BCH, ABH), S7H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S6H, 5), S6H), 2), bit32.rrotate(S6L, 28)), MA), 0) + bit32.bor(AL * Carry, 0), 0); S5L = bit32.bor(AL, 0); BCH, BCL = ABH, ABL end
			do local XE = bit32.bxor(S1H, S1L); local ME = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XE, 4), XE), 14), bit32.rshift(XE, 9)); local DL = S0L; local EL = DL + S4L + buffer.readf64(Buf, Base + 1336) + buffer.readf64(Buf, Base + 56) + bit32.bxor(bit32.band(bit32.bxor(S2L, S3L), S1L), S3L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S1H, 4), S1H), 14), bit32.rrotate(S1L, 9)), ME); local T1L = EL - DL; local T1H = bit32.bor(bit32.bor(bit32.bor(bit32.bor(S4H + buffer.readu32(Buf, Base + 1328), 0) + buffer.readu32(Buf, Base + 48), 0) + bit32.bxor(bit32.band(bit32.bxor(S2H, S3H), S1H), S3H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S1L, 4), S1L), 14), bit32.rrotate(S1H, 9)), ME), 0); S0H = bit32.bor(bit32.bor(S0H + T1H, 0) + bit32.bor(EL * Carry, 0), 0); S0L = bit32.bor(EL, 0); local XA = bit32.bxor(S5H, S5L); local MA = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XA, 5), XA), 2), bit32.rshift(XA, 28)); local ABL = bit32.bxor(S5L, S6L); local AL = T1L + bit32.bxor(bit32.band(BCL, ABL), S6L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S5L, 5), S5L), 2), bit32.rrotate(S5H, 28)), MA); local ABH = bit32.bxor(S5H, S6H); S4H = bit32.bor(bit32.bor(bit32.bor(T1H + bit32.bxor(bit32.band(BCH, ABH), S6H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S5H, 5), S5H), 2), bit32.rrotate(S5L, 28)), MA), 0) + bit32.bor(AL * Carry, 0), 0); S4L = bit32.bor(AL, 0); BCH, BCL = ABH, ABL end
			do local XE = bit32.bxor(S0H, S0L); local ME = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XE, 4), XE), 14), bit32.rshift(XE, 9)); local DL = S7L; local EL = DL + S3L + buffer.readf64(Buf, Base + 1352) + buffer.readf64(Buf, Base + 72) + bit32.bxor(bit32.band(bit32.bxor(S1L, S2L), S0L), S2L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S0H, 4), S0H), 14), bit32.rrotate(S0L, 9)), ME); local T1L = EL - DL; local T1H = bit32.bor(bit32.bor(bit32.bor(bit32.bor(S3H + buffer.readu32(Buf, Base + 1344), 0) + buffer.readu32(Buf, Base + 64), 0) + bit32.bxor(bit32.band(bit32.bxor(S1H, S2H), S0H), S2H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S0L, 4), S0L), 14), bit32.rrotate(S0H, 9)), ME), 0); S7H = bit32.bor(bit32.bor(S7H + T1H, 0) + bit32.bor(EL * Carry, 0), 0); S7L = bit32.bor(EL, 0); local XA = bit32.bxor(S4H, S4L); local MA = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XA, 5), XA), 2), bit32.rshift(XA, 28)); local ABL = bit32.bxor(S4L, S5L); local AL = T1L + bit32.bxor(bit32.band(BCL, ABL), S5L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S4L, 5), S4L), 2), bit32.rrotate(S4H, 28)), MA); local ABH = bit32.bxor(S4H, S5H); S3H = bit32.bor(bit32.bor(bit32.bor(T1H + bit32.bxor(bit32.band(BCH, ABH), S5H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S4H, 5), S4H), 2), bit32.rrotate(S4L, 28)), MA), 0) + bit32.bor(AL * Carry, 0), 0); S3L = bit32.bor(AL, 0); BCH, BCL = ABH, ABL end
			do local XE = bit32.bxor(S7H, S7L); local ME = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XE, 4), XE), 14), bit32.rshift(XE, 9)); local DL = S6L; local EL = DL + S2L + buffer.readf64(Buf, Base + 1368) + buffer.readf64(Buf, Base + 88) + bit32.bxor(bit32.band(bit32.bxor(S0L, S1L), S7L), S1L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S7H, 4), S7H), 14), bit32.rrotate(S7L, 9)), ME); local T1L = EL - DL; local T1H = bit32.bor(bit32.bor(bit32.bor(bit32.bor(S2H + buffer.readu32(Buf, Base + 1360), 0) + buffer.readu32(Buf, Base + 80), 0) + bit32.bxor(bit32.band(bit32.bxor(S0H, S1H), S7H), S1H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S7L, 4), S7L), 14), bit32.rrotate(S7H, 9)), ME), 0); S6H = bit32.bor(bit32.bor(S6H + T1H, 0) + bit32.bor(EL * Carry, 0), 0); S6L = bit32.bor(EL, 0); local XA = bit32.bxor(S3H, S3L); local MA = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XA, 5), XA), 2), bit32.rshift(XA, 28)); local ABL = bit32.bxor(S3L, S4L); local AL = T1L + bit32.bxor(bit32.band(BCL, ABL), S4L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S3L, 5), S3L), 2), bit32.rrotate(S3H, 28)), MA); local ABH = bit32.bxor(S3H, S4H); S2H = bit32.bor(bit32.bor(bit32.bor(T1H + bit32.bxor(bit32.band(BCH, ABH), S4H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S3H, 5), S3H), 2), bit32.rrotate(S3L, 28)), MA), 0) + bit32.bor(AL * Carry, 0), 0); S2L = bit32.bor(AL, 0); BCH, BCL = ABH, ABL end
			do local XE = bit32.bxor(S6H, S6L); local ME = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XE, 4), XE), 14), bit32.rshift(XE, 9)); local DL = S5L; local EL = DL + S1L + buffer.readf64(Buf, Base + 1384) + buffer.readf64(Buf, Base + 104) + bit32.bxor(bit32.band(bit32.bxor(S7L, S0L), S6L), S0L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S6H, 4), S6H), 14), bit32.rrotate(S6L, 9)), ME); local T1L = EL - DL; local T1H = bit32.bor(bit32.bor(bit32.bor(bit32.bor(S1H + buffer.readu32(Buf, Base + 1376), 0) + buffer.readu32(Buf, Base + 96), 0) + bit32.bxor(bit32.band(bit32.bxor(S7H, S0H), S6H), S0H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S6L, 4), S6L), 14), bit32.rrotate(S6H, 9)), ME), 0); S5H = bit32.bor(bit32.bor(S5H + T1H, 0) + bit32.bor(EL * Carry, 0), 0); S5L = bit32.bor(EL, 0); local XA = bit32.bxor(S2H, S2L); local MA = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XA, 5), XA), 2), bit32.rshift(XA, 28)); local ABL = bit32.bxor(S2L, S3L); local AL = T1L + bit32.bxor(bit32.band(BCL, ABL), S3L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S2L, 5), S2L), 2), bit32.rrotate(S2H, 28)), MA); local ABH = bit32.bxor(S2H, S3H); S1H = bit32.bor(bit32.bor(bit32.bor(T1H + bit32.bxor(bit32.band(BCH, ABH), S3H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S2H, 5), S2H), 2), bit32.rrotate(S2L, 28)), MA), 0) + bit32.bor(AL * Carry, 0), 0); S1L = bit32.bor(AL, 0); BCH, BCL = ABH, ABL end
			do local XE = bit32.bxor(S5H, S5L); local ME = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XE, 4), XE), 14), bit32.rshift(XE, 9)); local DL = S4L; local EL = DL + S0L + buffer.readf64(Buf, Base + 1400) + buffer.readf64(Buf, Base + 120) + bit32.bxor(bit32.band(bit32.bxor(S6L, S7L), S5L), S7L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S5H, 4), S5H), 14), bit32.rrotate(S5L, 9)), ME); local T1L = EL - DL; local T1H = bit32.bor(bit32.bor(bit32.bor(bit32.bor(S0H + buffer.readu32(Buf, Base + 1392), 0) + buffer.readu32(Buf, Base + 112), 0) + bit32.bxor(bit32.band(bit32.bxor(S6H, S7H), S5H), S7H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S5L, 4), S5L), 14), bit32.rrotate(S5H, 9)), ME), 0); S4H = bit32.bor(bit32.bor(S4H + T1H, 0) + bit32.bor(EL * Carry, 0), 0); S4L = bit32.bor(EL, 0); local XA = bit32.bxor(S1H, S1L); local MA = bit32.bxor(bit32.rshift(bit32.bxor(bit32.rshift(XA, 5), XA), 2), bit32.rshift(XA, 28)); local ABL = bit32.bxor(S1L, S2L); local AL = T1L + bit32.bxor(bit32.band(BCL, ABL), S2L) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S1L, 5), S1L), 2), bit32.rrotate(S1H, 28)), MA); local ABH = bit32.bxor(S1H, S2H); S0H = bit32.bor(bit32.bor(bit32.bor(T1H + bit32.bxor(bit32.band(BCH, ABH), S2H), 0) + bit32.bxor(bit32.bxor(bit32.rrotate(bit32.bxor(bit32.rrotate(S1H, 5), S1H), 2), bit32.rrotate(S1L, 28)), MA), 0) + bit32.bor(AL * Carry, 0), 0); S0L = bit32.bor(AL, 0); BCH, BCL = ABH, ABL end
			buffer.writeu32(Buf, 0, S0H); buffer.writeu32(Buf, 4, S0L)
			buffer.writeu32(Buf, 8, S1H); buffer.writeu32(Buf, 12, S1L)
			buffer.writeu32(Buf, 16, S2H); buffer.writeu32(Buf, 20, S2L)
			buffer.writeu32(Buf, 24, S3H); buffer.writeu32(Buf, 28, S3L)
			buffer.writeu32(Buf, 32, S4H); buffer.writeu32(Buf, 36, S4L)
			buffer.writeu32(Buf, 40, S5H); buffer.writeu32(Buf, 44, S5L)
			buffer.writeu32(Buf, 48, S6H); buffer.writeu32(Buf, 52, S6L)
			buffer.writeu32(Buf, 56, S7H); buffer.writeu32(Buf, 60, S7L)
		end
		do local SL = buffer.readu32(State, 4) + buffer.readu32(Buf, 4); buffer.writeu32(State, 0, bit32.bor(bit32.bor(buffer.readu32(State, 0) + buffer.readu32(Buf, 0), 0) + bit32.bor(SL * Carry, 0), 0)); buffer.writeu32(State, 4, SL) end
		do local SL = buffer.readu32(State, 12) + buffer.readu32(Buf, 12); buffer.writeu32(State, 8, bit32.bor(bit32.bor(buffer.readu32(State, 8) + buffer.readu32(Buf, 8), 0) + bit32.bor(SL * Carry, 0), 0)); buffer.writeu32(State, 12, SL) end
		do local SL = buffer.readu32(State, 20) + buffer.readu32(Buf, 20); buffer.writeu32(State, 16, bit32.bor(bit32.bor(buffer.readu32(State, 16) + buffer.readu32(Buf, 16), 0) + bit32.bor(SL * Carry, 0), 0)); buffer.writeu32(State, 20, SL) end
		do local SL = buffer.readu32(State, 28) + buffer.readu32(Buf, 28); buffer.writeu32(State, 24, bit32.bor(bit32.bor(buffer.readu32(State, 24) + buffer.readu32(Buf, 24), 0) + bit32.bor(SL * Carry, 0), 0)); buffer.writeu32(State, 28, SL) end
		do local SL = buffer.readu32(State, 36) + buffer.readu32(Buf, 36); buffer.writeu32(State, 32, bit32.bor(bit32.bor(buffer.readu32(State, 32) + buffer.readu32(Buf, 32), 0) + bit32.bor(SL * Carry, 0), 0)); buffer.writeu32(State, 36, SL) end
		do local SL = buffer.readu32(State, 44) + buffer.readu32(Buf, 44); buffer.writeu32(State, 40, bit32.bor(bit32.bor(buffer.readu32(State, 40) + buffer.readu32(Buf, 40), 0) + bit32.bor(SL * Carry, 0), 0)); buffer.writeu32(State, 44, SL) end
		do local SL = buffer.readu32(State, 52) + buffer.readu32(Buf, 52); buffer.writeu32(State, 48, bit32.bor(bit32.bor(buffer.readu32(State, 48) + buffer.readu32(Buf, 48), 0) + bit32.bor(SL * Carry, 0), 0)); buffer.writeu32(State, 52, SL) end
		do local SL = buffer.readu32(State, 60) + buffer.readu32(Buf, 60); buffer.writeu32(State, 56, bit32.bor(bit32.bor(buffer.readu32(State, 56) + buffer.readu32(Buf, 56), 0) + bit32.bor(SL * Carry, 0), 0)); buffer.writeu32(State, 60, SL) end
	end
end
-- stylua: ignore end

@native
local function Compress(Blocks: buffer, Offset: number, Length: number, State: buffer): ()
	CompressBlocks(Blocks, Offset, Length, State, CARRY)
end

-- stylua: ignore start
@native
local function Digest(Message: buffer, InitialState: buffer, OutputBytes: number, PrefixBytes: number?, Output: buffer?, ExplicitLength: number?): buffer
	local State: buffer = STATE
	buffer.writef64(State, 0, buffer.readf64(InitialState, 0)); buffer.writef64(State, 8, buffer.readf64(InitialState, 8))
	buffer.writef64(State, 16, buffer.readf64(InitialState, 16)); buffer.writef64(State, 24, buffer.readf64(InitialState, 24))
	buffer.writef64(State, 32, buffer.readf64(InitialState, 32)); buffer.writef64(State, 40, buffer.readf64(InitialState, 40))
	buffer.writef64(State, 48, buffer.readf64(InitialState, 48)); buffer.writef64(State, 56, buffer.readf64(InitialState, 56))

	local MessageLength: number = ExplicitLength or buffer.len(Message)
	local TailLength = MessageLength % 128
	local FullBytes = MessageLength - TailLength

	if FullBytes > 0 then
		CompressBlocks(Message, 0, FullBytes, State, CARRY)
	end

	local Tail: buffer = TAIL
	buffer.writef64(Tail, 0, 0); buffer.writef64(Tail, 8, 0); buffer.writef64(Tail, 16, 0); buffer.writef64(Tail, 24, 0)
	buffer.writef64(Tail, 32, 0); buffer.writef64(Tail, 40, 0); buffer.writef64(Tail, 48, 0); buffer.writef64(Tail, 56, 0)
	buffer.writef64(Tail, 64, 0); buffer.writef64(Tail, 72, 0); buffer.writef64(Tail, 80, 0); buffer.writef64(Tail, 88, 0)
	buffer.writef64(Tail, 96, 0); buffer.writef64(Tail, 104, 0); buffer.writef64(Tail, 112, 0); buffer.writef64(Tail, 120, 0)
	if TailLength >= 16 then
		for Index = 0, TailLength - 16, 16 do
			local From = FullBytes + Index
			buffer.writef64(Tail, Index, buffer.readf64(Message, From))
			buffer.writef64(Tail, Index + 8, buffer.readf64(Message, From + 8))
		end
		local Last = TailLength - 16
		local From = FullBytes + Last
		buffer.writef64(Tail, Last, buffer.readf64(Message, From))
		buffer.writef64(Tail, Last + 8, buffer.readf64(Message, From + 8))
	elseif TailLength >= 8 then
		buffer.writef64(Tail, 0, buffer.readf64(Message, FullBytes))
		buffer.writef64(Tail, TailLength - 8, buffer.readf64(Message, FullBytes + TailLength - 8))
	elseif TailLength > 0 then
		for Index = 0, TailLength - 1 do
			buffer.writeu8(Tail, Index, buffer.readu8(Message, FullBytes + Index))
		end
	end
	buffer.writeu8(Tail, TailLength, 0x80)

	local BitLength: number = (MessageLength + (PrefixBytes or 0)) * 8
	if TailLength >= 112 then
		CompressBlocks(Tail, 0, 128, State, CARRY)
		buffer.fill(Tail, 0, 0, 120)
	end
	buffer.writeu32(Tail, 120, bit32.byteswap(math.floor(BitLength * CARRY)))
	buffer.writeu32(Tail, 124, bit32.byteswap(BitLength))
	CompressBlocks(Tail, 0, 128, State, CARRY)

	local Result = Output or buffer.create(OutputBytes)
	if OutputBytes % 16 == 0 then
		for Offset = 0, OutputBytes - 16, 16 do
			buffer.writeu32(Result, Offset, bit32.byteswap(buffer.readu32(State, Offset)))
			buffer.writeu32(Result, Offset + 4, bit32.byteswap(buffer.readu32(State, Offset + 4)))
			buffer.writeu32(Result, Offset + 8, bit32.byteswap(buffer.readu32(State, Offset + 8)))
			buffer.writeu32(Result, Offset + 12, bit32.byteswap(buffer.readu32(State, Offset + 12)))
		end
	else
		for Offset = 0, OutputBytes - 4, 4 do
			buffer.writeu32(Result, Offset, bit32.byteswap(buffer.readu32(State, Offset)))
		end
	end

	return Result
end
-- stylua: ignore end

@native
local function SHA512(Message: buffer, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end

	local Result = Digest(Message, IV_512, 64)
	if AsHex then
		return ToHexBuffer(Result)
	end
	return Result
end

local function ClearCaches()
	buffer.fill(BUF, 0, 0, 1344)
	buffer.fill(STATE, 0, 0)
	buffer.fill(TAIL, 0, 0)
end

Caches.Register(ClearCaches, "SHA512")

local SPEC = {
	Hash = SHA512,
	BlockBytes = 128,
	OutputBytes = 64,
	State = { Digest = Digest, Compress = Compress, IV = IV_512, StateBytes = 64 },
}

local Exports = {
	Digest = SHA512,
	ClearCaches = ClearCaches,
	Digest_Internal = Digest,
	Compress_Internal = Compress,
	IV_384 = IV_384,
	IV_512 = IV_512,
}

local Module = Lazy.Attach(Exports, {
	HMAC = function()
		return require("../HMAC").For(SPEC)
	end,
	KeyedHMAC = function()
		return require("../HMAC").KeyedFor(SPEC)
	end,
	HKDF = function()
		return require("../HKDF").For(SPEC)
	end,
})

return Module
