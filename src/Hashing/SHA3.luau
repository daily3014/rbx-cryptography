--[=[
	Cryptography library: Keccak/SHA-3

	Sizes:
		SHA3-224 Digest: 28 bytes
		SHA3-256 Digest: 32 bytes
		SHA3-384 Digest: 48 bytes
		SHA3-512 Digest: 64 bytes
		SHAKE128 Digest: variable
		SHAKE256 Digest: variable

	Return type: buffer, hex characters when AsHex is true
	Example usage:
		local Message = buffer.fromstring("Hello World")

		local HashBuffer1 = SHA3.SHA3_256.Digest(Message)
		local HexBuffer1 = SHA3.SHA3_256.Digest(Message, true)
		local HexBuffer2 = SHA3.SHAKE128.Digest(Message, 32, true)
--]=]

--!strict
--!optimize 2

local Conversions = require("../Utilities/Conversions")
local Caches = require("../Caches")
local Lazy = require("../Lazy")
local ToHexBuffer = Conversions.ToHexBuffer

local SHA3 = {}

local WORK: buffer = buffer.create(624)
-- stylua: ignore start
buffer.writestring(WORK, 432, "\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x89\x00\x00\x00\x00\x00\x00\x00\x8B\x00\x00\x80\x00\x00\x00\x00\x80\x80\x00\x80\x01\x00\x00\x00\x8B\x00\x00\x00\x01\x00\x00\x00\x00\x80\x00\x00\x01\x00\x00\x00\x88\x80\x00\x80\x01\x00\x00\x00\x82\x00\x00\x80\x00\x00\x00\x00\x0B\x00\x00\x00\x00\x00\x00\x00\x0A\x00\x00\x00\x01\x00\x00\x00\x82\x80\x00\x00\x00\x00\x00\x00\x03\x80\x00\x00\x01\x00\x00\x00\x8B\x80\x00\x00\x01\x00\x00\x00\x0B\x00\x00\x80\x01\x00\x00\x00\x8A\x00\x00\x80\x01\x00\x00\x00\x81\x00\x00\x80\x00\x00\x00\x00\x81\x00\x00\x80\x00\x00\x00\x00\x08\x00\x00\x80\x00\x00\x00\x00\x83\x00\x00\x00\x00\x00\x00\x00\x03\x80\x00\x80\x01\x00\x00\x00\x88\x80\x00\x80\x00\x00\x00\x00\x88\x00\x00\x80\x01\x00\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x82\x80\x00\x80")
-- stylua: ignore end

local STATE: buffer = buffer.create(200)
local BRIDGE: buffer = buffer.create(136)
local HMAC_TAIL: buffer = buffer.create(144)

-- stylua: ignore start
@native
local function ZeroState(State: buffer): ()
	buffer.writeu32(State, 0, 0); buffer.writeu32(State, 4, 0xFFFFFFFF); buffer.writeu32(State, 8, 0xFFFFFFFF); buffer.writeu32(State, 12, 0); buffer.writef64(State, 16, 0); buffer.writef64(State, 24, 0); buffer.writeu32(State, 32, 0xFFFFFFFF); buffer.writeu32(State, 36, 0); buffer.writef64(State, 40, 0); buffer.writeu32(State, 48, 0xFFFFFFFF); buffer.writeu32(State, 52, 0); buffer.writef64(State, 56, 0); buffer.writeu32(State, 64, 0); buffer.writeu32(State, 68, 0xFFFFFFFF); buffer.writef64(State, 72, 0); buffer.writeu32(State, 80, 0xFFFFFFFF); buffer.writeu32(State, 84, 0); buffer.writef64(State, 88, 0); buffer.writeu32(State, 96, 0)
	buffer.writeu32(State, 100, 0); buffer.writeu32(State, 104, 0xFFFFFFFF); buffer.writeu32(State, 108, 0xFFFFFFFF); buffer.writeu32(State, 112, 0); buffer.writef64(State, 116, 0); buffer.writef64(State, 124, 0); buffer.writeu32(State, 132, 0xFFFFFFFF); buffer.writeu32(State, 136, 0); buffer.writef64(State, 140, 0); buffer.writeu32(State, 148, 0xFFFFFFFF); buffer.writeu32(State, 152, 0); buffer.writef64(State, 156, 0); buffer.writeu32(State, 164, 0); buffer.writeu32(State, 168, 0xFFFFFFFF); buffer.writef64(State, 172, 0); buffer.writeu32(State, 180, 0xFFFFFFFF); buffer.writeu32(State, 184, 0); buffer.writef64(State, 188, 0); buffer.writeu32(State, 196, 0)
end

@native
local function CopyState(Target: buffer, Source: buffer): ()
	buffer.writef64(Target, 0, buffer.readf64(Source, 0)); buffer.writef64(Target, 8, buffer.readf64(Source, 8)); buffer.writef64(Target, 16, buffer.readf64(Source, 16)); buffer.writef64(Target, 24, buffer.readf64(Source, 24)); buffer.writef64(Target, 32, buffer.readf64(Source, 32)); buffer.writef64(Target, 40, buffer.readf64(Source, 40)); buffer.writef64(Target, 48, buffer.readf64(Source, 48)); buffer.writef64(Target, 56, buffer.readf64(Source, 56)); buffer.writef64(Target, 64, buffer.readf64(Source, 64)); buffer.writef64(Target, 72, buffer.readf64(Source, 72))
	buffer.writef64(Target, 80, buffer.readf64(Source, 80)); buffer.writef64(Target, 88, buffer.readf64(Source, 88)); buffer.writef64(Target, 96, buffer.readf64(Source, 96)); buffer.writef64(Target, 104, buffer.readf64(Source, 104)); buffer.writef64(Target, 112, buffer.readf64(Source, 112)); buffer.writef64(Target, 120, buffer.readf64(Source, 120)); buffer.writef64(Target, 128, buffer.readf64(Source, 128)); buffer.writef64(Target, 136, buffer.readf64(Source, 136)); buffer.writef64(Target, 144, buffer.readf64(Source, 144)); buffer.writef64(Target, 152, buffer.readf64(Source, 152))
	buffer.writef64(Target, 160, buffer.readf64(Source, 160)); buffer.writef64(Target, 168, buffer.readf64(Source, 168)); buffer.writef64(Target, 176, buffer.readf64(Source, 176)); buffer.writef64(Target, 184, buffer.readf64(Source, 184)); buffer.writef64(Target, 192, buffer.readf64(Source, 192))
end

@native
local function Permute(State: buffer): ()
	local Work: buffer = WORK
	for RoundIndex = 240, 416, 16 do
		do
			local CA0 = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(State, 0), buffer.readu32(State, 20)), buffer.readu32(State, 40)), buffer.readu32(State, 60)), buffer.readu32(State, 80)); local CA1 = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(State, 4), buffer.readu32(State, 24)), buffer.readu32(State, 44)), buffer.readu32(State, 64)), buffer.readu32(State, 84)); local CA2 = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(State, 8), buffer.readu32(State, 28)), buffer.readu32(State, 48)), buffer.readu32(State, 68)), buffer.readu32(State, 88)); local CA3 = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(State, 12), buffer.readu32(State, 32)), buffer.readu32(State, 52)), buffer.readu32(State, 72)), buffer.readu32(State, 92)); local CA4 = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(State, 16), buffer.readu32(State, 36)), buffer.readu32(State, 56)), buffer.readu32(State, 76)), buffer.readu32(State, 96))
			do local CB = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(State, 100), buffer.readu32(State, 120)), buffer.readu32(State, 140)), buffer.readu32(State, 160)), buffer.readu32(State, 180)); buffer.writeu32(Work, 16, bit32.bxor(bit32.lrotate(CB, 1), CA3)); buffer.writeu32(Work, 24, bit32.bxor(CB, CA2)) end; do local CB = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(State, 104), buffer.readu32(State, 124)), buffer.readu32(State, 144)), buffer.readu32(State, 164)), buffer.readu32(State, 184)); buffer.writeu32(Work, 0, bit32.bxor(bit32.lrotate(CB, 1), CA4)); buffer.writeu32(Work, 28, bit32.bxor(CB, CA3)) end; do local CB = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(State, 108), buffer.readu32(State, 128)), buffer.readu32(State, 148)), buffer.readu32(State, 168)), buffer.readu32(State, 188)); buffer.writeu32(Work, 4, bit32.bxor(bit32.lrotate(CB, 1), CA0)); buffer.writeu32(Work, 32, bit32.bxor(CB, CA4)) end; do local CB = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(State, 112), buffer.readu32(State, 132)), buffer.readu32(State, 152)), buffer.readu32(State, 172)), buffer.readu32(State, 192)); buffer.writeu32(Work, 8, bit32.bxor(bit32.lrotate(CB, 1), CA1)); buffer.writeu32(Work, 36, bit32.bxor(CB, CA0)) end; do local CB = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(State, 116), buffer.readu32(State, 136)), buffer.readu32(State, 156)), buffer.readu32(State, 176)), buffer.readu32(State, 196)); buffer.writeu32(Work, 12, bit32.bxor(bit32.lrotate(CB, 1), CA2)); buffer.writeu32(Work, 20, bit32.bxor(CB, CA1)) end
			buffer.writeu8(Work, RoundIndex, 0)
			local RCA = buffer.readu32(Work, RoundIndex + 192); do local P0 = bit32.bxor(buffer.readu32(State, 0), buffer.readu32(Work, 0)); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 24), buffer.readu32(Work, 4)), 22); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 148), buffer.readu32(Work, 28)), 22); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 172), buffer.readu32(Work, 32)), 11); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 96), buffer.readu32(Work, 16)), 7); buffer.writeu32(Work, 40, bit32.bxor(bit32.bor(P1, P2), P0, RCA)); buffer.writeu32(Work, 44, bit32.bxor(bit32.bor(bit32.bnot(P2), P3), P1)); buffer.writeu32(Work, 48, bit32.bxor(bit32.band(P3, P4), P2)); buffer.writeu32(Work, 52, bit32.bxor(bit32.bor(P4, P0), P3)); buffer.writeu32(Work, 56, bit32.bxor(bit32.band(P0, P1), P4)) end
			local RCB = buffer.readu32(Work, RoundIndex + 196); do local P0 = bit32.bxor(buffer.readu32(State, 100), buffer.readu32(Work, 20)); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 124), buffer.readu32(Work, 24)), 22); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 48), buffer.readu32(Work, 8)), 21); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 72), buffer.readu32(Work, 12)), 10); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 196), buffer.readu32(Work, 36)), 7); buffer.writeu32(Work, 140, bit32.bxor(bit32.bor(P1, P2), P0, RCB)); buffer.writeu32(Work, 144, bit32.bxor(bit32.bor(bit32.bnot(P2), P3), P1)); buffer.writeu32(Work, 148, bit32.bxor(bit32.band(P3, P4), P2)); buffer.writeu32(Work, 152, bit32.bxor(bit32.bor(P4, P0), P3)); buffer.writeu32(Work, 156, bit32.bxor(bit32.band(P0, P1), P4)) end
			buffer.writeu8(Work, RoundIndex, 0); do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 12), buffer.readu32(Work, 12)), 14); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 36), buffer.readu32(Work, 16)), 10); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 140), buffer.readu32(Work, 20)), 2); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 164), buffer.readu32(Work, 24)), 23); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 188), buffer.readu32(Work, 28)), 31); buffer.writeu32(Work, 60, bit32.bxor(bit32.bor(P1, P2), P0)); buffer.writeu32(Work, 64, bit32.bxor(bit32.band(P2, P3), P1)); buffer.writeu32(Work, 68, bit32.bxor(bit32.bor(bit32.bnot(P4), P3), P2)); buffer.writeu32(Work, 72, bit32.bxor(bit32.bor(P4, P0), P3)); buffer.writeu32(Work, 76, bit32.bxor(bit32.band(P0, P1), P4)) end; do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 112), buffer.readu32(Work, 32)), 14); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 136), buffer.readu32(Work, 36)), 10); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 40), buffer.readu32(Work, 0)), 1); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 64), buffer.readu32(Work, 4)), 22); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 88), buffer.readu32(Work, 8)), 30); buffer.writeu32(Work, 160, bit32.bxor(bit32.bor(P1, P2), P0)); buffer.writeu32(Work, 164, bit32.bxor(bit32.band(P2, P3), P1)); buffer.writeu32(Work, 168, bit32.bxor(bit32.bor(bit32.bnot(P4), P3), P2)); buffer.writeu32(Work, 172, bit32.bxor(bit32.bor(P4, P0), P3)); buffer.writeu32(Work, 176, bit32.bxor(bit32.band(P0, P1), P4)) end
			buffer.writeu8(Work, RoundIndex, 0); do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 104), buffer.readu32(Work, 24)), 1); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 28), buffer.readu32(Work, 8)), 3); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 152), buffer.readu32(Work, 32)), 13); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 76), buffer.readu32(Work, 16)), 4); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 80), buffer.readu32(Work, 0)), 9); buffer.writeu32(Work, 80, bit32.bxor(bit32.bor(P1, P2), P0)); buffer.writeu32(Work, 84, bit32.bxor(bit32.band(P2, P3), P1)); P3 = bit32.bnot(P3); buffer.writeu32(Work, 88, bit32.bxor(bit32.band(P3, P4), P2)); buffer.writeu32(Work, 92, bit32.bxor(bit32.bor(P4, P0), P3)); buffer.writeu32(Work, 96, bit32.bxor(bit32.band(P0, P1), P4)) end; do local P0 = bit32.bxor(buffer.readu32(State, 4), buffer.readu32(Work, 4)); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 128), buffer.readu32(Work, 28)), 3); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 52), buffer.readu32(Work, 12)), 12); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 176), buffer.readu32(Work, 36)), 4); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 180), buffer.readu32(Work, 20)), 9); buffer.writeu32(Work, 180, bit32.bxor(bit32.bor(P1, P2), P0)); buffer.writeu32(Work, 184, bit32.bxor(bit32.band(P2, P3), P1)); P3 = bit32.bnot(P3); buffer.writeu32(Work, 188, bit32.bxor(bit32.band(P3, P4), P2)); buffer.writeu32(Work, 192, bit32.bxor(bit32.bor(P4, P0), P3)); buffer.writeu32(Work, 196, bit32.bxor(bit32.band(P0, P1), P4)) end
			buffer.writeu8(Work, RoundIndex, 0); do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 116), buffer.readu32(Work, 36)), 14); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 20), buffer.readu32(Work, 0)), 18); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 44), buffer.readu32(Work, 4)), 5); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 168), buffer.readu32(Work, 28)), 8); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 92), buffer.readu32(Work, 12)), 28); buffer.writeu32(Work, 100, bit32.bxor(bit32.band(P1, P2), P0)); buffer.writeu32(Work, 104, bit32.bxor(bit32.bor(P2, P3), P1)); P3 = bit32.bnot(P3); buffer.writeu32(Work, 108, bit32.bxor(bit32.bor(P3, P4), P2)); buffer.writeu32(Work, 112, bit32.bxor(bit32.band(P4, P0), P3)); buffer.writeu32(Work, 116, bit32.bxor(bit32.bor(P0, P1), P4)) end; do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 16), buffer.readu32(Work, 16)), 13); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 120), buffer.readu32(Work, 20)), 18); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 144), buffer.readu32(Work, 24)), 5); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 68), buffer.readu32(Work, 8)), 7); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 192), buffer.readu32(Work, 32)), 28); buffer.writeu32(Work, 200, bit32.bxor(bit32.band(P1, P2), P0)); buffer.writeu32(Work, 204, bit32.bxor(bit32.bor(P2, P3), P1)); P3 = bit32.bnot(P3); buffer.writeu32(Work, 208, bit32.bxor(bit32.bor(P3, P4), P2)); buffer.writeu32(Work, 212, bit32.bxor(bit32.band(P4, P0), P3)); buffer.writeu32(Work, 216, bit32.bxor(bit32.bor(P0, P1), P4)) end
			buffer.writeu8(Work, RoundIndex, 0); do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 8), buffer.readu32(Work, 8)), 31); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 132), buffer.readu32(Work, 32)), 28); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 156), buffer.readu32(Work, 36)), 20); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 160), buffer.readu32(Work, 20)), 21); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 84), buffer.readu32(Work, 4)), 1); buffer.writeu32(Work, 136, bit32.bxor(bit32.band(P0, P1), P4)); P1 = bit32.bnot(P1); buffer.writeu32(Work, 120, bit32.bxor(bit32.band(P1, P2), P0)); buffer.writeu32(Work, 124, bit32.bxor(bit32.bor(P2, P3), P1)); buffer.writeu32(Work, 128, bit32.bxor(bit32.band(P3, P4), P2)); buffer.writeu32(Work, 132, bit32.bxor(bit32.bor(P4, P0), P3)) end; do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 108), buffer.readu32(Work, 28)), 31); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 32), buffer.readu32(Work, 12)), 27); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 56), buffer.readu32(Work, 16)), 19); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 60), buffer.readu32(Work, 0)), 20); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(State, 184), buffer.readu32(Work, 24)), 1); buffer.writeu32(Work, 236, bit32.bxor(bit32.band(P0, P1), P4)); P1 = bit32.bnot(P1); buffer.writeu32(Work, 220, bit32.bxor(bit32.band(P1, P2), P0)); buffer.writeu32(Work, 224, bit32.bxor(bit32.bor(P2, P3), P1)); buffer.writeu32(Work, 228, bit32.bxor(bit32.band(P3, P4), P2)); buffer.writeu32(Work, 232, bit32.bxor(bit32.bor(P4, P0), P3)) end
		end
		buffer.writeu8(Work, RoundIndex, 0)
		do
			local CA0 = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(Work, 40), buffer.readu32(Work, 60)), buffer.readu32(Work, 80)), buffer.readu32(Work, 100)), buffer.readu32(Work, 120)); local CA1 = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(Work, 44), buffer.readu32(Work, 64)), buffer.readu32(Work, 84)), buffer.readu32(Work, 104)), buffer.readu32(Work, 124)); local CA2 = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(Work, 48), buffer.readu32(Work, 68)), buffer.readu32(Work, 88)), buffer.readu32(Work, 108)), buffer.readu32(Work, 128)); local CA3 = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(Work, 52), buffer.readu32(Work, 72)), buffer.readu32(Work, 92)), buffer.readu32(Work, 112)), buffer.readu32(Work, 132)); local CA4 = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(Work, 56), buffer.readu32(Work, 76)), buffer.readu32(Work, 96)), buffer.readu32(Work, 116)), buffer.readu32(Work, 136))
			do local CB = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(Work, 140), buffer.readu32(Work, 160)), buffer.readu32(Work, 180)), buffer.readu32(Work, 200)), buffer.readu32(Work, 220)); buffer.writeu32(Work, 16, bit32.bxor(bit32.lrotate(CB, 1), CA3)); buffer.writeu32(Work, 24, bit32.bxor(CB, CA2)) end; do local CB = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(Work, 144), buffer.readu32(Work, 164)), buffer.readu32(Work, 184)), buffer.readu32(Work, 204)), buffer.readu32(Work, 224)); buffer.writeu32(Work, 0, bit32.bxor(bit32.lrotate(CB, 1), CA4)); buffer.writeu32(Work, 28, bit32.bxor(CB, CA3)) end; do local CB = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(Work, 148), buffer.readu32(Work, 168)), buffer.readu32(Work, 188)), buffer.readu32(Work, 208)), buffer.readu32(Work, 228)); buffer.writeu32(Work, 4, bit32.bxor(bit32.lrotate(CB, 1), CA0)); buffer.writeu32(Work, 32, bit32.bxor(CB, CA4)) end; do local CB = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(Work, 152), buffer.readu32(Work, 172)), buffer.readu32(Work, 192)), buffer.readu32(Work, 212)), buffer.readu32(Work, 232)); buffer.writeu32(Work, 8, bit32.bxor(bit32.lrotate(CB, 1), CA1)); buffer.writeu32(Work, 36, bit32.bxor(CB, CA0)) end; do local CB = bit32.bxor(bit32.bxor(bit32.bxor(bit32.bxor(buffer.readu32(Work, 156), buffer.readu32(Work, 176)), buffer.readu32(Work, 196)), buffer.readu32(Work, 216)), buffer.readu32(Work, 236)); buffer.writeu32(Work, 12, bit32.bxor(bit32.lrotate(CB, 1), CA2)); buffer.writeu32(Work, 20, bit32.bxor(CB, CA1)) end
			buffer.writeu8(Work, RoundIndex, 0)
			local RCA = buffer.readu32(Work, RoundIndex + 200); do local P0 = bit32.bxor(buffer.readu32(Work, 40), buffer.readu32(Work, 0)); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 64), buffer.readu32(Work, 4)), 22); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 188), buffer.readu32(Work, 28)), 22); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 212), buffer.readu32(Work, 32)), 11); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 136), buffer.readu32(Work, 16)), 7); buffer.writeu32(State, 0, bit32.bxor(bit32.bor(P1, P2), P0, RCA)); buffer.writeu32(State, 4, bit32.bxor(bit32.bor(bit32.bnot(P2), P3), P1)); buffer.writeu32(State, 8, bit32.bxor(bit32.band(P3, P4), P2)); buffer.writeu32(State, 12, bit32.bxor(bit32.bor(P4, P0), P3)); buffer.writeu32(State, 16, bit32.bxor(bit32.band(P0, P1), P4)) end
			local RCB = buffer.readu32(Work, RoundIndex + 204); do local P0 = bit32.bxor(buffer.readu32(Work, 140), buffer.readu32(Work, 20)); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 164), buffer.readu32(Work, 24)), 22); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 88), buffer.readu32(Work, 8)), 21); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 112), buffer.readu32(Work, 12)), 10); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 236), buffer.readu32(Work, 36)), 7); buffer.writeu32(State, 100, bit32.bxor(bit32.bor(P1, P2), P0, RCB)); buffer.writeu32(State, 104, bit32.bxor(bit32.bor(bit32.bnot(P2), P3), P1)); buffer.writeu32(State, 108, bit32.bxor(bit32.band(P3, P4), P2)); buffer.writeu32(State, 112, bit32.bxor(bit32.bor(P4, P0), P3)); buffer.writeu32(State, 116, bit32.bxor(bit32.band(P0, P1), P4)) end
			buffer.writeu8(Work, RoundIndex, 0); do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 52), buffer.readu32(Work, 12)), 14); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 76), buffer.readu32(Work, 16)), 10); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 180), buffer.readu32(Work, 20)), 2); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 204), buffer.readu32(Work, 24)), 23); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 228), buffer.readu32(Work, 28)), 31); buffer.writeu32(State, 20, bit32.bxor(bit32.bor(P1, P2), P0)); buffer.writeu32(State, 24, bit32.bxor(bit32.band(P2, P3), P1)); buffer.writeu32(State, 28, bit32.bxor(bit32.bor(bit32.bnot(P4), P3), P2)); buffer.writeu32(State, 32, bit32.bxor(bit32.bor(P4, P0), P3)); buffer.writeu32(State, 36, bit32.bxor(bit32.band(P0, P1), P4)) end; do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 152), buffer.readu32(Work, 32)), 14); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 176), buffer.readu32(Work, 36)), 10); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 80), buffer.readu32(Work, 0)), 1); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 104), buffer.readu32(Work, 4)), 22); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 128), buffer.readu32(Work, 8)), 30); buffer.writeu32(State, 120, bit32.bxor(bit32.bor(P1, P2), P0)); buffer.writeu32(State, 124, bit32.bxor(bit32.band(P2, P3), P1)); buffer.writeu32(State, 128, bit32.bxor(bit32.bor(bit32.bnot(P4), P3), P2)); buffer.writeu32(State, 132, bit32.bxor(bit32.bor(P4, P0), P3)); buffer.writeu32(State, 136, bit32.bxor(bit32.band(P0, P1), P4)) end
			buffer.writeu8(Work, RoundIndex, 0); do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 144), buffer.readu32(Work, 24)), 1); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 68), buffer.readu32(Work, 8)), 3); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 192), buffer.readu32(Work, 32)), 13); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 116), buffer.readu32(Work, 16)), 4); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 120), buffer.readu32(Work, 0)), 9); buffer.writeu32(State, 40, bit32.bxor(bit32.bor(P1, P2), P0)); buffer.writeu32(State, 44, bit32.bxor(bit32.band(P2, P3), P1)); P3 = bit32.bnot(P3); buffer.writeu32(State, 48, bit32.bxor(bit32.band(P3, P4), P2)); buffer.writeu32(State, 52, bit32.bxor(bit32.bor(P4, P0), P3)); buffer.writeu32(State, 56, bit32.bxor(bit32.band(P0, P1), P4)) end; do local P0 = bit32.bxor(buffer.readu32(Work, 44), buffer.readu32(Work, 4)); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 168), buffer.readu32(Work, 28)), 3); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 92), buffer.readu32(Work, 12)), 12); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 216), buffer.readu32(Work, 36)), 4); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 220), buffer.readu32(Work, 20)), 9); buffer.writeu32(State, 140, bit32.bxor(bit32.bor(P1, P2), P0)); buffer.writeu32(State, 144, bit32.bxor(bit32.band(P2, P3), P1)); P3 = bit32.bnot(P3); buffer.writeu32(State, 148, bit32.bxor(bit32.band(P3, P4), P2)); buffer.writeu32(State, 152, bit32.bxor(bit32.bor(P4, P0), P3)); buffer.writeu32(State, 156, bit32.bxor(bit32.band(P0, P1), P4)) end
			buffer.writeu8(Work, RoundIndex, 0); do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 156), buffer.readu32(Work, 36)), 14); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 60), buffer.readu32(Work, 0)), 18); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 84), buffer.readu32(Work, 4)), 5); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 208), buffer.readu32(Work, 28)), 8); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 132), buffer.readu32(Work, 12)), 28); buffer.writeu32(State, 60, bit32.bxor(bit32.band(P1, P2), P0)); buffer.writeu32(State, 64, bit32.bxor(bit32.bor(P2, P3), P1)); P3 = bit32.bnot(P3); buffer.writeu32(State, 68, bit32.bxor(bit32.bor(P3, P4), P2)); buffer.writeu32(State, 72, bit32.bxor(bit32.band(P4, P0), P3)); buffer.writeu32(State, 76, bit32.bxor(bit32.bor(P0, P1), P4)) end; do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 56), buffer.readu32(Work, 16)), 13); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 160), buffer.readu32(Work, 20)), 18); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 184), buffer.readu32(Work, 24)), 5); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 108), buffer.readu32(Work, 8)), 7); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 232), buffer.readu32(Work, 32)), 28); buffer.writeu32(State, 160, bit32.bxor(bit32.band(P1, P2), P0)); buffer.writeu32(State, 164, bit32.bxor(bit32.bor(P2, P3), P1)); P3 = bit32.bnot(P3); buffer.writeu32(State, 168, bit32.bxor(bit32.bor(P3, P4), P2)); buffer.writeu32(State, 172, bit32.bxor(bit32.band(P4, P0), P3)); buffer.writeu32(State, 176, bit32.bxor(bit32.bor(P0, P1), P4)) end
			buffer.writeu8(Work, RoundIndex, 0); do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 48), buffer.readu32(Work, 8)), 31); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 172), buffer.readu32(Work, 32)), 28); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 196), buffer.readu32(Work, 36)), 20); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 200), buffer.readu32(Work, 20)), 21); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 124), buffer.readu32(Work, 4)), 1); buffer.writeu32(State, 96, bit32.bxor(bit32.band(P0, P1), P4)); P1 = bit32.bnot(P1); buffer.writeu32(State, 80, bit32.bxor(bit32.band(P1, P2), P0)); buffer.writeu32(State, 84, bit32.bxor(bit32.bor(P2, P3), P1)); buffer.writeu32(State, 88, bit32.bxor(bit32.band(P3, P4), P2)); buffer.writeu32(State, 92, bit32.bxor(bit32.bor(P4, P0), P3)) end; do local P0 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 148), buffer.readu32(Work, 28)), 31); local P1 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 72), buffer.readu32(Work, 12)), 27); local P2 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 96), buffer.readu32(Work, 16)), 19); local P3 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 100), buffer.readu32(Work, 0)), 20); local P4 = bit32.lrotate(bit32.bxor(buffer.readu32(Work, 224), buffer.readu32(Work, 24)), 1); buffer.writeu32(State, 196, bit32.bxor(bit32.band(P0, P1), P4)); P1 = bit32.bnot(P1); buffer.writeu32(State, 180, bit32.bxor(bit32.band(P1, P2), P0)); buffer.writeu32(State, 184, bit32.bxor(bit32.bor(P2, P3), P1)); buffer.writeu32(State, 188, bit32.bxor(bit32.band(P3, P4), P2)); buffer.writeu32(State, 192, bit32.bxor(bit32.bor(P4, P0), P3)) end
		end
	end
end

@native
local function Keccak(State: buffer, Input: buffer, Offset: number, Size: number, BlockSizeInBytes: number, Fresh: boolean?): ()
	if Fresh then
		ZeroState(State)
	end
	if Size <= 0 then
		return
	end
	for Position = Offset, Offset + Size - 1, BlockSizeInBytes do
		do local Lo, Hi = buffer.readu32(Input, Position), buffer.readu32(Input, Position + 4); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 0, bit32.bxor(buffer.readu32(State, 0), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 100, bit32.bxor(buffer.readu32(State, 100), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 8), buffer.readu32(Input, Position + 12); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 4, bit32.bxor(buffer.readu32(State, 4), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 104, bit32.bxor(buffer.readu32(State, 104), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 16), buffer.readu32(Input, Position + 20); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 8, bit32.bxor(buffer.readu32(State, 8), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 108, bit32.bxor(buffer.readu32(State, 108), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 24), buffer.readu32(Input, Position + 28); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 12, bit32.bxor(buffer.readu32(State, 12), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 112, bit32.bxor(buffer.readu32(State, 112), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 32), buffer.readu32(Input, Position + 36); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 16, bit32.bxor(buffer.readu32(State, 16), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 116, bit32.bxor(buffer.readu32(State, 116), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 40), buffer.readu32(Input, Position + 44); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 20, bit32.bxor(buffer.readu32(State, 20), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 120, bit32.bxor(buffer.readu32(State, 120), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 48), buffer.readu32(Input, Position + 52); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 24, bit32.bxor(buffer.readu32(State, 24), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 124, bit32.bxor(buffer.readu32(State, 124), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 56), buffer.readu32(Input, Position + 60); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 28, bit32.bxor(buffer.readu32(State, 28), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 128, bit32.bxor(buffer.readu32(State, 128), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end
		do local Lo, Hi = buffer.readu32(Input, Position + 64), buffer.readu32(Input, Position + 68); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 32, bit32.bxor(buffer.readu32(State, 32), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 132, bit32.bxor(buffer.readu32(State, 132), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end
		if BlockSizeInBytes >= 104 then
			do local Lo, Hi = buffer.readu32(Input, Position + 72), buffer.readu32(Input, Position + 76); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 36, bit32.bxor(buffer.readu32(State, 36), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 136, bit32.bxor(buffer.readu32(State, 136), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 80), buffer.readu32(Input, Position + 84); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 40, bit32.bxor(buffer.readu32(State, 40), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 140, bit32.bxor(buffer.readu32(State, 140), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 88), buffer.readu32(Input, Position + 92); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 44, bit32.bxor(buffer.readu32(State, 44), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 144, bit32.bxor(buffer.readu32(State, 144), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 96), buffer.readu32(Input, Position + 100); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 48, bit32.bxor(buffer.readu32(State, 48), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 148, bit32.bxor(buffer.readu32(State, 148), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end
			if BlockSizeInBytes >= 136 then
				do local Lo, Hi = buffer.readu32(Input, Position + 104), buffer.readu32(Input, Position + 108); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 52, bit32.bxor(buffer.readu32(State, 52), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 152, bit32.bxor(buffer.readu32(State, 152), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 112), buffer.readu32(Input, Position + 116); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 56, bit32.bxor(buffer.readu32(State, 56), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 156, bit32.bxor(buffer.readu32(State, 156), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 120), buffer.readu32(Input, Position + 124); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 60, bit32.bxor(buffer.readu32(State, 60), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 160, bit32.bxor(buffer.readu32(State, 160), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 128), buffer.readu32(Input, Position + 132); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 64, bit32.bxor(buffer.readu32(State, 64), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 164, bit32.bxor(buffer.readu32(State, 164), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end
				if BlockSizeInBytes >= 144 then
					do local Lo, Hi = buffer.readu32(Input, Position + 136), buffer.readu32(Input, Position + 140); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 68, bit32.bxor(buffer.readu32(State, 68), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 168, bit32.bxor(buffer.readu32(State, 168), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end
					if BlockSizeInBytes >= 168 then
						do local Lo, Hi = buffer.readu32(Input, Position + 144), buffer.readu32(Input, Position + 148); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 72, bit32.bxor(buffer.readu32(State, 72), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 172, bit32.bxor(buffer.readu32(State, 172), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 152), buffer.readu32(Input, Position + 156); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 76, bit32.bxor(buffer.readu32(State, 76), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 176, bit32.bxor(buffer.readu32(State, 176), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Input, Position + 160), buffer.readu32(Input, Position + 164); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, 80, bit32.bxor(buffer.readu32(State, 80), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, 180, bit32.bxor(buffer.readu32(State, 180), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end
					end
				end
			end
		end
		Permute(State)
	end
end

@native
local function ExtractTail(State: buffer, Output: buffer, OutputOffset: number, StartLane: number, FullLanes: number, ByteCount: number): ()
	local Lane = StartLane; local OutPos = OutputOffset + Lane * 8; local EndLane = FullLanes; local Remaining = ByteCount - FullLanes * 8
	if Remaining > 0 then
		EndLane += 1
	end
	while Lane < EndLane do
		local Off = Lane * 4; local Mask = bit32.arshift(bit32.lshift(bit32.rshift(0x121106, Lane), 31), 31); local A = bit32.bxor(buffer.readu32(State, Off), Mask); local B = bit32.bxor(buffer.readu32(State, Off + 100), Mask); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local T: number
		T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); local IsFull = Lane < FullLanes
		if IsFull or Remaining >= 4 then
			buffer.writeu32(Output, OutPos, Lo)
			if IsFull or Remaining > 4 then
				local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1))
				if IsFull then
					buffer.writeu32(Output, OutPos + 4, Hi)
				else
					for Index = 0, Remaining - 5 do
						buffer.writeu8(Output, OutPos + 4 + Index, bit32.rshift(Hi, Index * 8))
					end
				end
			end
		else
			for Index = 0, Remaining - 1 do
				buffer.writeu8(Output, OutPos + Index, bit32.rshift(Lo, Index * 8))
			end
		end
		OutPos += 8; Lane += 1
	end
end

@native
local function Extract(State: buffer, Output: buffer, OutputOffset: number, ByteCount: number): ()
	local FullLanes = bit32.rshift(ByteCount, 3); local DoneLanes = 0
	if FullLanes >= 4 then
		do local A, B = buffer.readu32(State, 0), buffer.readu32(State, 100); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset, Lo); buffer.writeu32(Output, OutputOffset + 4, Hi) end; do local A, B = bit32.bnot(buffer.readu32(State, 4)), bit32.bnot(buffer.readu32(State, 104)); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 8, Lo); buffer.writeu32(Output, OutputOffset + 12, Hi) end; do local A, B = bit32.bnot(buffer.readu32(State, 8)), bit32.bnot(buffer.readu32(State, 108)); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 16, Lo); buffer.writeu32(Output, OutputOffset + 20, Hi) end; do local A, B = buffer.readu32(State, 12), buffer.readu32(State, 112); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 24, Lo); buffer.writeu32(Output, OutputOffset + 28, Hi) end
		if ByteCount == 32 then
			return
		end
		DoneLanes = 4
		if FullLanes >= 8 then
			do local A, B = buffer.readu32(State, 16), buffer.readu32(State, 116); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 32, Lo); buffer.writeu32(Output, OutputOffset + 36, Hi) end; do local A, B = buffer.readu32(State, 20), buffer.readu32(State, 120); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 40, Lo); buffer.writeu32(Output, OutputOffset + 44, Hi) end; do local A, B = buffer.readu32(State, 24), buffer.readu32(State, 124); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 48, Lo); buffer.writeu32(Output, OutputOffset + 52, Hi) end; do local A, B = buffer.readu32(State, 28), buffer.readu32(State, 128); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 56, Lo); buffer.writeu32(Output, OutputOffset + 60, Hi) end
			if ByteCount == 64 then
				return
			end
			DoneLanes = 8
			if FullLanes >= 16 then
				do local A, B = bit32.bnot(buffer.readu32(State, 32)), bit32.bnot(buffer.readu32(State, 132)); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 64, Lo); buffer.writeu32(Output, OutputOffset + 68, Hi) end; do local A, B = buffer.readu32(State, 36), buffer.readu32(State, 136); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 72, Lo); buffer.writeu32(Output, OutputOffset + 76, Hi) end; do local A, B = buffer.readu32(State, 40), buffer.readu32(State, 140); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 80, Lo); buffer.writeu32(Output, OutputOffset + 84, Hi) end; do local A, B = buffer.readu32(State, 44), buffer.readu32(State, 144); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 88, Lo); buffer.writeu32(Output, OutputOffset + 92, Hi) end; do local A, B = bit32.bnot(buffer.readu32(State, 48)), bit32.bnot(buffer.readu32(State, 148)); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 96, Lo); buffer.writeu32(Output, OutputOffset + 100, Hi) end; do local A, B = buffer.readu32(State, 52), buffer.readu32(State, 152); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 104, Lo); buffer.writeu32(Output, OutputOffset + 108, Hi) end; do local A, B = buffer.readu32(State, 56), buffer.readu32(State, 156); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 112, Lo); buffer.writeu32(Output, OutputOffset + 116, Hi) end; do local A, B = buffer.readu32(State, 60), buffer.readu32(State, 160); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 120, Lo); buffer.writeu32(Output, OutputOffset + 124, Hi) end
				if ByteCount == 128 then
					return
				end
				DoneLanes = 16
				if FullLanes >= 17 then
					do local A, B = buffer.readu32(State, 64), buffer.readu32(State, 164); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 128, Lo); buffer.writeu32(Output, OutputOffset + 132, Hi) end
					if ByteCount == 136 then
						return
					end
					DoneLanes = 17
					if FullLanes >= 21 then
						do local A, B = bit32.bnot(buffer.readu32(State, 68)), bit32.bnot(buffer.readu32(State, 168)); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 136, Lo); buffer.writeu32(Output, OutputOffset + 140, Hi) end; do local A, B = buffer.readu32(State, 72), buffer.readu32(State, 172); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 144, Lo); buffer.writeu32(Output, OutputOffset + 148, Hi) end; do local A, B = buffer.readu32(State, 76), buffer.readu32(State, 176); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 152, Lo); buffer.writeu32(Output, OutputOffset + 156, Hi) end; do local A, B = bit32.bnot(buffer.readu32(State, 80)), bit32.bnot(buffer.readu32(State, 180)); local Lo = bit32.bor(bit32.band(A, 0xFFFF), bit32.lshift(B, 16)); local Hi = bit32.bor(bit32.rshift(A, 16), bit32.band(B, 0xFFFF0000)); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); buffer.writeu32(Output, OutputOffset + 160, Lo); buffer.writeu32(Output, OutputOffset + 164, Hi) end
						if ByteCount == 168 then
							return
						end
						DoneLanes = 21
					end
				end
			end
		end
	end
	ExtractTail(State, Output, OutputOffset, DoneLanes, FullLanes, ByteCount)
end

@native
local function ProcessSpongeInto(Message: buffer, MessageOffset: number, MessageLength: number, RateBytes: number, Output: buffer, OutputOffset: number, OutputBytes: number, DomainSeparator: number): ()
	local State: buffer = STATE
	local TailLength: number; local FullBytes: number
	if MessageLength < RateBytes then
		TailLength = MessageLength; FullBytes = 0
		buffer.writeu32(State, 0, 0); buffer.writeu32(State, 4, 0xFFFFFFFF); buffer.writeu32(State, 8, 0xFFFFFFFF); buffer.writeu32(State, 12, 0); buffer.writef64(State, 16, 0); buffer.writef64(State, 24, 0); buffer.writeu32(State, 32, 0xFFFFFFFF); buffer.writeu32(State, 36, 0); buffer.writef64(State, 40, 0); buffer.writeu32(State, 48, 0xFFFFFFFF); buffer.writeu32(State, 52, 0); buffer.writef64(State, 56, 0); buffer.writeu32(State, 64, 0); buffer.writeu32(State, 68, 0xFFFFFFFF); buffer.writef64(State, 72, 0); buffer.writeu32(State, 80, 0xFFFFFFFF); buffer.writeu32(State, 84, 0); buffer.writef64(State, 88, 0); buffer.writeu32(State, 96, 0)
		buffer.writeu32(State, 100, 0); buffer.writeu32(State, 104, 0xFFFFFFFF); buffer.writeu32(State, 108, 0xFFFFFFFF); buffer.writeu32(State, 112, 0); buffer.writef64(State, 116, 0); buffer.writef64(State, 124, 0); buffer.writeu32(State, 132, 0xFFFFFFFF); buffer.writeu32(State, 136, 0); buffer.writef64(State, 140, 0); buffer.writeu32(State, 148, 0xFFFFFFFF); buffer.writeu32(State, 152, 0); buffer.writef64(State, 156, 0); buffer.writeu32(State, 164, 0); buffer.writeu32(State, 168, 0xFFFFFFFF); buffer.writef64(State, 172, 0); buffer.writeu32(State, 180, 0xFFFFFFFF); buffer.writeu32(State, 184, 0); buffer.writef64(State, 188, 0); buffer.writeu32(State, 196, 0)
	else
		TailLength = MessageLength % RateBytes; FullBytes = MessageLength - TailLength; Keccak(State, Message, MessageOffset, FullBytes, RateBytes, true)
	end
	local TailLanes = bit32.rshift(TailLength, 3); local Pos = MessageOffset + FullBytes; local StateOff = 0; local TailEnd4 = bit32.lshift(bit32.band(TailLanes, 0xFFFFFFFC), 2); local TailEnd = bit32.lshift(TailLanes, 2)
	while StateOff < TailEnd4 do
		do local Lo, Hi = buffer.readu32(Message, Pos), buffer.readu32(Message, Pos + 4); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, StateOff, bit32.bxor(buffer.readu32(State, StateOff), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, StateOff + 100, bit32.bxor(buffer.readu32(State, StateOff + 100), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Message, Pos + 8), buffer.readu32(Message, Pos + 12); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, StateOff + 4, bit32.bxor(buffer.readu32(State, StateOff + 4), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, StateOff + 104, bit32.bxor(buffer.readu32(State, StateOff + 104), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Message, Pos + 16), buffer.readu32(Message, Pos + 20); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, StateOff + 8, bit32.bxor(buffer.readu32(State, StateOff + 8), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, StateOff + 108, bit32.bxor(buffer.readu32(State, StateOff + 108), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end; do local Lo, Hi = buffer.readu32(Message, Pos + 24), buffer.readu32(Message, Pos + 28); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, StateOff + 12, bit32.bxor(buffer.readu32(State, StateOff + 12), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, StateOff + 112, bit32.bxor(buffer.readu32(State, StateOff + 112), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end
		Pos += 32; StateOff += 16
	end
	while StateOff < TailEnd do
		do local Lo, Hi = buffer.readu32(Message, Pos), buffer.readu32(Message, Pos + 4); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, StateOff, bit32.bxor(buffer.readu32(State, StateOff), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, StateOff + 100, bit32.bxor(buffer.readu32(State, StateOff + 100), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end
		Pos += 8; StateOff += 4
	end
	local Rem = TailLength - TailLanes * 8
	if Rem == 0 then
		local DomA = if DomainSeparator == 0x06 then 2 else 7; local DomB = if DomainSeparator == 0x06 then 1 else 3; buffer.writeu32(State, TailEnd, bit32.bxor(buffer.readu32(State, TailEnd), DomA)); buffer.writeu32(State, TailEnd + 100, bit32.bxor(buffer.readu32(State, TailEnd + 100), DomB))
	else
		local Lo = 0; local Hi = 0
		if Rem >= 4 then
			Lo = buffer.readu32(Message, Pos); local Shift = 0
			for Index = 4, Rem - 1 do
				Hi = bit32.bor(Hi, bit32.lshift(buffer.readu8(Message, Pos + Index), Shift)); Shift += 8
			end
			Hi = bit32.bor(Hi, bit32.lshift(DomainSeparator, Shift))
		else
			local Shift = 0
			for Index = 0, Rem - 1 do
				Lo = bit32.bor(Lo, bit32.lshift(buffer.readu8(Message, Pos + Index), Shift)); Shift += 8
			end
			Lo = bit32.bor(Lo, bit32.lshift(DomainSeparator, Shift))
		end
		local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8))
		if Rem >= 4 then
			T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8))
			buffer.writeu32(State, TailEnd, bit32.bxor(buffer.readu32(State, TailEnd), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, TailEnd + 100, bit32.bxor(buffer.readu32(State, TailEnd + 100), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000)))
		else
			buffer.writeu32(State, TailEnd, bit32.bxor(buffer.readu32(State, TailEnd), bit32.band(Lo, 0xFFFF))); buffer.writeu32(State, TailEnd + 100, bit32.bxor(buffer.readu32(State, TailEnd + 100), bit32.rshift(Lo, 16)))
		end
	end
	local LastOff = bit32.rshift(RateBytes, 1) + 96; buffer.writeu32(State, LastOff, bit32.bxor(buffer.readu32(State, LastOff), 0x80000000))
	Permute(State)
	if OutputBytes <= RateBytes then
		Extract(State, Output, OutputOffset, OutputBytes)
		return
	end
	local Written = 0
	while true do
		local BytesThisRound = math.min(RateBytes, OutputBytes - Written); Extract(State, Output, OutputOffset + Written, BytesThisRound); Written += BytesThisRound
		if Written >= OutputBytes then
			break
		end
		Permute(State)
	end
end

@native
local function FinishShake256Into(State: buffer, TailBuf: buffer, Pos: number, TailLength: number, Output: buffer, OutputOffset: number, OutputBytes: number): ()
	local TailLanes = bit32.rshift(TailLength, 3); local StateOff = 0; local TailEnd = bit32.lshift(TailLanes, 2)
	while StateOff < TailEnd do
		do local Lo, Hi = buffer.readu32(TailBuf, Pos), buffer.readu32(TailBuf, Pos + 4); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, StateOff, bit32.bxor(buffer.readu32(State, StateOff), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, StateOff + 100, bit32.bxor(buffer.readu32(State, StateOff + 100), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end
		Pos += 8; StateOff += 4
	end
	local Rem = TailLength - TailLanes * 8
	if Rem == 0 then
		buffer.writeu32(State, TailEnd, bit32.bxor(buffer.readu32(State, TailEnd), 7)); buffer.writeu32(State, TailEnd + 100, bit32.bxor(buffer.readu32(State, TailEnd + 100), 3))
	else
		local Lo = 0; local Hi = 0
		if Rem >= 4 then
			Lo = buffer.readu32(TailBuf, Pos); local Shift = 0
			for Index = 4, Rem - 1 do
				Hi = bit32.bor(Hi, bit32.lshift(buffer.readu8(TailBuf, Pos + Index), Shift)); Shift += 8
			end
			Hi = bit32.bor(Hi, bit32.lshift(0x1F, Shift))
		else
			local Shift = 0
			for Index = 0, Rem - 1 do
				Lo = bit32.bor(Lo, bit32.lshift(buffer.readu8(TailBuf, Pos + Index), Shift)); Shift += 8
			end
			Lo = bit32.bor(Lo, bit32.lshift(0x1F, Shift))
		end
		local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8))
		if Rem >= 4 then
			T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8))
			buffer.writeu32(State, TailEnd, bit32.bxor(buffer.readu32(State, TailEnd), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, TailEnd + 100, bit32.bxor(buffer.readu32(State, TailEnd + 100), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000)))
		else
			buffer.writeu32(State, TailEnd, bit32.bxor(buffer.readu32(State, TailEnd), bit32.band(Lo, 0xFFFF))); buffer.writeu32(State, TailEnd + 100, bit32.bxor(buffer.readu32(State, TailEnd + 100), bit32.rshift(Lo, 16)))
		end
	end
	buffer.writeu32(State, 164, bit32.bxor(buffer.readu32(State, 164), 0x80000000)); Permute(State)
	if OutputBytes <= 136 then
		Extract(State, Output, OutputOffset, OutputBytes)
		return
	end
	local Written = 0
	while true do
		local BytesThisRound = math.min(136, OutputBytes - Written); Extract(State, Output, OutputOffset + Written, BytesThisRound); Written += BytesThisRound
		if Written >= OutputBytes then
			break
		end
		Permute(State)
	end
end
-- stylua: ignore end

SHA3.ZeroState_Internal = ZeroState
SHA3.CopyState_Internal = CopyState
SHA3.Keccak_Internal = Keccak
SHA3.Permute_Internal = Permute
SHA3.Extract_Internal = Extract

@native
function SHA3.SHA3_256_Into(Message: buffer, Offset: number, Length: number, Output: buffer, OutputOffset: number): ()
	ProcessSpongeInto(Message, Offset, Length, 136, Output, OutputOffset, 32, 0x06)
end

@native
function SHA3.SHA3_512_Into(Message: buffer, Offset: number, Length: number, Output: buffer, OutputOffset: number): ()
	ProcessSpongeInto(Message, Offset, Length, 72, Output, OutputOffset, 64, 0x06)
end

-- stylua: ignore
@native
function SHA3.SHAKE256_Into(Message: buffer, Offset: number, Length: number, Output: buffer, OutputOffset: number, OutputBytes: number): ()
	ProcessSpongeInto(Message, Offset, Length, 136, Output, OutputOffset, OutputBytes, 0x1F)
end

-- stylua: ignore
function SHA3.SHAKE256_TwoPart_Into(Part1: buffer, Offset1: number, Length1: number, Part2: buffer, Offset2: number, Length2: number, Output: buffer, OutputOffset: number, OutputBytes: number): ()
	local Bridge = BRIDGE
	if Length2 == 0 or Length1 == 0 or Length1 + Length2 < 136 then
		local Src: buffer
		local Off: number
		local Len: number
		if Length2 == 0 then
			Src, Off, Len = Part1, Offset1, Length1
		elseif Length1 == 0 then
			Src, Off, Len = Part2, Offset2, Length2
		else
			buffer.copy(Bridge, 0, Part1, Offset1, Length1)
			buffer.copy(Bridge, Length1, Part2, Offset2, Length2)
			Src, Off, Len = Bridge, 0, Length1 + Length2
		end
		ProcessSpongeInto(Src, Off, Len, 136, Output, OutputOffset, OutputBytes, 0x1F)
		return
	end

	local State = STATE
	local Rem1 = Length1 % 136
	local Full1 = Length1 - Rem1
	if Full1 > 0 then
		Keccak(State, Part1, Offset1, Full1, 136, true)
	else
		ZeroState(State)
	end

	local TailBuf: buffer
	local TailPos: number
	local TailLen: number
	if Rem1 == 0 then
		TailLen = Length2 % 136
		local Full2 = Length2 - TailLen
		if Full2 > 0 then
			Keccak(State, Part2, Offset2, Full2, 136, false)
		end
		TailBuf, TailPos = Part2, Offset2 + Full2
	elseif Rem1 + Length2 >= 136 then
		local Need = 136 - Rem1
		buffer.copy(Bridge, 0, Part1, Offset1 + Full1, Rem1)
		buffer.copy(Bridge, Rem1, Part2, Offset2, Need)
		Keccak(State, Bridge, 0, 136, 136, false)
		local RemLen2 = Length2 - Need
		TailLen = RemLen2 % 136
		local Full2 = RemLen2 - TailLen
		if Full2 > 0 then
			Keccak(State, Part2, Offset2 + Need, Full2, 136, false)
		end
		TailBuf, TailPos = Part2, Offset2 + Need + Full2
	else
		buffer.copy(Bridge, 0, Part1, Offset1 + Full1, Rem1)
		buffer.copy(Bridge, Rem1, Part2, Offset2, Length2)
		TailBuf, TailPos, TailLen = Bridge, 0, Rem1 + Length2
	end

	FinishShake256Into(State, TailBuf, TailPos, TailLen, Output, OutputOffset, OutputBytes)
end

@native
local function SHA3_224(Message: buffer, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end

	local Buf = buffer.create(28)
	ProcessSpongeInto(Message, 0, buffer.len(Message), 144, Buf, 0, 28, 0x06)
	if AsHex then
		return ToHexBuffer(Buf)
	end
	return Buf
end

@native
local function SHA3_256(Message: buffer, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end

	local Buf = buffer.create(32)
	ProcessSpongeInto(Message, 0, buffer.len(Message), 136, Buf, 0, 32, 0x06)
	if AsHex then
		return ToHexBuffer(Buf)
	end
	return Buf
end

@native
local function SHA3_384(Message: buffer, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end

	local Buf = buffer.create(48)
	ProcessSpongeInto(Message, 0, buffer.len(Message), 104, Buf, 0, 48, 0x06)
	if AsHex then
		return ToHexBuffer(Buf)
	end
	return Buf
end

@native
local function SHA3_512(Message: buffer, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end

	local Buf = buffer.create(64)
	ProcessSpongeInto(Message, 0, buffer.len(Message), 72, Buf, 0, 64, 0x06)
	if AsHex then
		return ToHexBuffer(Buf)
	end
	return Buf
end

@native
local function SHAKE128(Message: buffer, OutputBytes: number, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end
	-- stylua: ignore
	if type(OutputBytes) ~= "number" or OutputBytes < 0 or OutputBytes ~= math.floor(OutputBytes) or OutputBytes == math.huge then
		error(`OutputBytes must be a non-negative integer, got {OutputBytes}`, 2)
	end

	local Buf = buffer.create(OutputBytes)
	ProcessSpongeInto(Message, 0, buffer.len(Message), 168, Buf, 0, OutputBytes, 0x1F)
	if AsHex then
		return ToHexBuffer(Buf)
	end
	return Buf
end

@native
local function SHAKE256(Message: buffer, OutputBytes: number, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end
	-- stylua: ignore
	if type(OutputBytes) ~= "number" or OutputBytes < 0 or OutputBytes ~= math.floor(OutputBytes) or OutputBytes == math.huge then
		error(`OutputBytes must be a non-negative integer, got {OutputBytes}`, 2)
	end

	local Buf = buffer.create(OutputBytes)
	ProcessSpongeInto(Message, 0, buffer.len(Message), 136, Buf, 0, OutputBytes, 0x1F)
	if AsHex then
		return ToHexBuffer(Buf)
	end
	return Buf
end

function SHA3.ClearCaches(): ()
	buffer.fill(STATE, 0, 0)
	buffer.fill(BRIDGE, 0, 0)
	buffer.fill(HMAC_TAIL, 0, 0)
	buffer.fill(WORK, 0, 0, 240)
end

Caches.Register(SHA3.ClearCaches)

local HMAC_IV: buffer = buffer.create(200)
ZeroState(HMAC_IV)

-- stylua: ignore start
@native
local function AbsorbLanes(State: buffer, TailBuf: buffer, Lanes: number): ()
	local Pos = 0; local StateOff = 0; local TailEnd = bit32.lshift(Lanes, 2)
	while StateOff < TailEnd do
		do local Lo, Hi = buffer.readu32(TailBuf, Pos), buffer.readu32(TailBuf, Pos + 4); local T: number; T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00); Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4)); T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00); Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8)); buffer.writeu32(State, StateOff, bit32.bxor(buffer.readu32(State, StateOff), bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16))); buffer.writeu32(State, StateOff + 100, bit32.bxor(buffer.readu32(State, StateOff + 100), bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000))) end
		Pos += 8; StateOff += 4
	end
end
-- stylua: ignore end

local function MakeState(RateBytes: number)
	return {
		-- stylua: ignore
		Digest = @native function(Message: buffer, InitialState: buffer, OutputBytes: number, _PrefixBytes: number?, Output: buffer?, ExplicitLength: number?): buffer
			local State: buffer = STATE
			local Tail: buffer = HMAC_TAIL
			local Length: number = if ExplicitLength ~= nil then ExplicitLength else buffer.len(Message)
			local TailLength = Length % RateBytes
			local FullBytes = Length - TailLength

			CopyState(State, InitialState)
			if FullBytes > 0 then
				Keccak(State, Message, 0, FullBytes, RateBytes, false)
			end

			local LastLane = bit32.rshift(TailLength, 3)
			buffer.writef64(Tail, bit32.lshift(LastLane, 3), 0)
			if TailLength > 0 then
				buffer.copy(Tail, 0, Message, FullBytes, TailLength)
			end
			buffer.writeu8(Tail, TailLength, 0x06)
			AbsorbLanes(State, Tail, LastLane + 1)
			local LastOff = bit32.rshift(RateBytes, 1) + 96
			buffer.writeu32(State, LastOff, bit32.bxor(buffer.readu32(State, LastOff), 0x80000000))
			Permute(State)

			local Result: buffer = if Output ~= nil then Output else buffer.create(OutputBytes)
			Extract(State, Result, 0, OutputBytes)
			return Result
		end,
		Compress = @native function(Blocks: buffer, Offset: number, Length: number, State: buffer): ()
			Keccak(State, Blocks, Offset, Length, RateBytes, false)
		end,
		IV = HMAC_IV,
		StateBytes = 200,
	}
end

local SPECS = {
	SHA3_224 = { Hash = SHA3_224, BlockBytes = 144, OutputBytes = 28, State = MakeState(144) },
	SHA3_256 = { Hash = SHA3_256, BlockBytes = 136, OutputBytes = 32, State = MakeState(136) },
	SHA3_384 = { Hash = SHA3_384, BlockBytes = 104, OutputBytes = 48, State = MakeState(104) },
	SHA3_512 = { Hash = SHA3_512, BlockBytes = 72, OutputBytes = 64, State = MakeState(72) },
}

local function MakeHash(Spec: typeof(SPECS.SHA3_256))
	return Lazy.Attach({ Digest = Spec.Hash }, {
		HMAC = function()
			return require("./HMAC").For({
				Hash = Spec.Hash,
				BlockBytes = Spec.BlockBytes,
				OutputBytes = Spec.OutputBytes,
			})
		end,
		KeyedHMAC = function()
			return require("./HMAC").KeyedFor(Spec)
		end,
		HKDF = function()
			return require("./HKDF").For(Spec)
		end,
	})
end

SHA3.SHA3_224 = MakeHash(SPECS.SHA3_224)
SHA3.SHA3_256 = MakeHash(SPECS.SHA3_256)
SHA3.SHA3_384 = MakeHash(SPECS.SHA3_384)
SHA3.SHA3_512 = MakeHash(SPECS.SHA3_512)
SHA3.SHAKE128 = table.freeze({ Digest = SHAKE128 })
SHA3.SHAKE256 = table.freeze({ Digest = SHAKE256 })

return table.freeze(SHA3)
