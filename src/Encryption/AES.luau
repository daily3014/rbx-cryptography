--[=[
	Cryptography library: AES-GCM (AES-128, AES-192, AES-256)

	Sizes:
		Init Vector: at least 8 bytes (12 recommended)
		Key Size: 16 / 24 / 32 bytes
		Tag: 16 bytes

	Return type: Encrypt (buffer, buffer), Decrypt buffer?
	Decrypt returns nil when authentication fails, including tags
	that are not 16 bytes long and IVs shorter than 8 bytes.

	Layout notes:
		PAIR01 holds Te0[Low] xor Te1[High] (256 KB); Te2 xor Te3 is obtained
		by rotating PAIR01 by 16 bits, halving the round table working set so
		it stays L2-resident. CtrWithP precomputes rounds 1 and 2 per 256-block
		counter page; CtrPage runs the remaining rounds two blocks at a time
		for all key sizes. STATE_AND_KEYS holds the block state followed by a
		copy of round keys 3 to 14, so the rounds need one buffer. The writeu8
		at Barrier stores nothing useful: it makes the compiler reload the
		state words each half round instead of holding them in registers.
		PAIR01 (256 KB) is allocated lazily on the first Encrypt/Decrypt call,
		and BYTE_TABLES (64 KB) is allocated lazily on the first cached key or
		>= 16 KB call.

	Example usage:
		local Key = CSPRNG.RandomBytes(32)
		local IV = CSPRNG.RandomBytes(12)

		local Message = "This is a secret message"
		local Plaintext = buffer.fromstring(Message)

		local AAD = buffer.fromstring("user:john,timestamp:456745683")
		local Ciphertext, Tag = AES.Encrypt(Plaintext, Key, IV, AAD)
		local Decrypted = AES.Decrypt(Ciphertext, Key, IV, Tag, AAD)
--]=]

--!strict
--!optimize 2

local Caches = require("../Caches")

local AES = {}

local MIN_IV_LENGTH = 8

local SUBSTITUTION_BOX: buffer = buffer.create(256)
local TTABLE: buffer = buffer.create(4096)
local Pair01Table: buffer? = nil
local RCON: buffer = buffer.create(10)

local ROUND_KEYS: buffer = buffer.create(240)
local CACHE_KEY: buffer = buffer.create(32)
local HASH_KEY: buffer = buffer.create(16)
local NIBBLE_TABLES: buffer = buffer.create(8192)
local ByteTables: buffer? = nil
local GHASH_STATE: buffer = buffer.create(16)
local GHASH_BLOCK: buffer = buffer.create(32)
local STATE_AND_KEYS: buffer = buffer.create(264)
local PAGE_CTX: buffer = buffer.create(40)
local KEYSTREAM: buffer = buffer.create(16)
local ZERO_BLOCK: buffer = buffer.create(16)

local CacheLength = 0
local CacheRounds = 0
local ByteTablesReady = false

do
	local PolynomialP = 1
	local PolynomialQ = 1
	buffer.writeu8(SUBSTITUTION_BOX, 0, 99)
	for _ = 1, 255 do
		PolynomialP = bit32.bxor(PolynomialP, PolynomialP * 2, PolynomialP < 128 and 0 or 27) % 256
		PolynomialQ = bit32.bxor(PolynomialQ, PolynomialQ * 2)
		PolynomialQ = bit32.bxor(PolynomialQ, PolynomialQ * 4)
		PolynomialQ = bit32.bxor(PolynomialQ, PolynomialQ * 16) % 256
		if PolynomialQ >= 128 then
			PolynomialQ = bit32.bxor(PolynomialQ, 9)
		end
		local TempValue = bit32.bxor(
			PolynomialQ,
			PolynomialQ % 128 * 2 + PolynomialQ / 128,
			PolynomialQ % 64 * 4 + PolynomialQ / 64,
			PolynomialQ % 32 * 8 + PolynomialQ / 32,
			PolynomialQ % 16 * 16 + PolynomialQ / 16,
			99
		)
		buffer.writeu8(SUBSTITUTION_BOX, PolynomialP, TempValue)
	end

	for B = 0, 255 do
		local S = buffer.readu8(SUBSTITUTION_BOX, B)
		local S2 = bit32.band(bit32.bxor(S * 2, if S >= 128 then 27 else 0), 255)
		local S3 = bit32.bxor(S2, S)
		local Base = B * 16
		buffer.writeu32(TTABLE, Base, bit32.bor(S2, bit32.lshift(S, 8), bit32.lshift(S, 16), bit32.lshift(S3, 24)))
		buffer.writeu32(TTABLE, Base + 4, bit32.bor(S3, bit32.lshift(S2, 8), bit32.lshift(S, 16), bit32.lshift(S, 24)))
		buffer.writeu32(TTABLE, Base + 8, bit32.bor(S, bit32.lshift(S3, 8), bit32.lshift(S2, 16), bit32.lshift(S, 24)))
		buffer.writeu32(TTABLE, Base + 12, bit32.bor(S, bit32.lshift(S, 8), bit32.lshift(S3, 16), bit32.lshift(S2, 24)))
	end

	local RoundConstant = 1
	for Index = 0, 9 do
		buffer.writeu8(RCON, Index, RoundConstant)
		RoundConstant = bit32.band(bit32.bxor(RoundConstant * 2, if RoundConstant >= 128 then 27 else 0), 255)
	end
end

@native
local function BuildPair01(): buffer
	local T: buffer = TTABLE
	local Pair01: buffer = buffer.create(262144)
	for High = 0, 255 do
		local Te1 = buffer.readu32(T, High * 16 + 4)
		local RowOffset = High * 1024
		for Low = 0, 252, 4 do
			local LowBase = Low * 16
			local Out = RowOffset + Low * 4
			buffer.writeu32(Pair01, Out, bit32.bxor(buffer.readu32(T, LowBase), Te1))
			buffer.writeu32(Pair01, Out + 4, bit32.bxor(buffer.readu32(T, LowBase + 16), Te1))
			buffer.writeu32(Pair01, Out + 8, bit32.bxor(buffer.readu32(T, LowBase + 32), Te1))
			buffer.writeu32(Pair01, Out + 12, bit32.bxor(buffer.readu32(T, LowBase + 48), Te1))
		end
	end
	Pair01Table = Pair01
	return Pair01
end

@native
local function ZeroBlock(Block: buffer)
	buffer.writeu32(Block, 0, 0)
	buffer.writeu32(Block, 4, 0)
	buffer.writeu32(Block, 8, 0)
	buffer.writeu32(Block, 12, 0)
end

@native
local function SubWord(Box: buffer, Word: number): number
	return bit32.bor(
		buffer.readu8(Box, bit32.band(Word, 0xff)),
		bit32.lshift(buffer.readu8(Box, bit32.extract(Word, 8, 8)), 8),
		bit32.lshift(buffer.readu8(Box, bit32.extract(Word, 16, 8)), 16),
		bit32.lshift(buffer.readu8(Box, bit32.rshift(Word, 24)), 24)
	)
end

@native
local function ExpandKeySchedule(Key: buffer, KeyLength: number, OutputBuffer: buffer)
	local Box: buffer = SUBSTITUTION_BOX
	local RoundConstants: buffer = RCON
	buffer.copy(OutputBuffer, 0, Key, 0, KeyLength)

	local Word = bit32.rrotate(buffer.readu32(OutputBuffer, KeyLength - 4), 8)
	local Step = 0

	if KeyLength == 32 then
		for KeyOffset = 32, 192, 32 do
			Word = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 32), SubWord(Box, Word), buffer.readu8(RoundConstants, Step))
			Step += 1
			buffer.writeu32(OutputBuffer, KeyOffset, Word)

			local W1 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 28), Word)
			buffer.writeu32(OutputBuffer, KeyOffset + 4, W1)
			local W2 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 24), W1)
			buffer.writeu32(OutputBuffer, KeyOffset + 8, W2)
			local W3 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 20), W2)
			buffer.writeu32(OutputBuffer, KeyOffset + 12, W3)

			Word = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 16), SubWord(Box, W3))
			buffer.writeu32(OutputBuffer, KeyOffset + 16, Word)

			W1 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 12), Word)
			buffer.writeu32(OutputBuffer, KeyOffset + 20, W1)
			W2 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 8), W1)
			buffer.writeu32(OutputBuffer, KeyOffset + 24, W2)
			Word = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 4), W2)
			buffer.writeu32(OutputBuffer, KeyOffset + 28, Word)
			Word = bit32.rrotate(Word, 8)
		end

		Word = bit32.bxor(buffer.readu32(OutputBuffer, 192), SubWord(Box, Word), 64)
		buffer.writeu32(OutputBuffer, 224, Word)

		local W1 = bit32.bxor(buffer.readu32(OutputBuffer, 196), Word)
		buffer.writeu32(OutputBuffer, 228, W1)
		local W2 = bit32.bxor(buffer.readu32(OutputBuffer, 200), W1)
		buffer.writeu32(OutputBuffer, 232, W2)
		buffer.writeu32(OutputBuffer, 236, bit32.bxor(buffer.readu32(OutputBuffer, 204), W2))
	elseif KeyLength == 24 then
		for KeyOffset = 24, 168, 24 do
			Word = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 24), SubWord(Box, Word), buffer.readu8(RoundConstants, Step))
			Step += 1
			buffer.writeu32(OutputBuffer, KeyOffset, Word)

			local W1 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 20), Word)
			buffer.writeu32(OutputBuffer, KeyOffset + 4, W1)
			local W2 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 16), W1)
			buffer.writeu32(OutputBuffer, KeyOffset + 8, W2)
			local W3 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 12), W2)
			buffer.writeu32(OutputBuffer, KeyOffset + 12, W3)
			local W4 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 8), W3)
			buffer.writeu32(OutputBuffer, KeyOffset + 16, W4)
			Word = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 4), W4)
			buffer.writeu32(OutputBuffer, KeyOffset + 20, Word)
			Word = bit32.rrotate(Word, 8)
		end

		Word = bit32.bxor(buffer.readu32(OutputBuffer, 168), SubWord(Box, Word), 128)
		buffer.writeu32(OutputBuffer, 192, Word)

		local W1 = bit32.bxor(buffer.readu32(OutputBuffer, 172), Word)
		buffer.writeu32(OutputBuffer, 196, W1)
		local W2 = bit32.bxor(buffer.readu32(OutputBuffer, 176), W1)
		buffer.writeu32(OutputBuffer, 200, W2)
		buffer.writeu32(OutputBuffer, 204, bit32.bxor(buffer.readu32(OutputBuffer, 180), W2))
	else
		for KeyOffset = 16, 144, 16 do
			Word = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 16), SubWord(Box, Word), buffer.readu8(RoundConstants, Step))
			Step += 1
			buffer.writeu32(OutputBuffer, KeyOffset, Word)

			local W1 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 12), Word)
			buffer.writeu32(OutputBuffer, KeyOffset + 4, W1)
			local W2 = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 8), W1)
			buffer.writeu32(OutputBuffer, KeyOffset + 8, W2)
			Word = bit32.bxor(buffer.readu32(OutputBuffer, KeyOffset - 4), W2)
			buffer.writeu32(OutputBuffer, KeyOffset + 12, Word)
			Word = bit32.rrotate(Word, 8)
		end

		Word = bit32.bxor(buffer.readu32(OutputBuffer, 144), SubWord(Box, Word), 54)
		buffer.writeu32(OutputBuffer, 160, Word)

		local W1 = bit32.bxor(buffer.readu32(OutputBuffer, 148), Word)
		buffer.writeu32(OutputBuffer, 164, W1)
		local W2 = bit32.bxor(buffer.readu32(OutputBuffer, 152), W1)
		buffer.writeu32(OutputBuffer, 168, W2)
		buffer.writeu32(OutputBuffer, 172, bit32.bxor(buffer.readu32(OutputBuffer, 156), W2))
	end
end

@native
local function PrepareRound1(J0: number, J1: number, J2: number)
	local T: buffer = TTABLE
	local RK: buffer = ROUND_KEYS
	local Ctx: buffer = PAGE_CTX
	local S0 = bit32.bxor(J0, buffer.readu32(RK, 0))
	local S1 = bit32.bxor(J1, buffer.readu32(RK, 4))
	local S2 = bit32.bxor(J2, buffer.readu32(RK, 8))
	local K3 = buffer.readu32(RK, 12)
	buffer.writeu32(Ctx, 16, bit32.bxor(buffer.readu32(T, bit32.band(bit32.lshift(S0, 4), 0xff0)), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S1, 4), 0xff0), 4)), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S2, 12), 0xff0), 8)), buffer.readu32(RK, 16)))
	buffer.writeu32(Ctx, 20, bit32.bxor(buffer.readu32(T, bit32.band(bit32.lshift(S1, 4), 0xff0)), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S2, 4), 0xff0), 4)), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S0, 20), 0xff0), 12)), buffer.readu32(RK, 20)))
	buffer.writeu32(Ctx, 24, bit32.bxor(buffer.readu32(T, bit32.band(bit32.lshift(S2, 4), 0xff0)), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S0, 12), 0xff0), 8)), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S1, 20), 0xff0), 12)), buffer.readu32(RK, 24)))
	buffer.writeu32(Ctx, 28, bit32.bxor(buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S0, 4), 0xff0), 4)), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S1, 12), 0xff0), 8)), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(S2, 20), 0xff0), 12)), buffer.readu32(RK, 28)))
	buffer.writeu32(Ctx, 32, K3)
	buffer.writeu32(Ctx, 36, bit32.rshift(K3, 24))
end

@native
local function XorBlockWithP(Rounds: number, T01: buffer, Input: buffer, Output: buffer, Position: number, Counter: number)
	local T: buffer = TTABLE
	local Box: buffer = SUBSTITUTION_BOX
	local RK: buffer = ROUND_KEYS
	local W: buffer = STATE_AND_KEYS
	local Ctx: buffer = PAGE_CTX
	local Last = Rounds * 16

	local VA = bit32.bxor(bit32.byteswap(Counter), buffer.readu32(Ctx, 32))
	buffer.writeu32(W, 0, bit32.bxor(buffer.readu32(Ctx, 16), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(VA, 20), 0xff0), 12))))
	buffer.writeu32(W, 4, bit32.bxor(buffer.readu32(Ctx, 20), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(VA, 12), 0xff0), 8))))
	buffer.writeu32(W, 8, bit32.bxor(buffer.readu32(Ctx, 24), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(VA, 4), 0xff0), 4))))
	buffer.writeu32(W, 12, bit32.bxor(buffer.readu32(Ctx, 28), buffer.readu32(T, bit32.band(bit32.lshift(VA, 4), 0xff0))))
	for RoundOffset = 32, Last - 32, 32 do
		buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 0), 2), bit32.lshift(buffer.readu8(W, 5), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 10), 2), bit32.lshift(buffer.readu8(W, 15), 10))), 16)), buffer.readu32(RK, RoundOffset)))
		buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 4), 2), bit32.lshift(buffer.readu8(W, 9), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 14), 2), bit32.lshift(buffer.readu8(W, 3), 10))), 16)), buffer.readu32(RK, RoundOffset + 4)))
		buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 8), 2), bit32.lshift(buffer.readu8(W, 13), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 2), 2), bit32.lshift(buffer.readu8(W, 7), 10))), 16)), buffer.readu32(RK, RoundOffset + 8)))
		buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 12), 2), bit32.lshift(buffer.readu8(W, 1), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 6), 2), bit32.lshift(buffer.readu8(W, 11), 10))), 16)), buffer.readu32(RK, RoundOffset + 12)))
		buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 16), 2), bit32.lshift(buffer.readu8(W, 21), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 26), 2), bit32.lshift(buffer.readu8(W, 31), 10))), 16)), buffer.readu32(RK, RoundOffset + 16)))
		buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 20), 2), bit32.lshift(buffer.readu8(W, 25), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 30), 2), bit32.lshift(buffer.readu8(W, 19), 10))), 16)), buffer.readu32(RK, RoundOffset + 20)))
		buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 24), 2), bit32.lshift(buffer.readu8(W, 29), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 18), 2), bit32.lshift(buffer.readu8(W, 23), 10))), 16)), buffer.readu32(RK, RoundOffset + 24)))
		buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 28), 2), bit32.lshift(buffer.readu8(W, 17), 10))), bit32.lrotate(buffer.readu32(T01, bit32.bor(bit32.lshift(buffer.readu8(W, 22), 2), bit32.lshift(buffer.readu8(W, 27), 10))), 16)), buffer.readu32(RK, RoundOffset + 28)))
	end
	buffer.writeu32(Output, Position, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 0)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 5)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 10)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 15)), 24)), buffer.readu32(RK, Last)), buffer.readu32(Input, Position)))
	buffer.writeu32(Output, Position + 4, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 4)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 9)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 14)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 3)), 24)), buffer.readu32(RK, Last + 4)), buffer.readu32(Input, Position + 4)))
	buffer.writeu32(Output, Position + 8, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 8)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 13)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 2)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 7)), 24)), buffer.readu32(RK, Last + 8)), buffer.readu32(Input, Position + 8)))
	buffer.writeu32(Output, Position + 12, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 12)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 1)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 6)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 11)), 24)), buffer.readu32(RK, Last + 12)), buffer.readu32(Input, Position + 12)))
end

@native
local function CtrPage(Rounds: number, T01: buffer, Input: buffer, Output: buffer, Offset: number, LowStart: number, LowEnd: number)
	local T: buffer = TTABLE
	local Box: buffer = SUBSTITUTION_BOX
	local W: buffer = STATE_AND_KEYS
	local Ctx: buffer = PAGE_CTX
	local Last = Rounds * 16 + 16
	for Low = LowStart, LowEnd, 2 do
		local Barrier = 256 + bit32.band(Low, 1)
		do
			local LowU = bit32.bor(Low, 0)
			local K3Top = buffer.readu32(Ctx, 36)
			local A0 = bit32.bxor(buffer.readu32(Ctx, 16), buffer.readu32(T, bit32.bor(bit32.lshift(bit32.bxor(LowU, K3Top), 4), 12)))
			local B0 = bit32.bxor(buffer.readu32(Ctx, 16), buffer.readu32(T, bit32.bor(bit32.lshift(bit32.bxor(bit32.bor(LowU + 1, 0), K3Top), 4), 12)))
			local Q = buffer.readu32(Ctx, 0)
			buffer.writeu32(W, 32, bit32.bxor(Q, buffer.readu32(T, bit32.band(bit32.lshift(A0, 4), 0xff0))))
			buffer.writeu32(W, 48, bit32.bxor(Q, buffer.readu32(T, bit32.band(bit32.lshift(B0, 4), 0xff0))))
			Q = buffer.readu32(Ctx, 4)
			buffer.writeu32(W, 36, bit32.bxor(Q, buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(A0, 20), 0xff0), 12))))
			buffer.writeu32(W, 52, bit32.bxor(Q, buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(B0, 20), 0xff0), 12))))
			Q = buffer.readu32(Ctx, 8)
			buffer.writeu32(W, 40, bit32.bxor(Q, buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(A0, 12), 0xff0), 8))))
			buffer.writeu32(W, 56, bit32.bxor(Q, buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(B0, 12), 0xff0), 8))))
			Q = buffer.readu32(Ctx, 12)
			buffer.writeu32(W, 44, bit32.bxor(Q, buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(A0, 4), 0xff0), 4))))
			buffer.writeu32(W, 60, bit32.bxor(Q, buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(B0, 4), 0xff0), 4))))
		end
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff), bit32.band(buffer.readu32(W, 36), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff0000), bit32.band(buffer.readu32(W, 44), 0xff000000)), 14)), 16)), buffer.readu32(W, 64)))
		buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff), bit32.band(buffer.readu32(W, 40), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff0000), bit32.band(buffer.readu32(W, 32), 0xff000000)), 14)), 16)), buffer.readu32(W, 68)))
		buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff), bit32.band(buffer.readu32(W, 44), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff0000), bit32.band(buffer.readu32(W, 36), 0xff000000)), 14)), 16)), buffer.readu32(W, 72)))
		buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff), bit32.band(buffer.readu32(W, 32), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff0000), bit32.band(buffer.readu32(W, 40), 0xff000000)), 14)), 16)), buffer.readu32(W, 76)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff), bit32.band(buffer.readu32(W, 52), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff0000), bit32.band(buffer.readu32(W, 60), 0xff000000)), 14)), 16)), buffer.readu32(W, 64)))
		buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff), bit32.band(buffer.readu32(W, 56), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff0000), bit32.band(buffer.readu32(W, 48), 0xff000000)), 14)), 16)), buffer.readu32(W, 68)))
		buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff), bit32.band(buffer.readu32(W, 60), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff0000), bit32.band(buffer.readu32(W, 52), 0xff000000)), 14)), 16)), buffer.readu32(W, 72)))
		buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff), bit32.band(buffer.readu32(W, 48), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff0000), bit32.band(buffer.readu32(W, 56), 0xff000000)), 14)), 16)), buffer.readu32(W, 76)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 32, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff), bit32.band(buffer.readu32(W, 4), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff0000), bit32.band(buffer.readu32(W, 12), 0xff000000)), 14)), 16)), buffer.readu32(W, 80)))
		buffer.writeu32(W, 36, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff), bit32.band(buffer.readu32(W, 8), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff0000), bit32.band(buffer.readu32(W, 0), 0xff000000)), 14)), 16)), buffer.readu32(W, 84)))
		buffer.writeu32(W, 40, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff), bit32.band(buffer.readu32(W, 12), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff0000), bit32.band(buffer.readu32(W, 4), 0xff000000)), 14)), 16)), buffer.readu32(W, 88)))
		buffer.writeu32(W, 44, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff), bit32.band(buffer.readu32(W, 0), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff0000), bit32.band(buffer.readu32(W, 8), 0xff000000)), 14)), 16)), buffer.readu32(W, 92)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 48, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff), bit32.band(buffer.readu32(W, 20), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff0000), bit32.band(buffer.readu32(W, 28), 0xff000000)), 14)), 16)), buffer.readu32(W, 80)))
		buffer.writeu32(W, 52, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff), bit32.band(buffer.readu32(W, 24), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff0000), bit32.band(buffer.readu32(W, 16), 0xff000000)), 14)), 16)), buffer.readu32(W, 84)))
		buffer.writeu32(W, 56, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff), bit32.band(buffer.readu32(W, 28), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff0000), bit32.band(buffer.readu32(W, 20), 0xff000000)), 14)), 16)), buffer.readu32(W, 88)))
		buffer.writeu32(W, 60, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff), bit32.band(buffer.readu32(W, 16), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff0000), bit32.band(buffer.readu32(W, 24), 0xff000000)), 14)), 16)), buffer.readu32(W, 92)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff), bit32.band(buffer.readu32(W, 36), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff0000), bit32.band(buffer.readu32(W, 44), 0xff000000)), 14)), 16)), buffer.readu32(W, 96)))
		buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff), bit32.band(buffer.readu32(W, 40), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff0000), bit32.band(buffer.readu32(W, 32), 0xff000000)), 14)), 16)), buffer.readu32(W, 100)))
		buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff), bit32.band(buffer.readu32(W, 44), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff0000), bit32.band(buffer.readu32(W, 36), 0xff000000)), 14)), 16)), buffer.readu32(W, 104)))
		buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff), bit32.band(buffer.readu32(W, 32), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff0000), bit32.band(buffer.readu32(W, 40), 0xff000000)), 14)), 16)), buffer.readu32(W, 108)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff), bit32.band(buffer.readu32(W, 52), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff0000), bit32.band(buffer.readu32(W, 60), 0xff000000)), 14)), 16)), buffer.readu32(W, 96)))
		buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff), bit32.band(buffer.readu32(W, 56), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff0000), bit32.band(buffer.readu32(W, 48), 0xff000000)), 14)), 16)), buffer.readu32(W, 100)))
		buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff), bit32.band(buffer.readu32(W, 60), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff0000), bit32.band(buffer.readu32(W, 52), 0xff000000)), 14)), 16)), buffer.readu32(W, 104)))
		buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff), bit32.band(buffer.readu32(W, 48), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff0000), bit32.band(buffer.readu32(W, 56), 0xff000000)), 14)), 16)), buffer.readu32(W, 108)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 32, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff), bit32.band(buffer.readu32(W, 4), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff0000), bit32.band(buffer.readu32(W, 12), 0xff000000)), 14)), 16)), buffer.readu32(W, 112)))
		buffer.writeu32(W, 36, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff), bit32.band(buffer.readu32(W, 8), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff0000), bit32.band(buffer.readu32(W, 0), 0xff000000)), 14)), 16)), buffer.readu32(W, 116)))
		buffer.writeu32(W, 40, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff), bit32.band(buffer.readu32(W, 12), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff0000), bit32.band(buffer.readu32(W, 4), 0xff000000)), 14)), 16)), buffer.readu32(W, 120)))
		buffer.writeu32(W, 44, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff), bit32.band(buffer.readu32(W, 0), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff0000), bit32.band(buffer.readu32(W, 8), 0xff000000)), 14)), 16)), buffer.readu32(W, 124)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 48, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff), bit32.band(buffer.readu32(W, 20), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff0000), bit32.band(buffer.readu32(W, 28), 0xff000000)), 14)), 16)), buffer.readu32(W, 112)))
		buffer.writeu32(W, 52, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff), bit32.band(buffer.readu32(W, 24), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff0000), bit32.band(buffer.readu32(W, 16), 0xff000000)), 14)), 16)), buffer.readu32(W, 116)))
		buffer.writeu32(W, 56, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff), bit32.band(buffer.readu32(W, 28), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff0000), bit32.band(buffer.readu32(W, 20), 0xff000000)), 14)), 16)), buffer.readu32(W, 120)))
		buffer.writeu32(W, 60, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff), bit32.band(buffer.readu32(W, 16), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff0000), bit32.band(buffer.readu32(W, 24), 0xff000000)), 14)), 16)), buffer.readu32(W, 124)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff), bit32.band(buffer.readu32(W, 36), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff0000), bit32.band(buffer.readu32(W, 44), 0xff000000)), 14)), 16)), buffer.readu32(W, 128)))
		buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff), bit32.band(buffer.readu32(W, 40), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff0000), bit32.band(buffer.readu32(W, 32), 0xff000000)), 14)), 16)), buffer.readu32(W, 132)))
		buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff), bit32.band(buffer.readu32(W, 44), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff0000), bit32.band(buffer.readu32(W, 36), 0xff000000)), 14)), 16)), buffer.readu32(W, 136)))
		buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff), bit32.band(buffer.readu32(W, 32), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff0000), bit32.band(buffer.readu32(W, 40), 0xff000000)), 14)), 16)), buffer.readu32(W, 140)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff), bit32.band(buffer.readu32(W, 52), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff0000), bit32.band(buffer.readu32(W, 60), 0xff000000)), 14)), 16)), buffer.readu32(W, 128)))
		buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff), bit32.band(buffer.readu32(W, 56), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff0000), bit32.band(buffer.readu32(W, 48), 0xff000000)), 14)), 16)), buffer.readu32(W, 132)))
		buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff), bit32.band(buffer.readu32(W, 60), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff0000), bit32.band(buffer.readu32(W, 52), 0xff000000)), 14)), 16)), buffer.readu32(W, 136)))
		buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff), bit32.band(buffer.readu32(W, 48), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff0000), bit32.band(buffer.readu32(W, 56), 0xff000000)), 14)), 16)), buffer.readu32(W, 140)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 32, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff), bit32.band(buffer.readu32(W, 4), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff0000), bit32.band(buffer.readu32(W, 12), 0xff000000)), 14)), 16)), buffer.readu32(W, 144)))
		buffer.writeu32(W, 36, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff), bit32.band(buffer.readu32(W, 8), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff0000), bit32.band(buffer.readu32(W, 0), 0xff000000)), 14)), 16)), buffer.readu32(W, 148)))
		buffer.writeu32(W, 40, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff), bit32.band(buffer.readu32(W, 12), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff0000), bit32.band(buffer.readu32(W, 4), 0xff000000)), 14)), 16)), buffer.readu32(W, 152)))
		buffer.writeu32(W, 44, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff), bit32.band(buffer.readu32(W, 0), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff0000), bit32.band(buffer.readu32(W, 8), 0xff000000)), 14)), 16)), buffer.readu32(W, 156)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 48, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff), bit32.band(buffer.readu32(W, 20), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff0000), bit32.band(buffer.readu32(W, 28), 0xff000000)), 14)), 16)), buffer.readu32(W, 144)))
		buffer.writeu32(W, 52, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff), bit32.band(buffer.readu32(W, 24), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff0000), bit32.band(buffer.readu32(W, 16), 0xff000000)), 14)), 16)), buffer.readu32(W, 148)))
		buffer.writeu32(W, 56, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff), bit32.band(buffer.readu32(W, 28), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff0000), bit32.band(buffer.readu32(W, 20), 0xff000000)), 14)), 16)), buffer.readu32(W, 152)))
		buffer.writeu32(W, 60, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff), bit32.band(buffer.readu32(W, 16), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff0000), bit32.band(buffer.readu32(W, 24), 0xff000000)), 14)), 16)), buffer.readu32(W, 156)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff), bit32.band(buffer.readu32(W, 36), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff0000), bit32.band(buffer.readu32(W, 44), 0xff000000)), 14)), 16)), buffer.readu32(W, 160)))
		buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff), bit32.band(buffer.readu32(W, 40), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff0000), bit32.band(buffer.readu32(W, 32), 0xff000000)), 14)), 16)), buffer.readu32(W, 164)))
		buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff), bit32.band(buffer.readu32(W, 44), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff0000), bit32.band(buffer.readu32(W, 36), 0xff000000)), 14)), 16)), buffer.readu32(W, 168)))
		buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff), bit32.band(buffer.readu32(W, 32), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff0000), bit32.band(buffer.readu32(W, 40), 0xff000000)), 14)), 16)), buffer.readu32(W, 172)))
		buffer.writeu8(W, Barrier, 0)
		buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff), bit32.band(buffer.readu32(W, 52), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff0000), bit32.band(buffer.readu32(W, 60), 0xff000000)), 14)), 16)), buffer.readu32(W, 160)))
		buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff), bit32.band(buffer.readu32(W, 56), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff0000), bit32.band(buffer.readu32(W, 48), 0xff000000)), 14)), 16)), buffer.readu32(W, 164)))
		buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff), bit32.band(buffer.readu32(W, 60), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff0000), bit32.band(buffer.readu32(W, 52), 0xff000000)), 14)), 16)), buffer.readu32(W, 168)))
		buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff), bit32.band(buffer.readu32(W, 48), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff0000), bit32.band(buffer.readu32(W, 56), 0xff000000)), 14)), 16)), buffer.readu32(W, 172)))
		if Rounds > 10 then
			buffer.writeu8(W, Barrier, 0)
			buffer.writeu32(W, 32, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff), bit32.band(buffer.readu32(W, 4), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff0000), bit32.band(buffer.readu32(W, 12), 0xff000000)), 14)), 16)), buffer.readu32(W, 176)))
			buffer.writeu32(W, 36, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff), bit32.band(buffer.readu32(W, 8), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff0000), bit32.band(buffer.readu32(W, 0), 0xff000000)), 14)), 16)), buffer.readu32(W, 180)))
			buffer.writeu32(W, 40, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff), bit32.band(buffer.readu32(W, 12), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff0000), bit32.band(buffer.readu32(W, 4), 0xff000000)), 14)), 16)), buffer.readu32(W, 184)))
			buffer.writeu32(W, 44, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff), bit32.band(buffer.readu32(W, 0), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff0000), bit32.band(buffer.readu32(W, 8), 0xff000000)), 14)), 16)), buffer.readu32(W, 188)))
			buffer.writeu8(W, Barrier, 0)
			buffer.writeu32(W, 48, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff), bit32.band(buffer.readu32(W, 20), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff0000), bit32.band(buffer.readu32(W, 28), 0xff000000)), 14)), 16)), buffer.readu32(W, 176)))
			buffer.writeu32(W, 52, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff), bit32.band(buffer.readu32(W, 24), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff0000), bit32.band(buffer.readu32(W, 16), 0xff000000)), 14)), 16)), buffer.readu32(W, 180)))
			buffer.writeu32(W, 56, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff), bit32.band(buffer.readu32(W, 28), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff0000), bit32.band(buffer.readu32(W, 20), 0xff000000)), 14)), 16)), buffer.readu32(W, 184)))
			buffer.writeu32(W, 60, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff), bit32.band(buffer.readu32(W, 16), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff0000), bit32.band(buffer.readu32(W, 24), 0xff000000)), 14)), 16)), buffer.readu32(W, 188)))
			buffer.writeu8(W, Barrier, 0)
			buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff), bit32.band(buffer.readu32(W, 36), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff0000), bit32.band(buffer.readu32(W, 44), 0xff000000)), 14)), 16)), buffer.readu32(W, 192)))
			buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff), bit32.band(buffer.readu32(W, 40), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff0000), bit32.band(buffer.readu32(W, 32), 0xff000000)), 14)), 16)), buffer.readu32(W, 196)))
			buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff), bit32.band(buffer.readu32(W, 44), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff0000), bit32.band(buffer.readu32(W, 36), 0xff000000)), 14)), 16)), buffer.readu32(W, 200)))
			buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff), bit32.band(buffer.readu32(W, 32), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff0000), bit32.band(buffer.readu32(W, 40), 0xff000000)), 14)), 16)), buffer.readu32(W, 204)))
			buffer.writeu8(W, Barrier, 0)
			buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff), bit32.band(buffer.readu32(W, 52), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff0000), bit32.band(buffer.readu32(W, 60), 0xff000000)), 14)), 16)), buffer.readu32(W, 192)))
			buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff), bit32.band(buffer.readu32(W, 56), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff0000), bit32.band(buffer.readu32(W, 48), 0xff000000)), 14)), 16)), buffer.readu32(W, 196)))
			buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff), bit32.band(buffer.readu32(W, 60), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff0000), bit32.band(buffer.readu32(W, 52), 0xff000000)), 14)), 16)), buffer.readu32(W, 200)))
			buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff), bit32.band(buffer.readu32(W, 48), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff0000), bit32.band(buffer.readu32(W, 56), 0xff000000)), 14)), 16)), buffer.readu32(W, 204)))
			if Rounds > 12 then
				buffer.writeu8(W, Barrier, 0)
				buffer.writeu32(W, 32, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff), bit32.band(buffer.readu32(W, 4), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff0000), bit32.band(buffer.readu32(W, 12), 0xff000000)), 14)), 16)), buffer.readu32(W, 208)))
				buffer.writeu32(W, 36, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff), bit32.band(buffer.readu32(W, 8), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff0000), bit32.band(buffer.readu32(W, 0), 0xff000000)), 14)), 16)), buffer.readu32(W, 212)))
				buffer.writeu32(W, 40, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 8), 0xff), bit32.band(buffer.readu32(W, 12), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 0), 0xff0000), bit32.band(buffer.readu32(W, 4), 0xff000000)), 14)), 16)), buffer.readu32(W, 216)))
				buffer.writeu32(W, 44, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 12), 0xff), bit32.band(buffer.readu32(W, 0), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 4), 0xff0000), bit32.band(buffer.readu32(W, 8), 0xff000000)), 14)), 16)), buffer.readu32(W, 220)))
				buffer.writeu8(W, Barrier, 0)
				buffer.writeu32(W, 48, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff), bit32.band(buffer.readu32(W, 20), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff0000), bit32.band(buffer.readu32(W, 28), 0xff000000)), 14)), 16)), buffer.readu32(W, 208)))
				buffer.writeu32(W, 52, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff), bit32.band(buffer.readu32(W, 24), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff0000), bit32.band(buffer.readu32(W, 16), 0xff000000)), 14)), 16)), buffer.readu32(W, 212)))
				buffer.writeu32(W, 56, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 24), 0xff), bit32.band(buffer.readu32(W, 28), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 16), 0xff0000), bit32.band(buffer.readu32(W, 20), 0xff000000)), 14)), 16)), buffer.readu32(W, 216)))
				buffer.writeu32(W, 60, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 28), 0xff), bit32.band(buffer.readu32(W, 16), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 20), 0xff0000), bit32.band(buffer.readu32(W, 24), 0xff000000)), 14)), 16)), buffer.readu32(W, 220)))
				buffer.writeu8(W, Barrier, 0)
				buffer.writeu32(W, 0, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff), bit32.band(buffer.readu32(W, 36), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff0000), bit32.band(buffer.readu32(W, 44), 0xff000000)), 14)), 16)), buffer.readu32(W, 224)))
				buffer.writeu32(W, 4, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff), bit32.band(buffer.readu32(W, 40), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff0000), bit32.band(buffer.readu32(W, 32), 0xff000000)), 14)), 16)), buffer.readu32(W, 228)))
				buffer.writeu32(W, 8, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 40), 0xff), bit32.band(buffer.readu32(W, 44), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 32), 0xff0000), bit32.band(buffer.readu32(W, 36), 0xff000000)), 14)), 16)), buffer.readu32(W, 232)))
				buffer.writeu32(W, 12, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 44), 0xff), bit32.band(buffer.readu32(W, 32), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 36), 0xff0000), bit32.band(buffer.readu32(W, 40), 0xff000000)), 14)), 16)), buffer.readu32(W, 236)))
				buffer.writeu8(W, Barrier, 0)
				buffer.writeu32(W, 16, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff), bit32.band(buffer.readu32(W, 52), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff0000), bit32.band(buffer.readu32(W, 60), 0xff000000)), 14)), 16)), buffer.readu32(W, 224)))
				buffer.writeu32(W, 20, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff), bit32.band(buffer.readu32(W, 56), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff0000), bit32.band(buffer.readu32(W, 48), 0xff000000)), 14)), 16)), buffer.readu32(W, 228)))
				buffer.writeu32(W, 24, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 56), 0xff), bit32.band(buffer.readu32(W, 60), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 48), 0xff0000), bit32.band(buffer.readu32(W, 52), 0xff000000)), 14)), 16)), buffer.readu32(W, 232)))
				buffer.writeu32(W, 28, bit32.bxor(bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(buffer.readu32(W, 60), 0xff), bit32.band(buffer.readu32(W, 48), 0xff00)), 2)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(buffer.readu32(W, 52), 0xff0000), bit32.band(buffer.readu32(W, 56), 0xff000000)), 14)), 16)), buffer.readu32(W, 236)))
			end
		end
		buffer.writeu8(W, Barrier, 0)
		do
			local K = buffer.readu32(W, Last)
			buffer.writeu32(Output, Offset, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 0)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 5)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 10)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 15)), 24)), K), buffer.readu32(Input, Offset)))
			buffer.writeu32(Output, Offset + 16, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 16)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 21)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 26)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 31)), 24)), K), buffer.readu32(Input, Offset + 16)))
			K = buffer.readu32(W, Last + 4)
			buffer.writeu32(Output, Offset + 4, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 4)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 9)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 14)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 3)), 24)), K), buffer.readu32(Input, Offset + 4)))
			buffer.writeu32(Output, Offset + 20, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 20)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 25)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 30)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 19)), 24)), K), buffer.readu32(Input, Offset + 20)))
			K = buffer.readu32(W, Last + 8)
			buffer.writeu32(Output, Offset + 8, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 8)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 13)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 2)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 7)), 24)), K), buffer.readu32(Input, Offset + 8)))
			buffer.writeu32(Output, Offset + 24, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 24)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 29)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 18)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 23)), 24)), K), buffer.readu32(Input, Offset + 24)))
			K = buffer.readu32(W, Last + 12)
			buffer.writeu32(Output, Offset + 12, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 12)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 1)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 6)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 11)), 24)), K), buffer.readu32(Input, Offset + 12)))
			buffer.writeu32(Output, Offset + 28, bit32.bxor(bit32.bxor(bit32.bor(buffer.readu8(Box, buffer.readu8(W, 28)), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 17)), 8), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 22)), 16), bit32.lshift(buffer.readu8(Box, buffer.readu8(W, 27)), 24)), K), buffer.readu32(Input, Offset + 28)))
		end
		Offset += 32
	end
end

@native
local function CtrWithP(Rounds: number, T01: buffer, Input: buffer, Output: buffer, Length: number, Counter: number)
	local T: buffer = TTABLE
	local RK: buffer = ROUND_KEYS
	local Ctx: buffer = PAGE_CTX

	local Offset = 0
	local C = Counter
	while Offset + 32 <= Length do
		local LowStart = bit32.band(C, 0xff)
		if LowStart == 255 then
			XorBlockWithP(Rounds, T01, Input, Output, Offset, C)
			Offset += 16
			C = (C + 1) % 4294967296
			continue
		end

		local VBase = bit32.bxor(bit32.byteswap(bit32.band(C, 0xffffff00)), buffer.readu32(Ctx, 32))
		local A1 = bit32.bxor(buffer.readu32(Ctx, 20), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(VBase, 12), 0xff0), 8)))
		local A2 = bit32.bxor(buffer.readu32(Ctx, 24), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(VBase, 4), 0xff0), 4)))
		local A3 = bit32.bxor(buffer.readu32(Ctx, 28), buffer.readu32(T, bit32.band(bit32.lshift(VBase, 4), 0xff0)))

		buffer.writeu32(Ctx, 0, bit32.bxor(buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(A1, 4), 0xff0), 4)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(A2, 0xff0000), bit32.band(A3, 0xff000000)), 14)), 16), buffer.readu32(RK, 32)))
		buffer.writeu32(Ctx, 4, bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(A1, 0xff), bit32.band(A2, 0xff00)), 2)), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(A3, 12), 0xff0), 8)), buffer.readu32(RK, 36)))
		buffer.writeu32(Ctx, 8, bit32.bxor(buffer.readu32(T01, bit32.lshift(bit32.bor(bit32.band(A2, 0xff), bit32.band(A3, 0xff00)), 2)), buffer.readu32(T, bit32.bor(bit32.band(bit32.rshift(A1, 20), 0xff0), 12)), buffer.readu32(RK, 40)))
		buffer.writeu32(Ctx, 12, bit32.bxor(buffer.readu32(T, bit32.band(bit32.lshift(A3, 4), 0xff0)), bit32.lrotate(buffer.readu32(T01, bit32.rshift(bit32.bor(bit32.band(A1, 0xff0000), bit32.band(A2, 0xff000000)), 14)), 16), buffer.readu32(RK, 44)))

		local MaxPairs = math.floor((256 - LowStart) / 2)
		local RemPairs = math.floor((Length - Offset) / 32)
		local Pairs = if MaxPairs < RemPairs then MaxPairs else RemPairs
		CtrPage(Rounds, T01, Input, Output, Offset, LowStart, LowStart + Pairs * 2 - 2)
		Offset += Pairs * 32
		C = (C + Pairs * 2) % 4294967296
	end

	while Offset < Length do
		local Remaining = Length - Offset
		if Remaining < 16 then
			local Block: buffer = KEYSTREAM
			buffer.writeu32(Block, 0, 0)
			buffer.writeu32(Block, 4, 0)
			buffer.writeu32(Block, 8, 0)
			buffer.writeu32(Block, 12, 0)
			buffer.copy(Block, 0, Input, Offset, Remaining)
			XorBlockWithP(Rounds, T01, Block, Block, 0, C)
			buffer.copy(Output, Offset, Block, 0, Remaining)
		else
			XorBlockWithP(Rounds, T01, Input, Output, Offset, C)
		end
		Offset += 16
		C = (C + 1) % 4294967296
	end
end

@native
local function BuildNibbleTables()
	local Tables: buffer = NIBBLE_TABLES
	local HashKey: buffer = HASH_KEY
	local V0 = bit32.byteswap(buffer.readu32(HashKey, 0))
	local V1 = bit32.byteswap(buffer.readu32(HashKey, 4))
	local V2 = bit32.byteswap(buffer.readu32(HashKey, 8))
	local V3 = bit32.byteswap(buffer.readu32(HashKey, 12))

	for Base = 0, 8191, 256 do
		buffer.writeu32(Tables, Base, 0)
		buffer.writeu32(Tables, Base + 4, 0)
		buffer.writeu32(Tables, Base + 8, 0)
		buffer.writeu32(Tables, Base + 12, 0)
		buffer.writeu32(Tables, Base + 128, bit32.byteswap(V0))
		buffer.writeu32(Tables, Base + 132, bit32.byteswap(V1))
		buffer.writeu32(Tables, Base + 136, bit32.byteswap(V2))
		buffer.writeu32(Tables, Base + 140, bit32.byteswap(V3))
		local Mask = bit32.band(bit32.arshift(bit32.lshift(V3, 31), 31), 0xe1000000)
		V3 = bit32.bor(bit32.rshift(V3, 1), bit32.lshift(V2, 31))
		V2 = bit32.bor(bit32.rshift(V2, 1), bit32.lshift(V1, 31))
		V1 = bit32.bor(bit32.rshift(V1, 1), bit32.lshift(V0, 31))
		V0 = bit32.bxor(bit32.rshift(V0, 1), Mask)
		buffer.writeu32(Tables, Base + 64, bit32.byteswap(V0))
		buffer.writeu32(Tables, Base + 68, bit32.byteswap(V1))
		buffer.writeu32(Tables, Base + 72, bit32.byteswap(V2))
		buffer.writeu32(Tables, Base + 76, bit32.byteswap(V3))
		Mask = bit32.band(bit32.arshift(bit32.lshift(V3, 31), 31), 0xe1000000)
		V3 = bit32.bor(bit32.rshift(V3, 1), bit32.lshift(V2, 31))
		V2 = bit32.bor(bit32.rshift(V2, 1), bit32.lshift(V1, 31))
		V1 = bit32.bor(bit32.rshift(V1, 1), bit32.lshift(V0, 31))
		V0 = bit32.bxor(bit32.rshift(V0, 1), Mask)
		buffer.writeu32(Tables, Base + 32, bit32.byteswap(V0))
		buffer.writeu32(Tables, Base + 36, bit32.byteswap(V1))
		buffer.writeu32(Tables, Base + 40, bit32.byteswap(V2))
		buffer.writeu32(Tables, Base + 44, bit32.byteswap(V3))
		Mask = bit32.band(bit32.arshift(bit32.lshift(V3, 31), 31), 0xe1000000)
		V3 = bit32.bor(bit32.rshift(V3, 1), bit32.lshift(V2, 31))
		V2 = bit32.bor(bit32.rshift(V2, 1), bit32.lshift(V1, 31))
		V1 = bit32.bor(bit32.rshift(V1, 1), bit32.lshift(V0, 31))
		V0 = bit32.bxor(bit32.rshift(V0, 1), Mask)
		buffer.writeu32(Tables, Base + 16, bit32.byteswap(V0))
		buffer.writeu32(Tables, Base + 20, bit32.byteswap(V1))
		buffer.writeu32(Tables, Base + 24, bit32.byteswap(V2))
		buffer.writeu32(Tables, Base + 28, bit32.byteswap(V3))
		Mask = bit32.band(bit32.arshift(bit32.lshift(V3, 31), 31), 0xe1000000)
		V3 = bit32.bor(bit32.rshift(V3, 1), bit32.lshift(V2, 31))
		V2 = bit32.bor(bit32.rshift(V2, 1), bit32.lshift(V1, 31))
		V1 = bit32.bor(bit32.rshift(V1, 1), bit32.lshift(V0, 31))
		V0 = bit32.bxor(bit32.rshift(V0, 1), Mask)
	end

	for Base = 0, 8191, 256 do
		do
			local A = buffer.readu32(Tables, Base + 128)
			local B = buffer.readu32(Tables, Base + 64)
			local C = buffer.readu32(Tables, Base + 32)
			local D = buffer.readu32(Tables, Base + 16)
			buffer.writeu32(Tables, Base + 144, bit32.bxor(A, D))
			buffer.writeu32(Tables, Base + 160, bit32.bxor(A, C))
			buffer.writeu32(Tables, Base + 192, bit32.bxor(A, B))
			local X = bit32.bxor(C, D)
			buffer.writeu32(Tables, Base + 48, X)
			buffer.writeu32(Tables, Base + 176, bit32.bxor(A, X))
			X = bit32.bxor(B, X)
			buffer.writeu32(Tables, Base + 112, X)
			buffer.writeu32(Tables, Base + 240, bit32.bxor(A, X))
			X = bit32.bxor(B, D)
			buffer.writeu32(Tables, Base + 80, X)
			buffer.writeu32(Tables, Base + 208, bit32.bxor(A, X))
			X = bit32.bxor(B, C)
			buffer.writeu32(Tables, Base + 96, X)
			buffer.writeu32(Tables, Base + 224, bit32.bxor(A, X))
		end
		do
			local A = buffer.readu32(Tables, Base + 4 + 128)
			local B = buffer.readu32(Tables, Base + 4 + 64)
			local C = buffer.readu32(Tables, Base + 4 + 32)
			local D = buffer.readu32(Tables, Base + 4 + 16)
			buffer.writeu32(Tables, Base + 4 + 144, bit32.bxor(A, D))
			buffer.writeu32(Tables, Base + 4 + 160, bit32.bxor(A, C))
			buffer.writeu32(Tables, Base + 4 + 192, bit32.bxor(A, B))
			local X = bit32.bxor(C, D)
			buffer.writeu32(Tables, Base + 4 + 48, X)
			buffer.writeu32(Tables, Base + 4 + 176, bit32.bxor(A, X))
			X = bit32.bxor(B, X)
			buffer.writeu32(Tables, Base + 4 + 112, X)
			buffer.writeu32(Tables, Base + 4 + 240, bit32.bxor(A, X))
			X = bit32.bxor(B, D)
			buffer.writeu32(Tables, Base + 4 + 80, X)
			buffer.writeu32(Tables, Base + 4 + 208, bit32.bxor(A, X))
			X = bit32.bxor(B, C)
			buffer.writeu32(Tables, Base + 4 + 96, X)
			buffer.writeu32(Tables, Base + 4 + 224, bit32.bxor(A, X))
		end
		do
			local A = buffer.readu32(Tables, Base + 8 + 128)
			local B = buffer.readu32(Tables, Base + 8 + 64)
			local C = buffer.readu32(Tables, Base + 8 + 32)
			local D = buffer.readu32(Tables, Base + 8 + 16)
			buffer.writeu32(Tables, Base + 8 + 144, bit32.bxor(A, D))
			buffer.writeu32(Tables, Base + 8 + 160, bit32.bxor(A, C))
			buffer.writeu32(Tables, Base + 8 + 192, bit32.bxor(A, B))
			local X = bit32.bxor(C, D)
			buffer.writeu32(Tables, Base + 8 + 48, X)
			buffer.writeu32(Tables, Base + 8 + 176, bit32.bxor(A, X))
			X = bit32.bxor(B, X)
			buffer.writeu32(Tables, Base + 8 + 112, X)
			buffer.writeu32(Tables, Base + 8 + 240, bit32.bxor(A, X))
			X = bit32.bxor(B, D)
			buffer.writeu32(Tables, Base + 8 + 80, X)
			buffer.writeu32(Tables, Base + 8 + 208, bit32.bxor(A, X))
			X = bit32.bxor(B, C)
			buffer.writeu32(Tables, Base + 8 + 96, X)
			buffer.writeu32(Tables, Base + 8 + 224, bit32.bxor(A, X))
		end
		do
			local A = buffer.readu32(Tables, Base + 12 + 128)
			local B = buffer.readu32(Tables, Base + 12 + 64)
			local C = buffer.readu32(Tables, Base + 12 + 32)
			local D = buffer.readu32(Tables, Base + 12 + 16)
			buffer.writeu32(Tables, Base + 12 + 144, bit32.bxor(A, D))
			buffer.writeu32(Tables, Base + 12 + 160, bit32.bxor(A, C))
			buffer.writeu32(Tables, Base + 12 + 192, bit32.bxor(A, B))
			local X = bit32.bxor(C, D)
			buffer.writeu32(Tables, Base + 12 + 48, X)
			buffer.writeu32(Tables, Base + 12 + 176, bit32.bxor(A, X))
			X = bit32.bxor(B, X)
			buffer.writeu32(Tables, Base + 12 + 112, X)
			buffer.writeu32(Tables, Base + 12 + 240, bit32.bxor(A, X))
			X = bit32.bxor(B, D)
			buffer.writeu32(Tables, Base + 12 + 80, X)
			buffer.writeu32(Tables, Base + 12 + 208, bit32.bxor(A, X))
			X = bit32.bxor(B, C)
			buffer.writeu32(Tables, Base + 12 + 96, X)
			buffer.writeu32(Tables, Base + 12 + 224, bit32.bxor(A, X))
		end
	end
end

@native
local function BuildByteTables(): buffer
	local Nibbles: buffer = NIBBLE_TABLES
	local Bytes = ByteTables
	if not Bytes then
		Bytes = buffer.create(65536)
		ByteTables = Bytes
	end
	local TargetBytes: buffer = Bytes :: buffer
	for Position = 0, 15 do
		local HighBase = bit32.lshift(Position, 9)
		local LowBase = bit32.bor(HighBase + 256, 0)
		local OutBase = bit32.lshift(Position, 12)
		buffer.copy(TargetBytes, OutBase, Nibbles, LowBase, 256)
		for High = 1, 15 do
			local HighOffset = bit32.bor(HighBase + bit32.lshift(High, 4), 0)
			local A0 = buffer.readu32(Nibbles, HighOffset)
			local A1 = buffer.readu32(Nibbles, bit32.bor(HighOffset + 4, 0))
			local A2 = buffer.readu32(Nibbles, bit32.bor(HighOffset + 8, 0))
			local A3 = buffer.readu32(Nibbles, bit32.bor(HighOffset + 12, 0))
			local Target = bit32.bor(OutBase + bit32.lshift(High, 8), 0)
			for Low = 0, 192, 64 do
				local LowOffset = bit32.bor(LowBase + Low, 0)
				local Entry = bit32.bor(Target + Low, 0)
				buffer.writeu32(TargetBytes, Entry, bit32.bxor(A0, buffer.readu32(Nibbles, LowOffset)))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 4, 0), bit32.bxor(A1, buffer.readu32(Nibbles, bit32.bor(LowOffset + 4, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 8, 0), bit32.bxor(A2, buffer.readu32(Nibbles, bit32.bor(LowOffset + 8, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 12, 0), bit32.bxor(A3, buffer.readu32(Nibbles, bit32.bor(LowOffset + 12, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 16, 0), bit32.bxor(A0, buffer.readu32(Nibbles, bit32.bor(LowOffset + 16, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 20, 0), bit32.bxor(A1, buffer.readu32(Nibbles, bit32.bor(LowOffset + 20, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 24, 0), bit32.bxor(A2, buffer.readu32(Nibbles, bit32.bor(LowOffset + 24, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 28, 0), bit32.bxor(A3, buffer.readu32(Nibbles, bit32.bor(LowOffset + 28, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 32, 0), bit32.bxor(A0, buffer.readu32(Nibbles, bit32.bor(LowOffset + 32, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 36, 0), bit32.bxor(A1, buffer.readu32(Nibbles, bit32.bor(LowOffset + 36, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 40, 0), bit32.bxor(A2, buffer.readu32(Nibbles, bit32.bor(LowOffset + 40, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 44, 0), bit32.bxor(A3, buffer.readu32(Nibbles, bit32.bor(LowOffset + 44, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 48, 0), bit32.bxor(A0, buffer.readu32(Nibbles, bit32.bor(LowOffset + 48, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 52, 0), bit32.bxor(A1, buffer.readu32(Nibbles, bit32.bor(LowOffset + 52, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 56, 0), bit32.bxor(A2, buffer.readu32(Nibbles, bit32.bor(LowOffset + 56, 0))))
				buffer.writeu32(TargetBytes, bit32.bor(Entry + 60, 0), bit32.bxor(A3, buffer.readu32(Nibbles, bit32.bor(LowOffset + 60, 0))))
			end
		end
	end
	ByteTablesReady = true
	return TargetBytes
end

@native
local function GhashNibbles(Data: buffer, Offset: number, Length: number)
	local State: buffer = GHASH_STATE
	local T: buffer = NIBBLE_TABLES
	for Position = Offset, Offset + Length - 16, 16 do
		buffer.writeu32(State, 0, bit32.bxor(buffer.readu32(State, 0), buffer.readu32(Data, Position)))
		buffer.writeu32(State, 4, bit32.bxor(buffer.readu32(State, 4), buffer.readu32(Data, Position + 4)))
		buffer.writeu32(State, 8, bit32.bxor(buffer.readu32(State, 8), buffer.readu32(Data, Position + 8)))
		buffer.writeu32(State, 12, bit32.bxor(buffer.readu32(State, 12), buffer.readu32(Data, Position + 12)))
		local B = buffer.readu8(State, 0)
		local H = bit32.band(B, 0xf0)
		local Z0 = buffer.readu32(T, H)
		local Z1 = buffer.readu32(T, bit32.bor(H + 4, 0))
		local Z2 = buffer.readu32(T, bit32.bor(H + 8, 0))
		local Z3 = buffer.readu32(T, bit32.bor(H + 12, 0))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 256)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 1)
		H = bit32.bor(bit32.band(B, 0xf0), 512)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 768)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 2)
		H = bit32.bor(bit32.band(B, 0xf0), 1024)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 1280)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 3)
		H = bit32.bor(bit32.band(B, 0xf0), 1536)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 1792)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 4)
		H = bit32.bor(bit32.band(B, 0xf0), 2048)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 2304)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 5)
		H = bit32.bor(bit32.band(B, 0xf0), 2560)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 2816)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 6)
		H = bit32.bor(bit32.band(B, 0xf0), 3072)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 3328)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 7)
		H = bit32.bor(bit32.band(B, 0xf0), 3584)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 3840)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 8)
		H = bit32.bor(bit32.band(B, 0xf0), 4096)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 4352)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 9)
		H = bit32.bor(bit32.band(B, 0xf0), 4608)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 4864)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 10)
		H = bit32.bor(bit32.band(B, 0xf0), 5120)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 5376)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 11)
		H = bit32.bor(bit32.band(B, 0xf0), 5632)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 5888)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 12)
		H = bit32.bor(bit32.band(B, 0xf0), 6144)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 6400)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 13)
		H = bit32.bor(bit32.band(B, 0xf0), 6656)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 6912)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 14)
		H = bit32.bor(bit32.band(B, 0xf0), 7168)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 7424)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		B = buffer.readu8(State, 15)
		H = bit32.bor(bit32.band(B, 0xf0), 7680)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, H))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0)))
		H = bit32.bor(bit32.band(bit32.lshift(B, 4), 0xf0), 7936)
		buffer.writeu32(State, 0, bit32.bxor(Z0, buffer.readu32(T, H)))
		buffer.writeu32(State, 4, bit32.bxor(Z1, buffer.readu32(T, bit32.bor(H + 4, 0))))
		buffer.writeu32(State, 8, bit32.bxor(Z2, buffer.readu32(T, bit32.bor(H + 8, 0))))
		buffer.writeu32(State, 12, bit32.bxor(Z3, buffer.readu32(T, bit32.bor(H + 12, 0))))
	end
end

@native
local function GhashBytes(T: buffer, Data: buffer, Offset: number, Length: number)
	local State: buffer = GHASH_STATE
	local End = Offset + Length
	for Position = Offset, End - 32, 32 do
		buffer.writeu32(State, 0, bit32.bxor(buffer.readu32(State, 0), buffer.readu32(Data, Position)))
		buffer.writeu32(State, 4, bit32.bxor(buffer.readu32(State, 4), buffer.readu32(Data, Position + 4)))
		buffer.writeu32(State, 8, bit32.bxor(buffer.readu32(State, 8), buffer.readu32(Data, Position + 8)))
		buffer.writeu32(State, 12, bit32.bxor(buffer.readu32(State, 12), buffer.readu32(Data, Position + 12)))
		local E = bit32.lshift(buffer.readu8(State, 0), 4)
		local Z0 = buffer.readu32(T, E)
		local Z1 = buffer.readu32(T, bit32.bor(E + 4, 0))
		local Z2 = buffer.readu32(T, bit32.bor(E + 8, 0))
		local Z3 = buffer.readu32(T, bit32.bor(E + 12, 0))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 1), 4), 4096)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 2), 4), 8192)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 3), 4), 12288)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 4), 4), 16384)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 5), 4), 20480)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 6), 4), 24576)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 7), 4), 28672)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 8), 4), 32768)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 9), 4), 36864)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 10), 4), 40960)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 11), 4), 45056)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 12), 4), 49152)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 13), 4), 53248)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 14), 4), 57344)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 15), 4), 61440)
		buffer.writeu32(State, 0, bit32.bxor(bit32.bxor(Z0, buffer.readu32(T, E)), buffer.readu32(Data, Position + 16)))
		buffer.writeu32(State, 4, bit32.bxor(bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))), buffer.readu32(Data, Position + 20)))
		buffer.writeu32(State, 8, bit32.bxor(bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))), buffer.readu32(Data, Position + 24)))
		buffer.writeu32(State, 12, bit32.bxor(bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0))), buffer.readu32(Data, Position + 28)))
		E = bit32.lshift(buffer.readu8(State, 0), 4)
		Z0 = buffer.readu32(T, E)
		Z1 = buffer.readu32(T, bit32.bor(E + 4, 0))
		Z2 = buffer.readu32(T, bit32.bor(E + 8, 0))
		Z3 = buffer.readu32(T, bit32.bor(E + 12, 0))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 1), 4), 4096)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 2), 4), 8192)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 3), 4), 12288)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 4), 4), 16384)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 5), 4), 20480)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 6), 4), 24576)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 7), 4), 28672)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 8), 4), 32768)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 9), 4), 36864)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 10), 4), 40960)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 11), 4), 45056)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 12), 4), 49152)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 13), 4), 53248)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 14), 4), 57344)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 15), 4), 61440)
		buffer.writeu32(State, 0, bit32.bxor(Z0, buffer.readu32(T, E)))
		buffer.writeu32(State, 4, bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))))
		buffer.writeu32(State, 8, bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))))
		buffer.writeu32(State, 12, bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0))))
	end
	if bit32.btest(Length, 16) then
		local Position = End - 16
		buffer.writeu32(State, 0, bit32.bxor(buffer.readu32(State, 0), buffer.readu32(Data, Position)))
		buffer.writeu32(State, 4, bit32.bxor(buffer.readu32(State, 4), buffer.readu32(Data, Position + 4)))
		buffer.writeu32(State, 8, bit32.bxor(buffer.readu32(State, 8), buffer.readu32(Data, Position + 8)))
		buffer.writeu32(State, 12, bit32.bxor(buffer.readu32(State, 12), buffer.readu32(Data, Position + 12)))
		local E = bit32.lshift(buffer.readu8(State, 0), 4)
		local Z0 = buffer.readu32(T, E)
		local Z1 = buffer.readu32(T, bit32.bor(E + 4, 0))
		local Z2 = buffer.readu32(T, bit32.bor(E + 8, 0))
		local Z3 = buffer.readu32(T, bit32.bor(E + 12, 0))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 1), 4), 4096)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 2), 4), 8192)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 3), 4), 12288)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 4), 4), 16384)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 5), 4), 20480)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 6), 4), 24576)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 7), 4), 28672)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 8), 4), 32768)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 9), 4), 36864)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 10), 4), 40960)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 11), 4), 45056)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 12), 4), 49152)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 13), 4), 53248)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 14), 4), 57344)
		Z0 = bit32.bxor(Z0, buffer.readu32(T, E))
		Z1 = bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0)))
		Z2 = bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0)))
		Z3 = bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0)))
		E = bit32.bor(bit32.lshift(buffer.readu8(State, 15), 4), 61440)
		buffer.writeu32(State, 0, bit32.bxor(Z0, buffer.readu32(T, E)))
		buffer.writeu32(State, 4, bit32.bxor(Z1, buffer.readu32(T, bit32.bor(E + 4, 0))))
		buffer.writeu32(State, 8, bit32.bxor(Z2, buffer.readu32(T, bit32.bor(E + 8, 0))))
		buffer.writeu32(State, 12, bit32.bxor(Z3, buffer.readu32(T, bit32.bor(E + 12, 0))))
	end
end

@native
local function KeySetup(Key: buffer, KeyLength: number): (number, boolean, buffer)
	local Pair01: buffer = Pair01Table or BuildPair01()
	local CacheKey: buffer = CACHE_KEY
	if CacheLength == KeyLength then
		local Difference = bit32.bor(
			bit32.bxor(buffer.readu32(Key, 0), buffer.readu32(CacheKey, 0)),
			bit32.bxor(buffer.readu32(Key, 4), buffer.readu32(CacheKey, 4)),
			bit32.bxor(buffer.readu32(Key, 8), buffer.readu32(CacheKey, 8)),
			bit32.bxor(buffer.readu32(Key, 12), buffer.readu32(CacheKey, 12))
		)
		if KeyLength >= 24 then
			Difference = bit32.bor(
				Difference,
				bit32.bxor(buffer.readu32(Key, 16), buffer.readu32(CacheKey, 16)),
				bit32.bxor(buffer.readu32(Key, 20), buffer.readu32(CacheKey, 20))
			)
			if KeyLength == 32 then
				Difference = bit32.bor(
					Difference,
					bit32.bxor(buffer.readu32(Key, 24), buffer.readu32(CacheKey, 24)),
					bit32.bxor(buffer.readu32(Key, 28), buffer.readu32(CacheKey, 28))
				)
			end
		end
		if Difference == 0 then
			return CacheRounds, true, Pair01
		end
	end

	local Rounds = if KeyLength == 16 then 10 elseif KeyLength == 24 then 12 else 14
	ExpandKeySchedule(Key, KeyLength, ROUND_KEYS)
	buffer.copy(STATE_AND_KEYS, 64, ROUND_KEYS, 48, 192)
	PrepareRound1(0, 0, 0)
	XorBlockWithP(Rounds, Pair01, ZERO_BLOCK, HASH_KEY, 0, 0)
	BuildNibbleTables()
	ByteTablesReady = false
	buffer.copy(CacheKey, 0, Key, 0, KeyLength)
	CacheLength = KeyLength
	CacheRounds = Rounds

	return Rounds, false, Pair01
end

@native
local function PrepareLengthBlock(Block: buffer, Offset: number, FirstBytes: number, SecondBytes: number)
	local FirstBits = FirstBytes * 8
	local SecondBits = SecondBytes * 8
	buffer.writeu32(Block, Offset, bit32.byteswap(math.floor(FirstBits * 2 ^ -32)))
	buffer.writeu32(Block, Offset + 4, bit32.byteswap(FirstBits % 4294967296))
	buffer.writeu32(Block, Offset + 8, bit32.byteswap(math.floor(SecondBits * 2 ^ -32)))
	buffer.writeu32(Block, Offset + 12, bit32.byteswap(SecondBits % 4294967296))
end

@native
local function PrepareCounterSlow(IV: buffer, IVLength: number): (number, number, number, number)
	local State: buffer = GHASH_STATE
	local Block: buffer = GHASH_BLOCK
	ZeroBlock(State)
	local Tail = bit32.band(IVLength, 15)
	local Full = IVLength - Tail
	if Full > 0 then
		GhashNibbles(IV, 0, Full)
	end
	if Tail > 0 then
		ZeroBlock(Block)
		buffer.copy(Block, 0, IV, Full, Tail)
		PrepareLengthBlock(Block, 16, 0, IVLength)
		GhashNibbles(Block, 0, 32)
	else
		PrepareLengthBlock(Block, 0, 0, IVLength)
		GhashNibbles(Block, 0, 16)
	end

	return buffer.readu32(State, 0), buffer.readu32(State, 4), buffer.readu32(State, 8), bit32.byteswap(buffer.readu32(State, 12))
end

@native
local function GhashAllNibbles(AAD: buffer?, AADLength: number, Ciphertext: buffer, CiphertextLength: number)
	local Block: buffer = GHASH_BLOCK
	if AAD and AADLength > 0 then
		local AADTail = bit32.band(AADLength, 15)
		local AADFull = AADLength - AADTail
		if AADFull > 0 then
			GhashNibbles(AAD, 0, AADFull)
		end
		if AADTail > 0 then
			ZeroBlock(Block)
			buffer.copy(Block, 0, AAD, AADFull, AADTail)
			GhashNibbles(Block, 0, 16)
		end
	end
	local Tail = bit32.band(CiphertextLength, 15)
	local Full = CiphertextLength - Tail
	if Full > 0 then
		GhashNibbles(Ciphertext, 0, Full)
	end
	if Tail > 0 then
		ZeroBlock(Block)
		buffer.copy(Block, 0, Ciphertext, Full, Tail)
		PrepareLengthBlock(Block, 16, AADLength, CiphertextLength)
		GhashNibbles(Block, 0, 32)
	else
		PrepareLengthBlock(Block, 0, AADLength, CiphertextLength)
		GhashNibbles(Block, 0, 16)
	end
end

@native
local function AuthenticationTagInto(Output: buffer, Rounds: number, Pair01: buffer, CacheHit: boolean, AAD: buffer?, AADLength: number, Ciphertext: buffer, CiphertextLength: number, Counter: number)
	local Tables: buffer? = if ByteTablesReady then ByteTables else nil
	if not Tables and (CacheHit or (AADLength + CiphertextLength) >= 16384) then
		Tables = BuildByteTables()
	end

	local State: buffer = GHASH_STATE
	buffer.writeu32(State, 0, 0)
	buffer.writeu32(State, 4, 0)
	buffer.writeu32(State, 8, 0)
	buffer.writeu32(State, 12, 0)

	if Tables then
		local T: buffer = Tables :: buffer
		local Block: buffer = GHASH_BLOCK
		if AAD and AADLength > 0 then
			local AADTail = bit32.band(AADLength, 15)
			local AADFull = AADLength - AADTail
			if AADFull > 0 then
				GhashBytes(T, AAD, 0, AADFull)
			end
			if AADTail > 0 then
				ZeroBlock(Block)
				buffer.copy(Block, 0, AAD, AADFull, AADTail)
				GhashBytes(T, Block, 0, 16)
			end
		end
		local Tail = bit32.band(CiphertextLength, 15)
		local Full = CiphertextLength - Tail
		if Full > 0 then
			GhashBytes(T, Ciphertext, 0, Full)
		end
		if Tail > 0 then
			ZeroBlock(Block)
			buffer.copy(Block, 0, Ciphertext, Full, Tail)
			PrepareLengthBlock(Block, 16, AADLength, CiphertextLength)
			GhashBytes(T, Block, 0, 32)
		else
			PrepareLengthBlock(Block, 0, AADLength, CiphertextLength)
			GhashBytes(T, Block, 0, 16)
		end
	else
		GhashAllNibbles(AAD, AADLength, Ciphertext, CiphertextLength)
	end

	XorBlockWithP(Rounds, Pair01, State, Output, 0, Counter)
end

@native
function AES.Encrypt(Plaintext: buffer, Key: buffer, IV: buffer, AAD: buffer?): (buffer, buffer)
	if typeof(Key) ~= "buffer" then
		error(`Key must be a buffer, got {typeof(Key)}`, 2)
	end

	if typeof(IV) ~= "buffer" then
		error(`IV must be a buffer, got {typeof(IV)}`, 2)
	end

	if typeof(Plaintext) ~= "buffer" then
		error(`Plaintext must be a buffer, got {typeof(Plaintext)}`, 2)
	end

	if AAD ~= nil and typeof(AAD) ~= "buffer" then
		error(`AAD must be a buffer or nil, got {typeof(AAD)}`, 2)
	end

	local KeyLength: number = buffer.len(Key)
	if KeyLength ~= 16 and KeyLength ~= 24 and KeyLength ~= 32 then
		error(`Key must be 16, 24 or 32 bytes long, got {KeyLength} bytes`, 2)
	end

	local IVLength: number = buffer.len(IV)
	if IVLength < MIN_IV_LENGTH then
		error(`IV must be at least {MIN_IV_LENGTH} bytes long (12 recommended), got {IVLength} bytes`, 2)
	end

	local Rounds, CacheHit, Pair01 = KeySetup(Key, KeyLength)
	local J0, J1, J2, Counter
	if IVLength == 12 then
		J0 = buffer.readu32(IV, 0)
		J1 = buffer.readu32(IV, 4)
		J2 = buffer.readu32(IV, 8)
		Counter = 1
	else
		J0, J1, J2, Counter = PrepareCounterSlow(IV, IVLength)
	end
	PrepareRound1(J0, J1, J2)

	local AADLength = if AAD then buffer.len(AAD) else 0
	local PlainLength: number = buffer.len(Plaintext)
	local Ciphertext = buffer.create(PlainLength)
	if PlainLength > 0 then
		CtrWithP(Rounds, Pair01, Plaintext, Ciphertext, PlainLength, (Counter + 1) % 4294967296)
	end

	local Tag = buffer.create(16)
	AuthenticationTagInto(Tag, Rounds, Pair01, CacheHit, AAD, AADLength, Ciphertext, PlainLength, Counter)

	return Ciphertext, Tag
end

@native
function AES.Decrypt(Ciphertext: buffer, Key: buffer, IV: buffer, Tag: buffer, AAD: buffer?): buffer?
	if typeof(Key) ~= "buffer" then
		error(`Key must be a buffer, got {typeof(Key)}`, 2)
	end

	local KeyLength: number = buffer.len(Key)
	if KeyLength ~= 16 and KeyLength ~= 24 and KeyLength ~= 32 then
		error(`Key must be 16, 24 or 32 bytes long, got {KeyLength} bytes`, 2)
	end

	if typeof(Ciphertext) ~= "buffer" or typeof(IV) ~= "buffer" or typeof(Tag) ~= "buffer" then
		return nil
	end

	if AAD ~= nil and typeof(AAD) ~= "buffer" then
		return nil
	end

	local IVLength: number = buffer.len(IV)
	if IVLength < MIN_IV_LENGTH or buffer.len(Tag) ~= 16 then
		return nil
	end

	local Rounds, CacheHit, Pair01 = KeySetup(Key, KeyLength)
	local J0, J1, J2, Counter
	if IVLength == 12 then
		J0 = buffer.readu32(IV, 0)
		J1 = buffer.readu32(IV, 4)
		J2 = buffer.readu32(IV, 8)
		Counter = 1
	else
		J0, J1, J2, Counter = PrepareCounterSlow(IV, IVLength)
	end
	PrepareRound1(J0, J1, J2)

	local AADLength = if AAD then buffer.len(AAD) else 0
	local CipherLength: number = buffer.len(Ciphertext)
	local ComputedTag: buffer = KEYSTREAM
	AuthenticationTagInto(ComputedTag, Rounds, Pair01, CacheHit, AAD, AADLength, Ciphertext, CipherLength, Counter)

	local Diff = bit32.bor(
		bit32.bxor(buffer.readu32(Tag, 0), buffer.readu32(ComputedTag, 0)),
		bit32.bxor(buffer.readu32(Tag, 4), buffer.readu32(ComputedTag, 4)),
		bit32.bxor(buffer.readu32(Tag, 8), buffer.readu32(ComputedTag, 8)),
		bit32.bxor(buffer.readu32(Tag, 12), buffer.readu32(ComputedTag, 12))
	)
	if Diff ~= 0 then
		return nil
	end

	local Plaintext = buffer.create(CipherLength)
	if CipherLength > 0 then
		CtrWithP(Rounds, Pair01, Ciphertext, Plaintext, CipherLength, (Counter + 1) % 4294967296)
	end

	return Plaintext
end

local function ClearCaches(): ()
	buffer.fill(ROUND_KEYS, 0, 0)
	buffer.fill(CACHE_KEY, 0, 0)
	buffer.fill(HASH_KEY, 0, 0)
	buffer.fill(NIBBLE_TABLES, 0, 0)
	buffer.fill(GHASH_STATE, 0, 0)
	buffer.fill(GHASH_BLOCK, 0, 0)
	buffer.fill(STATE_AND_KEYS, 0, 0)
	buffer.fill(PAGE_CTX, 0, 0)
	buffer.fill(KEYSTREAM, 0, 0)
	local Bytes = ByteTables
	if Bytes then
		buffer.fill(Bytes, 0, 0)
	end
	ByteTablesReady = false
	CacheLength = 0
end

Caches.Register(ClearCaches)

return table.freeze(AES)
