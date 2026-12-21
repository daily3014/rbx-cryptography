--[=[
	Cryptography library: MD5

	⚠️ WARNING: MD5 is cryptographically broken!
	Only use for legacy compatibility, checksums, or non-security purposes.
	For security, use SHA256 or higher. ⚠️

	Return type: buffer, hex characters when AsHex is true
	Usage:
		local Message = buffer.fromstring("Hello World")
		local HashBuffer = MD5.Digest(Message)
		local HexBuffer = MD5.Digest(Message, nil, true)
--]=]

--!strict
--!optimize 2

local Conversions = require("../Utilities/Conversions")
local Caches = require("../Caches")
local Lazy = require("../Lazy")
local ToHexBuffer = Conversions.ToHexBuffer

local STATE: buffer = buffer.create(16)
local TAIL: buffer = buffer.create(128)

-- stylua: ignore start
@native
local function Compress(Blocks: buffer, Offset: number, Length: number, State: buffer): ()
	for Position = Offset, Offset + Length - 1, 64 do
		local S0 = buffer.readu32(State, 0); local S1 = buffer.readu32(State, 4); local S2 = buffer.readu32(State, 8); local S3 = buffer.readu32(State, 12)
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0xd76aa478) + buffer.readu32(Blocks, Position + 0)) + bit32.bxor(S3, bit32.band(S1, bit32.bxor(S2, S3)))), 7)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0xe8c7b756) + buffer.readu32(Blocks, Position + 4)) + bit32.bxor(S2, bit32.band(S0, bit32.bxor(S1, S2)))), 12)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0x242070db) + buffer.readu32(Blocks, Position + 8)) + bit32.bxor(S1, bit32.band(S3, bit32.bxor(S0, S1)))), 17)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0xc1bdceee) + buffer.readu32(Blocks, Position + 12)) + bit32.bxor(S0, bit32.band(S2, bit32.bxor(S3, S0)))), 22))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0xf57c0faf) + buffer.readu32(Blocks, Position + 16)) + bit32.bxor(S3, bit32.band(S1, bit32.bxor(S2, S3)))), 7)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0x4787c62a) + buffer.readu32(Blocks, Position + 20)) + bit32.bxor(S2, bit32.band(S0, bit32.bxor(S1, S2)))), 12)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0xa8304613) + buffer.readu32(Blocks, Position + 24)) + bit32.bxor(S1, bit32.band(S3, bit32.bxor(S0, S1)))), 17)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0xfd469501) + buffer.readu32(Blocks, Position + 28)) + bit32.bxor(S0, bit32.band(S2, bit32.bxor(S3, S0)))), 22))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0x698098d8) + buffer.readu32(Blocks, Position + 32)) + bit32.bxor(S3, bit32.band(S1, bit32.bxor(S2, S3)))), 7)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0x8b44f7af) + buffer.readu32(Blocks, Position + 36)) + bit32.bxor(S2, bit32.band(S0, bit32.bxor(S1, S2)))), 12)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0xffff5bb1) + buffer.readu32(Blocks, Position + 40)) + bit32.bxor(S1, bit32.band(S3, bit32.bxor(S0, S1)))), 17)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0x895cd7be) + buffer.readu32(Blocks, Position + 44)) + bit32.bxor(S0, bit32.band(S2, bit32.bxor(S3, S0)))), 22))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0x6b901122) + buffer.readu32(Blocks, Position + 48)) + bit32.bxor(S3, bit32.band(S1, bit32.bxor(S2, S3)))), 7)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0xfd987193) + buffer.readu32(Blocks, Position + 52)) + bit32.bxor(S2, bit32.band(S0, bit32.bxor(S1, S2)))), 12)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0xa679438e) + buffer.readu32(Blocks, Position + 56)) + bit32.bxor(S1, bit32.band(S3, bit32.bxor(S0, S1)))), 17)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0x49b40821) + buffer.readu32(Blocks, Position + 60)) + bit32.bxor(S0, bit32.band(S2, bit32.bxor(S3, S0)))), 22))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0xf61e2562) + buffer.readu32(Blocks, Position + 4)) + bit32.bor(bit32.band(S2, bit32.bnot(S3)), bit32.band(S1, S3))), 5)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0xc040b340) + buffer.readu32(Blocks, Position + 24)) + bit32.bor(bit32.band(S1, bit32.bnot(S2)), bit32.band(S0, S2))), 9)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0x265e5a51) + buffer.readu32(Blocks, Position + 44)) + bit32.bor(bit32.band(S0, bit32.bnot(S1)), bit32.band(S3, S1))), 14)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0xe9b6c7aa) + buffer.readu32(Blocks, Position + 0)) + bit32.bor(bit32.band(S3, bit32.bnot(S0)), bit32.band(S2, S0))), 20))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0xd62f105d) + buffer.readu32(Blocks, Position + 20)) + bit32.bor(bit32.band(S2, bit32.bnot(S3)), bit32.band(S1, S3))), 5)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0x02441453) + buffer.readu32(Blocks, Position + 40)) + bit32.bor(bit32.band(S1, bit32.bnot(S2)), bit32.band(S0, S2))), 9)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0xd8a1e681) + buffer.readu32(Blocks, Position + 60)) + bit32.bor(bit32.band(S0, bit32.bnot(S1)), bit32.band(S3, S1))), 14)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0xe7d3fbc8) + buffer.readu32(Blocks, Position + 16)) + bit32.bor(bit32.band(S3, bit32.bnot(S0)), bit32.band(S2, S0))), 20))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0x21e1cde6) + buffer.readu32(Blocks, Position + 36)) + bit32.bor(bit32.band(S2, bit32.bnot(S3)), bit32.band(S1, S3))), 5)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0xc33707d6) + buffer.readu32(Blocks, Position + 56)) + bit32.bor(bit32.band(S1, bit32.bnot(S2)), bit32.band(S0, S2))), 9)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0xf4d50d87) + buffer.readu32(Blocks, Position + 12)) + bit32.bor(bit32.band(S0, bit32.bnot(S1)), bit32.band(S3, S1))), 14)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0x455a14ed) + buffer.readu32(Blocks, Position + 32)) + bit32.bor(bit32.band(S3, bit32.bnot(S0)), bit32.band(S2, S0))), 20))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0xa9e3e905) + buffer.readu32(Blocks, Position + 52)) + bit32.bor(bit32.band(S2, bit32.bnot(S3)), bit32.band(S1, S3))), 5)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0xfcefa3f8) + buffer.readu32(Blocks, Position + 8)) + bit32.bor(bit32.band(S1, bit32.bnot(S2)), bit32.band(S0, S2))), 9)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0x676f02d9) + buffer.readu32(Blocks, Position + 28)) + bit32.bor(bit32.band(S0, bit32.bnot(S1)), bit32.band(S3, S1))), 14)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0x8d2a4c8a) + buffer.readu32(Blocks, Position + 48)) + bit32.bor(bit32.band(S3, bit32.bnot(S0)), bit32.band(S2, S0))), 20))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0xfffa3942) + buffer.readu32(Blocks, Position + 20)) + bit32.bxor(S2, S3, S1)), 4)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0x8771f681) + buffer.readu32(Blocks, Position + 32)) + bit32.bxor(S1, S2, S0)), 11)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0x6d9d6122) + buffer.readu32(Blocks, Position + 44)) + bit32.bxor(S0, S1, S3)), 16)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0xfde5380c) + buffer.readu32(Blocks, Position + 56)) + bit32.bxor(S3, S0, S2)), 23))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0xa4beea44) + buffer.readu32(Blocks, Position + 4)) + bit32.bxor(S2, S3, S1)), 4)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0x4bdecfa9) + buffer.readu32(Blocks, Position + 16)) + bit32.bxor(S1, S2, S0)), 11)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0xf6bb4b60) + buffer.readu32(Blocks, Position + 28)) + bit32.bxor(S0, S1, S3)), 16)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0xbebfbc70) + buffer.readu32(Blocks, Position + 40)) + bit32.bxor(S3, S0, S2)), 23))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0x289b7ec6) + buffer.readu32(Blocks, Position + 52)) + bit32.bxor(S2, S3, S1)), 4)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0xeaa127fa) + buffer.readu32(Blocks, Position + 0)) + bit32.bxor(S1, S2, S0)), 11)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0xd4ef3085) + buffer.readu32(Blocks, Position + 12)) + bit32.bxor(S0, S1, S3)), 16)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0x04881d05) + buffer.readu32(Blocks, Position + 24)) + bit32.bxor(S3, S0, S2)), 23))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0xd9d4d039) + buffer.readu32(Blocks, Position + 36)) + bit32.bxor(S2, S3, S1)), 4)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0xe6db99e5) + buffer.readu32(Blocks, Position + 48)) + bit32.bxor(S1, S2, S0)), 11)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0x1fa27cf8) + buffer.readu32(Blocks, Position + 60)) + bit32.bxor(S0, S1, S3)), 16)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0xc4ac5665) + buffer.readu32(Blocks, Position + 8)) + bit32.bxor(S3, S0, S2)), 23))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0xf4292244) + buffer.readu32(Blocks, Position + 0)) + bit32.bxor(S2, bit32.bor(S1, bit32.bnot(S3)))), 6)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0x432aff97) + buffer.readu32(Blocks, Position + 28)) + bit32.bxor(S1, bit32.bor(S0, bit32.bnot(S2)))), 10)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0xab9423a7) + buffer.readu32(Blocks, Position + 56)) + bit32.bxor(S0, bit32.bor(S3, bit32.bnot(S1)))), 15)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0xfc93a039) + buffer.readu32(Blocks, Position + 20)) + bit32.bxor(S3, bit32.bor(S2, bit32.bnot(S0)))), 21))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0x655b59c3) + buffer.readu32(Blocks, Position + 48)) + bit32.bxor(S2, bit32.bor(S1, bit32.bnot(S3)))), 6)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0x8f0ccc92) + buffer.readu32(Blocks, Position + 12)) + bit32.bxor(S1, bit32.bor(S0, bit32.bnot(S2)))), 10)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0xffeff47d) + buffer.readu32(Blocks, Position + 40)) + bit32.bxor(S0, bit32.bor(S3, bit32.bnot(S1)))), 15)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0x85845dd1) + buffer.readu32(Blocks, Position + 4)) + bit32.bxor(S3, bit32.bor(S2, bit32.bnot(S0)))), 21))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0x6fa87e4f) + buffer.readu32(Blocks, Position + 32)) + bit32.bxor(S2, bit32.bor(S1, bit32.bnot(S3)))), 6)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0xfe2ce6e0) + buffer.readu32(Blocks, Position + 60)) + bit32.bxor(S1, bit32.bor(S0, bit32.bnot(S2)))), 10)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0xa3014314) + buffer.readu32(Blocks, Position + 24)) + bit32.bxor(S0, bit32.bor(S3, bit32.bnot(S1)))), 15)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0x4e0811a1) + buffer.readu32(Blocks, Position + 52)) + bit32.bxor(S3, bit32.bor(S2, bit32.bnot(S0)))), 21))
		S0 = bit32.bor(S1 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S0 + 0xf7537e82) + buffer.readu32(Blocks, Position + 16)) + bit32.bxor(S2, bit32.bor(S1, bit32.bnot(S3)))), 6)); S3 = bit32.bor(S0 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S3 + 0xbd3af235) + buffer.readu32(Blocks, Position + 44)) + bit32.bxor(S1, bit32.bor(S0, bit32.bnot(S2)))), 10)); S2 = bit32.bor(S3 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S2 + 0x2ad7d2bb) + buffer.readu32(Blocks, Position + 8)) + bit32.bxor(S0, bit32.bor(S3, bit32.bnot(S1)))), 15)); S1 = bit32.bor(S2 + bit32.lrotate(bit32.bor(bit32.bor(bit32.bor(S1 + 0xeb86d391) + buffer.readu32(Blocks, Position + 36)) + bit32.bxor(S3, bit32.bor(S2, bit32.bnot(S0)))), 21))
		buffer.writeu32(State, 0, bit32.bor(buffer.readu32(State, 0) + S0)); buffer.writeu32(State, 4, bit32.bor(buffer.readu32(State, 4) + S1)); buffer.writeu32(State, 8, bit32.bor(buffer.readu32(State, 8) + S2)); buffer.writeu32(State, 12, bit32.bor(buffer.readu32(State, 12) + S3))
	end
end

@native
local function ClearBlock64(Tail: buffer, Offset: number): ()
	buffer.writef64(Tail, Offset, 0); buffer.writef64(Tail, Offset + 8, 0); buffer.writef64(Tail, Offset + 16, 0); buffer.writef64(Tail, Offset + 24, 0); buffer.writef64(Tail, Offset + 32, 0); buffer.writef64(Tail, Offset + 40, 0); buffer.writef64(Tail, Offset + 48, 0); buffer.writef64(Tail, Offset + 56, 0)
end
-- stylua: ignore end

-- stylua: ignore
@native
local function FeedSalted(Message: buffer, MessageLength: number, Salt: buffer, SaltLength: number, State: buffer, Tail: buffer): number
	local MsgTail = bit32.band(MessageLength, 63)
	local MsgFull = MessageLength - MsgTail
	if MsgFull > 0 then
		Compress(Message, 0, MsgFull, State)
	end

	if MsgTail == 0 then
		local SaltTail = bit32.band(SaltLength, 63)
		local SaltFull = SaltLength - SaltTail
		if SaltFull > 0 then
			Compress(Salt, 0, SaltFull, State)
		end
		ClearBlock64(Tail, 0)
		if SaltTail >= 56 then
			ClearBlock64(Tail, 64)
		end
		if SaltTail > 0 then
			buffer.copy(Tail, 0, Salt, SaltFull, SaltTail)
		end
		return SaltTail
	elseif MsgTail + SaltLength < 64 then
		local TotalTail = MsgTail + SaltLength
		ClearBlock64(Tail, 0)
		if TotalTail >= 56 then
			ClearBlock64(Tail, 64)
		end
		buffer.copy(Tail, 0, Message, MsgFull, MsgTail)
		buffer.copy(Tail, MsgTail, Salt, 0, SaltLength)
		return TotalTail
	else
		local Need = 64 - MsgTail
		buffer.copy(Tail, 0, Message, MsgFull, MsgTail)
		buffer.copy(Tail, MsgTail, Salt, 0, Need)
		Compress(Tail, 0, 64, State)
		local SaltRemaining = SaltLength - Need
		local SaltTail = bit32.band(SaltRemaining, 63)
		local SaltFull = SaltRemaining - SaltTail
		if SaltFull > 0 then
			Compress(Salt, Need, SaltFull, State)
		end
		ClearBlock64(Tail, 0)
		if SaltTail >= 56 then
			ClearBlock64(Tail, 64)
		end
		if SaltTail > 0 then
			buffer.copy(Tail, 0, Salt, Need + SaltFull, SaltTail)
		end
		return SaltTail
	end
end

@native
local function MD5(Message: buffer, Salt: buffer?, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end
	if Salt ~= nil and typeof(Salt) ~= "buffer" then
		error(`Salt must be a buffer or nil, got {typeof(Salt)}`, 2)
	end

	local State = STATE
	buffer.writeu32(State, 0, 0x67452301)
	buffer.writeu32(State, 4, 0xefcdab89)
	buffer.writeu32(State, 8, 0x98badcfe)
	buffer.writeu32(State, 12, 0x10325476)

	local MessageLength: number = buffer.len(Message)
	local SaltLength = if Salt then buffer.len(Salt) else 0
	local Tail = TAIL
	local TailLength: number

	if Salt and SaltLength > 0 then
		TailLength = FeedSalted(Message, MessageLength, Salt, SaltLength, State, Tail)
	else
		TailLength = bit32.band(MessageLength, 63)
		local FullBytes = MessageLength - TailLength
		if FullBytes > 0 then
			Compress(Message, 0, FullBytes, State)
		end
		ClearBlock64(Tail, 0)
		if TailLength >= 56 then
			ClearBlock64(Tail, 64)
		end
		if TailLength > 0 then
			buffer.copy(Tail, 0, Message, FullBytes, TailLength)
		end
	end

	local TailBytes = if TailLength < 56 then 64 else 128
	buffer.writeu8(Tail, TailLength, 0x80)

	local BitLength = (MessageLength + SaltLength) * 8
	buffer.writeu32(Tail, TailBytes - 8, BitLength)
	buffer.writeu32(Tail, TailBytes - 4, math.floor(BitLength * 2 ^ -32))
	Compress(Tail, 0, TailBytes, State)

	local Result = buffer.create(16)
	buffer.writef64(Result, 0, buffer.readf64(State, 0))
	buffer.writef64(Result, 8, buffer.readf64(State, 8))

	if AsHex then
		return ToHexBuffer(Result)
	end
	return Result
end

local function ClearCaches(): ()
	buffer.fill(STATE, 0, 0)
	buffer.fill(TAIL, 0, 0)
end

Caches.Register(ClearCaches)

local SPEC = { Hash = MD5, BlockBytes = 64, OutputBytes = 16 }

local Family = Lazy.Attach({ Digest = MD5 }, {
	HMAC = function()
		return require("./HMAC").For(SPEC)
	end,
	KeyedHMAC = function()
		return require("./HMAC").KeyedFor(SPEC)
	end,
	HKDF = function()
		return require("./HKDF").For(SPEC)
	end,
})

return Family
