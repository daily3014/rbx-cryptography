--[=[
	Cryptography library: Blake3 Luau path, used by Blake3 when EncodingService can't serve a call

	Example usage:
		local Digest = Blake3Core.ProcessMessage(Blake3Core.INITIAL_VECTORS, 0, Message, 32)
--]=]

--!strict
--!optimize 2

local Caches = require("../Caches")

local BLOCK_SIZE = 64
local CV_SIZE = 32
local EXTENDED_CV_SIZE = 64
local CHUNK_SIZE = 1024
local MAX_STACK_DEPTH = 64

local CHUNK_START = 0x01
local CHUNK_END = 0x02
local PARENT_FLAG = 0x04
local ROOT_FLAG = 0x08
local HASH_FLAG = 0x10
local DERIVE_CONTEXT_FLAG = 0x20
local DERIVE_MATERIAL_FLAG = 0x40
local SINGLE_ROOT_FLAGS = CHUNK_START + CHUNK_END + ROOT_FLAG

local INITIAL_VECTORS: buffer = buffer.fromstring(
	"\x67\xE6\x09\x6A\x85\xAE\x67\xBB\x72\xF3\x6E\x3C\x3A\xF5\x4F\xA5\x7F\x52\x0E\x51\x8C\x68\x05\x9B\xAB\xD9\x83\x1F\x19\xCD\xE0\x5B"
)
local CHUNK_BLOCK_FLAGS: buffer = buffer.fromstring("\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02")
local ZERO_BLOCK: buffer = buffer.create(BLOCK_SIZE)
local BLOCK_SCRATCH: buffer = buffer.create(BLOCK_SIZE + 4)
local PAIR_SCRATCH: buffer = buffer.create(BLOCK_SIZE * 2 + 4)
local OUTPUT_SCRATCH: buffer = buffer.create(EXTENDED_CV_SIZE)
local STACK_SCRATCH: buffer = buffer.create(MAX_STACK_DEPTH * CV_SIZE)
local STATE_CV_SCRATCH: buffer = buffer.create(CV_SIZE)
local LANE_CV_SCRATCH_B: buffer = buffer.create(CV_SIZE)
local MERGE_BLOCK_SCRATCH: buffer = buffer.create(EXTENDED_CV_SIZE)
local MERGE_CV_SCRATCH: buffer = buffer.create(CV_SIZE)
local PADDED_SCRATCH: buffer = buffer.create(BLOCK_SIZE)
local OUTPUT_BLOCK_SCRATCH: buffer = buffer.create(EXTENDED_CV_SIZE)

@native
local function CopyCv(Target: buffer, TargetOffset: number, Source: buffer, SourceOffset: number): ()
	buffer.writef64(Target, TargetOffset, buffer.readf64(Source, SourceOffset))
	buffer.writef64(Target, TargetOffset + 8, buffer.readf64(Source, SourceOffset + 8))
	buffer.writef64(Target, TargetOffset + 16, buffer.readf64(Source, SourceOffset + 16))
	buffer.writef64(Target, TargetOffset + 24, buffer.readf64(Source, SourceOffset + 24))
end

-- stylua: ignore start
@native
local function CompressBlocks(
	Cv: buffer,
	Message: buffer,
	Offset: number,
	Counter: number,
	BlockLength: number,
	Flags: number,
	BlockCount: number,
	Out: buffer
): ()
	local Blk: buffer = BLOCK_SCRATCH
	local BarrierOffset = BLOCK_SIZE + buffer.readu8(ZERO_BLOCK, 0)
	buffer.writeu8(Blk, BarrierOffset, 0)
	buffer.writef64(Out, 0, buffer.readf64(Cv, 0))
	buffer.writef64(Out, 8, buffer.readf64(Cv, 8))
	buffer.writef64(Out, 16, buffer.readf64(Cv, 16))
	buffer.writef64(Out, 24, buffer.readf64(Cv, 24))
	local CounterLow = Counter % 0x100000000
	local CounterHigh = (Counter - CounterLow) * (2 ^ -32)

	for BlockIndex = 1, BlockCount do
		local BlockFlags = bit32.bor(Flags + (if BlockIndex == 1 and BlockCount > 1 then CHUNK_START elseif BlockIndex == 16 then CHUNK_END else 0), 0)
		buffer.writef64(Blk, 0, buffer.readf64(Message, Offset))
		buffer.writef64(Blk, 8, buffer.readf64(Message, Offset + 8))
		buffer.writef64(Blk, 16, buffer.readf64(Message, Offset + 16))
		buffer.writef64(Blk, 24, buffer.readf64(Message, Offset + 24))
		buffer.writef64(Blk, 32, buffer.readf64(Message, Offset + 32))
		buffer.writef64(Blk, 40, buffer.readf64(Message, Offset + 40))
		buffer.writef64(Blk, 48, buffer.readf64(Message, Offset + 48))
		buffer.writef64(Blk, 56, buffer.readf64(Message, Offset + 56))
		buffer.writeu8(Blk, BarrierOffset, 0) -- checks the offset before any state is live
		local V08, V09, V10, V11 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
		local V12, V13, V14, V15 = bit32.bor(CounterLow, 0), bit32.bor(CounterHigh, 0), bit32.bor(BlockLength, 0), BlockFlags
		local V00, V01, V02, V03 = buffer.readu32(Out, 0), buffer.readu32(Out, 4), buffer.readu32(Out, 8), buffer.readu32(Out, 12)
		local V04, V05, V06, V07 = buffer.readu32(Out, 16), buffer.readu32(Out, 20), buffer.readu32(Out, 24), buffer.readu32(Out, 28)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 0), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 4), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 8), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 12), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 16), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 20), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 24), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 28), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 32), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 36), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 40), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 44), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 48), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 52), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 56), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 60), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu8(Blk, BarrierOffset, 0)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 8), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 24), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 12), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 40), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 28), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 0), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 16), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 52), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 4), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 44), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 48), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 20), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 36), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 56), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 60), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 32), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu8(Blk, BarrierOffset, 0)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 12), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 16), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 40), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 48), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 52), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 8), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 28), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 56), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 24), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 20), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 36), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 0), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 44), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 60), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 32), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 4), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu8(Blk, BarrierOffset, 0)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 40), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 28), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 48), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 36), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 56), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 12), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 52), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 60), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 16), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 0), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 44), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 8), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 20), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 32), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 4), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 24), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu8(Blk, BarrierOffset, 0)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 48), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 52), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 36), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 44), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 60), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 40), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 56), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 32), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 28), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 8), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 20), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 12), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 0), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 4), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 24), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 16), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu8(Blk, BarrierOffset, 0)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 36), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 56), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 44), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 20), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 32), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 48), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 60), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 4), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 52), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 12), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 0), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 40), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 8), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 24), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 16), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 28), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu8(Blk, BarrierOffset, 0)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 44), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 60), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 20), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 0), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 4), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 36), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 32), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 24), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 56), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 40), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 8), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 48), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 12), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 16), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 28), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 52), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu32(Out, 0, bit32.bxor(V00, V08))
		buffer.writeu32(Out, 4, bit32.bxor(V01, V09))
		buffer.writeu32(Out, 8, bit32.bxor(V02, V10))
		buffer.writeu32(Out, 12, bit32.bxor(V03, V11))
		buffer.writeu32(Out, 16, bit32.bxor(V04, V12))
		buffer.writeu32(Out, 20, bit32.bxor(V05, V13))
		buffer.writeu32(Out, 24, bit32.bxor(V06, V14))
		buffer.writeu32(Out, 28, bit32.bxor(V07, V15))
		Offset += BLOCK_SIZE
	end
end

@native
local function CompressLanes(
	Cv: buffer,
	Message: buffer,
	Offset: number,
	Counter: number,
	Flags: number,
	OutA: buffer,
	OutB: buffer
): ()
	local Pair: buffer = PAIR_SCRATCH
	local FlagBuf: buffer = CHUNK_BLOCK_FLAGS
	local BarrierOffset = BLOCK_SIZE * 2 + buffer.readu8(ZERO_BLOCK, 0)
	buffer.writeu8(Pair, BarrierOffset, 0)
	do local Q = buffer.readf64(Cv, 0); buffer.writef64(OutA, 0, Q); buffer.writef64(OutB, 0, Q) end
	do local Q = buffer.readf64(Cv, 8); buffer.writef64(OutA, 8, Q); buffer.writef64(OutB, 8, Q) end
	do local Q = buffer.readf64(Cv, 16); buffer.writef64(OutA, 16, Q); buffer.writef64(OutB, 16, Q) end
	do local Q = buffer.readf64(Cv, 24); buffer.writef64(OutA, 24, Q); buffer.writef64(OutB, 24, Q) end
	local CounterLowA = Counter % 0x100000000
	local CounterHighA = (Counter - CounterLowA) * (2 ^ -32)
	local CounterB = Counter + 1
	local CounterLowB = CounterB % 0x100000000
	local CounterHighB = (CounterB - CounterLowB) * (2 ^ -32)

	for BlockIndex = 0, 15 do
		local BlockFlags = bit32.bor(Flags + buffer.readu8(FlagBuf, BlockIndex), 0)
		buffer.writef64(Pair, 0, buffer.readf64(Message, Offset)); buffer.writef64(Pair, 64, buffer.readf64(Message, Offset + 1024))
		buffer.writef64(Pair, 8, buffer.readf64(Message, Offset + 8)); buffer.writef64(Pair, 72, buffer.readf64(Message, Offset + 1032))
		buffer.writef64(Pair, 16, buffer.readf64(Message, Offset + 16)); buffer.writef64(Pair, 80, buffer.readf64(Message, Offset + 1040))
		buffer.writef64(Pair, 24, buffer.readf64(Message, Offset + 24)); buffer.writef64(Pair, 88, buffer.readf64(Message, Offset + 1048))
		buffer.writef64(Pair, 32, buffer.readf64(Message, Offset + 32)); buffer.writef64(Pair, 96, buffer.readf64(Message, Offset + 1056))
		buffer.writef64(Pair, 40, buffer.readf64(Message, Offset + 40)); buffer.writef64(Pair, 104, buffer.readf64(Message, Offset + 1064))
		buffer.writef64(Pair, 48, buffer.readf64(Message, Offset + 48)); buffer.writef64(Pair, 112, buffer.readf64(Message, Offset + 1072))
		buffer.writef64(Pair, 56, buffer.readf64(Message, Offset + 56)); buffer.writef64(Pair, 120, buffer.readf64(Message, Offset + 1080))
		buffer.writeu8(Pair, BarrierOffset, 0) -- checks the offset before any state is live
		local V08A, V09A, V10A, V11A = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
		local V12A, V13A, V14A, V15A = bit32.bor(CounterLowA, 0), bit32.bor(CounterHighA, 0), BLOCK_SIZE, BlockFlags
		local V08B, V09B, V10B, V11B = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
		local V12B, V13B, V14B, V15B = bit32.bor(CounterLowB, 0), bit32.bor(CounterHighB, 0), BLOCK_SIZE, BlockFlags
		local _ = buffer.readu32(OutB, 28) -- places OutB's bounds check before lane A is live
		local V00A, V01A, V02A, V03A = buffer.readu32(OutA, 0), buffer.readu32(OutA, 4), buffer.readu32(OutA, 8), buffer.readu32(OutA, 12)
		local V04A, V05A, V06A, V07A = buffer.readu32(OutA, 16), buffer.readu32(OutA, 20), buffer.readu32(OutA, 24), buffer.readu32(OutA, 28)
		local V00B, V01B, V02B, V03B = buffer.readu32(OutB, 0), buffer.readu32(OutB, 4), buffer.readu32(OutB, 8), buffer.readu32(OutB, 12)
		local V04B, V05B, V06B, V07B = buffer.readu32(OutB, 16), buffer.readu32(OutB, 20), buffer.readu32(OutB, 24), buffer.readu32(OutB, 28)
		do
			V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 0), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 16); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 20); V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 4), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 24); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 64), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 16); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 20); V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 68), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 24); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 8), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 16); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 20); V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 12), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 24); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 72), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 16); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 20); V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 76), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 24); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 16), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 16); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 20); V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 20), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 24); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 80), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 16); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 20); V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 84), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 24); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 24), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 16); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 20); V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 28), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 24); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 88), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 16); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 20); V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 92), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 24); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 25)
			V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 32), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 16); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 20); V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 36), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 24); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 96), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 16); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 20); V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 100), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 24); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 40), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 16); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 20); V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 44), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 24); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 104), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 16); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 20); V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 108), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 24); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 48), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 16); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 20); V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 52), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 24); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 112), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 16); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 20); V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 116), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 24); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 56), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 16); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 20); V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 60), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 24); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 120), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 16); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 20); V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 124), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 24); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 25)
		end
		buffer.writeu8(Pair, BarrierOffset, 0)
		do
			V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 8), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 16); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 20); V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 24), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 24); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 72), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 16); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 20); V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 88), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 24); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 12), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 16); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 20); V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 40), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 24); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 76), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 16); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 20); V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 104), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 24); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 28), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 16); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 20); V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 0), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 24); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 92), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 16); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 20); V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 64), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 24); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 16), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 16); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 20); V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 52), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 24); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 80), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 16); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 20); V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 116), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 24); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 25)
			V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 4), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 16); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 20); V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 44), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 24); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 68), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 16); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 20); V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 108), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 24); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 48), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 16); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 20); V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 20), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 24); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 112), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 16); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 20); V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 84), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 24); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 36), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 16); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 20); V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 56), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 24); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 100), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 16); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 20); V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 120), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 24); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 60), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 16); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 20); V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 32), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 24); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 124), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 16); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 20); V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 96), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 24); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 25)
		end
		buffer.writeu8(Pair, BarrierOffset, 0)
		do
			V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 12), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 16); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 20); V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 16), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 24); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 76), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 16); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 20); V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 80), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 24); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 40), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 16); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 20); V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 48), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 24); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 104), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 16); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 20); V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 112), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 24); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 52), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 16); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 20); V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 8), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 24); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 116), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 16); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 20); V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 72), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 24); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 28), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 16); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 20); V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 56), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 24); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 92), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 16); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 20); V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 120), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 24); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 25)
			V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 24), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 16); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 20); V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 20), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 24); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 88), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 16); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 20); V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 84), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 24); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 36), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 16); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 20); V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 0), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 24); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 100), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 16); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 20); V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 64), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 24); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 44), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 16); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 20); V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 60), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 24); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 108), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 16); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 20); V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 124), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 24); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 32), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 16); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 20); V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 4), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 24); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 96), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 16); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 20); V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 68), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 24); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 25)
		end
		buffer.writeu8(Pair, BarrierOffset, 0)
		do
			V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 40), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 16); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 20); V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 28), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 24); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 104), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 16); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 20); V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 92), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 24); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 48), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 16); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 20); V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 36), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 24); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 112), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 16); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 20); V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 100), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 24); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 56), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 16); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 20); V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 12), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 24); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 120), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 16); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 20); V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 76), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 24); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 52), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 16); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 20); V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 60), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 24); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 116), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 16); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 20); V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 124), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 24); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 25)
			V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 16), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 16); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 20); V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 0), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 24); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 80), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 16); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 20); V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 64), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 24); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 44), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 16); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 20); V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 8), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 24); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 108), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 16); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 20); V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 72), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 24); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 20), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 16); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 20); V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 32), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 24); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 84), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 16); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 20); V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 96), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 24); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 4), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 16); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 20); V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 24), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 24); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 68), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 16); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 20); V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 88), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 24); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 25)
		end
		buffer.writeu8(Pair, BarrierOffset, 0)
		do
			V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 48), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 16); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 20); V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 52), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 24); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 112), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 16); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 20); V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 116), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 24); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 36), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 16); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 20); V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 44), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 24); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 100), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 16); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 20); V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 108), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 24); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 60), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 16); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 20); V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 40), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 24); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 124), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 16); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 20); V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 104), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 24); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 56), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 16); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 20); V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 32), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 24); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 120), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 16); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 20); V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 96), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 24); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 25)
			V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 28), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 16); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 20); V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 8), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 24); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 92), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 16); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 20); V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 72), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 24); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 20), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 16); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 20); V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 12), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 24); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 84), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 16); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 20); V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 76), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 24); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 0), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 16); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 20); V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 4), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 24); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 64), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 16); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 20); V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 68), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 24); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 24), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 16); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 20); V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 16), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 24); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 88), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 16); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 20); V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 80), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 24); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 25)
		end
		buffer.writeu8(Pair, BarrierOffset, 0)
		do
			V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 36), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 16); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 20); V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 56), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 24); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 100), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 16); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 20); V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 120), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 24); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 44), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 16); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 20); V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 20), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 24); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 108), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 16); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 20); V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 84), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 24); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 32), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 16); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 20); V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 48), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 24); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 96), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 16); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 20); V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 112), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 24); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 60), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 16); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 20); V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 4), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 24); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 124), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 16); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 20); V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 68), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 24); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 25)
			V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 52), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 16); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 20); V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 12), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 24); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 116), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 16); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 20); V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 76), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 24); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 0), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 16); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 20); V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 40), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 24); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 64), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 16); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 20); V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 104), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 24); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 8), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 16); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 20); V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 24), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 24); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 72), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 16); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 20); V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 88), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 24); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 16), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 16); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 20); V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 28), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 24); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 80), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 16); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 20); V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 92), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 24); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 25)
		end
		buffer.writeu8(Pair, BarrierOffset, 0)
		do
			V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 44), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 16); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 20); V00A = bit32.bor(bit32.bor(V00A + V04A, 0) + buffer.readu32(Pair, 60), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V00A), 24); V08A = bit32.bor(V08A + V12A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V08A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 108), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 16); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 20); V00B = bit32.bor(bit32.bor(V00B + V04B, 0) + buffer.readu32(Pair, 124), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V00B), 24); V08B = bit32.bor(V08B + V12B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V08B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 20), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 16); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 20); V01A = bit32.bor(bit32.bor(V01A + V05A, 0) + buffer.readu32(Pair, 0), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V01A), 24); V09A = bit32.bor(V09A + V13A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V09A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 84), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 16); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 20); V01B = bit32.bor(bit32.bor(V01B + V05B, 0) + buffer.readu32(Pair, 64), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V01B), 24); V09B = bit32.bor(V09B + V13B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V09B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 4), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 16); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 20); V02A = bit32.bor(bit32.bor(V02A + V06A, 0) + buffer.readu32(Pair, 36), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V02A), 24); V10A = bit32.bor(V10A + V14A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V10A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 68), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 16); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 20); V02B = bit32.bor(bit32.bor(V02B + V06B, 0) + buffer.readu32(Pair, 100), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V02B), 24); V10B = bit32.bor(V10B + V14B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V10B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 32), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 16); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 20); V03A = bit32.bor(bit32.bor(V03A + V07A, 0) + buffer.readu32(Pair, 24), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V03A), 24); V11A = bit32.bor(V11A + V15A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V11A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 96), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 16); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 20); V03B = bit32.bor(bit32.bor(V03B + V07B, 0) + buffer.readu32(Pair, 88), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V03B), 24); V11B = bit32.bor(V11B + V15B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V11B), 25)
			V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 56), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 16); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 20); V00A = bit32.bor(bit32.bor(V00A + V05A, 0) + buffer.readu32(Pair, 40), 0); V15A = bit32.lrotate(bit32.bxor(V15A, V00A), 24); V10A = bit32.bor(V10A + V15A, 0); V05A = bit32.lrotate(bit32.bxor(V05A, V10A), 25)
			V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 120), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 16); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 20); V00B = bit32.bor(bit32.bor(V00B + V05B, 0) + buffer.readu32(Pair, 104), 0); V15B = bit32.lrotate(bit32.bxor(V15B, V00B), 24); V10B = bit32.bor(V10B + V15B, 0); V05B = bit32.lrotate(bit32.bxor(V05B, V10B), 25)
			V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 8), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 16); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 20); V01A = bit32.bor(bit32.bor(V01A + V06A, 0) + buffer.readu32(Pair, 48), 0); V12A = bit32.lrotate(bit32.bxor(V12A, V01A), 24); V11A = bit32.bor(V11A + V12A, 0); V06A = bit32.lrotate(bit32.bxor(V06A, V11A), 25)
			V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 72), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 16); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 20); V01B = bit32.bor(bit32.bor(V01B + V06B, 0) + buffer.readu32(Pair, 112), 0); V12B = bit32.lrotate(bit32.bxor(V12B, V01B), 24); V11B = bit32.bor(V11B + V12B, 0); V06B = bit32.lrotate(bit32.bxor(V06B, V11B), 25)
			V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 12), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 16); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 20); V02A = bit32.bor(bit32.bor(V02A + V07A, 0) + buffer.readu32(Pair, 16), 0); V13A = bit32.lrotate(bit32.bxor(V13A, V02A), 24); V08A = bit32.bor(V08A + V13A, 0); V07A = bit32.lrotate(bit32.bxor(V07A, V08A), 25)
			V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 76), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 16); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 20); V02B = bit32.bor(bit32.bor(V02B + V07B, 0) + buffer.readu32(Pair, 80), 0); V13B = bit32.lrotate(bit32.bxor(V13B, V02B), 24); V08B = bit32.bor(V08B + V13B, 0); V07B = bit32.lrotate(bit32.bxor(V07B, V08B), 25)
			V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 28), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 16); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 20); V03A = bit32.bor(bit32.bor(V03A + V04A, 0) + buffer.readu32(Pair, 52), 0); V14A = bit32.lrotate(bit32.bxor(V14A, V03A), 24); V09A = bit32.bor(V09A + V14A, 0); V04A = bit32.lrotate(bit32.bxor(V04A, V09A), 25)
			V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 92), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 16); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 20); V03B = bit32.bor(bit32.bor(V03B + V04B, 0) + buffer.readu32(Pair, 116), 0); V14B = bit32.lrotate(bit32.bxor(V14B, V03B), 24); V09B = bit32.bor(V09B + V14B, 0); V04B = bit32.lrotate(bit32.bxor(V04B, V09B), 25)
		end
		buffer.writeu32(OutA, 0, bit32.bxor(V00A, V08A)); buffer.writeu32(OutA, 4, bit32.bxor(V01A, V09A)); buffer.writeu32(OutA, 8, bit32.bxor(V02A, V10A)); buffer.writeu32(OutA, 12, bit32.bxor(V03A, V11A))
		buffer.writeu32(OutA, 16, bit32.bxor(V04A, V12A)); buffer.writeu32(OutA, 20, bit32.bxor(V05A, V13A)); buffer.writeu32(OutA, 24, bit32.bxor(V06A, V14A)); buffer.writeu32(OutA, 28, bit32.bxor(V07A, V15A))
		buffer.writeu32(OutB, 0, bit32.bxor(V00B, V08B)); buffer.writeu32(OutB, 4, bit32.bxor(V01B, V09B)); buffer.writeu32(OutB, 8, bit32.bxor(V02B, V10B)); buffer.writeu32(OutB, 12, bit32.bxor(V03B, V11B))
		buffer.writeu32(OutB, 16, bit32.bxor(V04B, V12B)); buffer.writeu32(OutB, 20, bit32.bxor(V05B, V13B)); buffer.writeu32(OutB, 24, bit32.bxor(V06B, V14B)); buffer.writeu32(OutB, 28, bit32.bxor(V07B, V15B))
		Offset += BLOCK_SIZE
	end
end

@native
local function OutputBlocks(
	Cv: buffer,
	Block: buffer,
	BlockLength: number,
	Flags: number,
	Out: buffer,
	StartCounter: number,
	EndCounter: number
): ()
	local Blk: buffer = BLOCK_SCRATCH
	local BarrierOffset = BLOCK_SIZE + buffer.readu8(ZERO_BLOCK, 0)
	buffer.writeu8(Blk, BarrierOffset, 0)
	buffer.writef64(Blk, 0, buffer.readf64(Block, 0))
	buffer.writef64(Blk, 8, buffer.readf64(Block, 8))
	buffer.writef64(Blk, 16, buffer.readf64(Block, 16))
	buffer.writef64(Blk, 24, buffer.readf64(Block, 24))
	buffer.writef64(Blk, 32, buffer.readf64(Block, 32))
	buffer.writef64(Blk, 40, buffer.readf64(Block, 40))
	buffer.writef64(Blk, 48, buffer.readf64(Block, 48))
	buffer.writef64(Blk, 56, buffer.readf64(Block, 56))
	local OutOffset = 0
	for Counter = StartCounter, EndCounter do
		local CounterLow = Counter % 0x100000000
		local CounterHigh = (Counter - CounterLow) * (2 ^ -32)
		buffer.writeu8(Blk, BarrierOffset, 0) -- checks the offset before any state is live
		local V08, V09, V10, V11 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
		local V12, V13, V14, V15 = bit32.bor(CounterLow, 0), bit32.bor(CounterHigh, 0), bit32.bor(BlockLength, 0), bit32.bor(Flags, 0)
		local V00, V01, V02, V03 = buffer.readu32(Cv, 0), buffer.readu32(Cv, 4), buffer.readu32(Cv, 8), buffer.readu32(Cv, 12)
		local V04, V05, V06, V07 = buffer.readu32(Cv, 16), buffer.readu32(Cv, 20), buffer.readu32(Cv, 24), buffer.readu32(Cv, 28)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 0), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 4), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 8), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 12), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 16), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 20), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 24), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 28), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 32), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 36), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 40), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 44), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 48), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 52), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 56), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 60), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu8(Blk, BarrierOffset, 0)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 8), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 24), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 12), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 40), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 28), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 0), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 16), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 52), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 4), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 44), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 48), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 20), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 36), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 56), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 60), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 32), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu8(Blk, BarrierOffset, 0)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 12), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 16), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 40), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 48), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 52), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 8), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 28), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 56), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 24), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 20), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 36), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 0), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 44), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 60), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 32), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 4), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu8(Blk, BarrierOffset, 0)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 40), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 28), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 48), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 36), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 56), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 12), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 52), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 60), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 16), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 0), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 44), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 8), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 20), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 32), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 4), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 24), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu8(Blk, BarrierOffset, 0)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 48), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 52), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 36), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 44), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 60), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 40), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 56), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 32), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 28), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 8), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 20), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 12), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 0), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 4), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 24), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 16), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu8(Blk, BarrierOffset, 0)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 36), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 56), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 44), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 20), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 32), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 48), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 60), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 4), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 52), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 12), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 0), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 40), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 8), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 24), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 16), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 28), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu8(Blk, BarrierOffset, 0)
		V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 44), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 16); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 20); V00 = bit32.bor(bit32.bor(V00 + V04, 0) + buffer.readu32(Blk, 60), 0); V12 = bit32.lrotate(bit32.bxor(V12, V00), 24); V08 = bit32.bor(V08 + V12, 0); V04 = bit32.lrotate(bit32.bxor(V04, V08), 25)
		V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 20), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 16); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 20); V01 = bit32.bor(bit32.bor(V01 + V05, 0) + buffer.readu32(Blk, 0), 0); V13 = bit32.lrotate(bit32.bxor(V13, V01), 24); V09 = bit32.bor(V09 + V13, 0); V05 = bit32.lrotate(bit32.bxor(V05, V09), 25)
		V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 4), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 16); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 20); V02 = bit32.bor(bit32.bor(V02 + V06, 0) + buffer.readu32(Blk, 36), 0); V14 = bit32.lrotate(bit32.bxor(V14, V02), 24); V10 = bit32.bor(V10 + V14, 0); V06 = bit32.lrotate(bit32.bxor(V06, V10), 25)
		V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 32), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 16); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 20); V03 = bit32.bor(bit32.bor(V03 + V07, 0) + buffer.readu32(Blk, 24), 0); V15 = bit32.lrotate(bit32.bxor(V15, V03), 24); V11 = bit32.bor(V11 + V15, 0); V07 = bit32.lrotate(bit32.bxor(V07, V11), 25)
		V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 56), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 16); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 20); V00 = bit32.bor(bit32.bor(V00 + V05, 0) + buffer.readu32(Blk, 40), 0); V15 = bit32.lrotate(bit32.bxor(V15, V00), 24); V10 = bit32.bor(V10 + V15, 0); V05 = bit32.lrotate(bit32.bxor(V05, V10), 25)
		V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 8), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 16); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 20); V01 = bit32.bor(bit32.bor(V01 + V06, 0) + buffer.readu32(Blk, 48), 0); V12 = bit32.lrotate(bit32.bxor(V12, V01), 24); V11 = bit32.bor(V11 + V12, 0); V06 = bit32.lrotate(bit32.bxor(V06, V11), 25)
		V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 12), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 16); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 20); V02 = bit32.bor(bit32.bor(V02 + V07, 0) + buffer.readu32(Blk, 16), 0); V13 = bit32.lrotate(bit32.bxor(V13, V02), 24); V08 = bit32.bor(V08 + V13, 0); V07 = bit32.lrotate(bit32.bxor(V07, V08), 25)
		V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 28), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 16); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 20); V03 = bit32.bor(bit32.bor(V03 + V04, 0) + buffer.readu32(Blk, 52), 0); V14 = bit32.lrotate(bit32.bxor(V14, V03), 24); V09 = bit32.bor(V09 + V14, 0); V04 = bit32.lrotate(bit32.bxor(V04, V09), 25)
		buffer.writeu32(Out, OutOffset + 0, bit32.bxor(V00, V08))
		buffer.writeu32(Out, OutOffset + 4, bit32.bxor(V01, V09))
		buffer.writeu32(Out, OutOffset + 8, bit32.bxor(V02, V10))
		buffer.writeu32(Out, OutOffset + 12, bit32.bxor(V03, V11))
		buffer.writeu32(Out, OutOffset + 16, bit32.bxor(V04, V12))
		buffer.writeu32(Out, OutOffset + 20, bit32.bxor(V05, V13))
		buffer.writeu32(Out, OutOffset + 24, bit32.bxor(V06, V14))
		buffer.writeu32(Out, OutOffset + 28, bit32.bxor(V07, V15))
		buffer.writeu32(Out, OutOffset + 32, bit32.bxor(V08, buffer.readu32(Cv, 0)))
		buffer.writeu32(Out, OutOffset + 36, bit32.bxor(V09, buffer.readu32(Cv, 4)))
		buffer.writeu32(Out, OutOffset + 40, bit32.bxor(V10, buffer.readu32(Cv, 8)))
		buffer.writeu32(Out, OutOffset + 44, bit32.bxor(V11, buffer.readu32(Cv, 12)))
		buffer.writeu32(Out, OutOffset + 48, bit32.bxor(V12, buffer.readu32(Cv, 16)))
		buffer.writeu32(Out, OutOffset + 52, bit32.bxor(V13, buffer.readu32(Cv, 20)))
		buffer.writeu32(Out, OutOffset + 56, bit32.bxor(V14, buffer.readu32(Cv, 24)))
		buffer.writeu32(Out, OutOffset + 60, bit32.bxor(V15, buffer.readu32(Cv, 28)))
		OutOffset += EXTENDED_CV_SIZE
	end
end
-- stylua: ignore end

@native
local function ProcessChunks(
	InitialHashVector: buffer,
	Flags: number,
	Message: buffer,
	MessageLength: number
): (number, number, number)
	local StateCvs: buffer = STACK_SCRATCH
	local StateCv: buffer = STATE_CV_SCRATCH
	local StateCvB: buffer = LANE_CV_SCRATCH_B
	local MergeBlock: buffer = MERGE_BLOCK_SCRATCH
	local MergeCv: buffer = MERGE_CV_SCRATCH
	local FlagsParent = Flags + PARENT_FLAG

	local StackSize = 0
	local StateCounter = 0
	local BlockOffset = 0
	local TwoChunkLimit = MessageLength - 2 * CHUNK_SIZE

	while BlockOffset < TwoChunkLimit do
		CompressLanes(InitialHashVector, Message, BlockOffset, StateCounter, Flags, StateCv, StateCvB)
		BlockOffset += 2 * CHUNK_SIZE
		StateCounter += 2

		CopyCv(MergeBlock, 0, StateCv, 0)
		CopyCv(MergeBlock, CV_SIZE, StateCvB, 0)
		CompressBlocks(InitialHashVector, MergeBlock, 0, 0, BLOCK_SIZE, FlagsParent, 1, MergeCv)

		local CurrentCv = MergeCv
		local MergeAmount = StateCounter / 2
		while MergeAmount % 2 == 0 do
			StackSize -= 1
			CopyCv(MergeBlock, 0, StateCvs, StackSize * CV_SIZE)
			CopyCv(MergeBlock, CV_SIZE, CurrentCv, 0)
			CompressBlocks(InitialHashVector, MergeBlock, 0, 0, BLOCK_SIZE, FlagsParent, 1, MergeCv)
			CurrentCv = MergeCv
			MergeAmount /= 2
		end

		CopyCv(StateCvs, StackSize * CV_SIZE, CurrentCv, 0)
		StackSize += 1
	end

	local FullLimit = MessageLength - CHUNK_SIZE
	while BlockOffset < FullLimit do
		CompressBlocks(InitialHashVector, Message, BlockOffset, StateCounter, BLOCK_SIZE, Flags, 16, StateCv)
		BlockOffset += CHUNK_SIZE
		StateCounter += 1

		local CurrentCv = StateCv
		local MergeAmount = StateCounter
		while MergeAmount % 2 == 0 do
			StackSize -= 1
			CopyCv(MergeBlock, 0, StateCvs, StackSize * CV_SIZE)
			CopyCv(MergeBlock, CV_SIZE, CurrentCv, 0)
			CompressBlocks(InitialHashVector, MergeBlock, 0, 0, BLOCK_SIZE, FlagsParent, 1, MergeCv)
			CurrentCv = MergeCv
			MergeAmount /= 2
		end

		CopyCv(StateCvs, StackSize * CV_SIZE, CurrentCv, 0)
		StackSize += 1
	end

	return BlockOffset, StateCounter, StackSize
end

@native
local function EmitOutput(
	Cv: buffer,
	Block: buffer,
	BlockOffset: number,
	BlockLength: number,
	Flags: number,
	Length: number
): buffer
	local Output = buffer.create(Length)
	if Length == CV_SIZE then
		CompressBlocks(Cv, Block, BlockOffset, 0, BlockLength, Flags, 1, Output)
		return Output
	end

	if Length < CV_SIZE then
		CompressBlocks(Cv, Block, BlockOffset, 0, BlockLength, Flags, 1, OUTPUT_SCRATCH)
		buffer.copy(Output, 0, OUTPUT_SCRATCH, 0, Length)
		return Output
	end

	local SourceBlock = Block
	if BlockOffset ~= 0 then
		SourceBlock = PADDED_SCRATCH
		buffer.copy(SourceBlock, 0, Block, BlockOffset, BLOCK_SIZE)
	end

	local FullBlocks = Length // EXTENDED_CV_SIZE
	if FullBlocks > 0 then
		OutputBlocks(Cv, SourceBlock, BlockLength, Flags, Output, 0, FullBlocks - 1)
	end

	local Produced = FullBlocks * EXTENDED_CV_SIZE
	local Remaining = Length - Produced
	if Remaining > 0 then
		if Remaining <= CV_SIZE then
			CompressBlocks(Cv, SourceBlock, 0, FullBlocks, BlockLength, Flags, 1, OUTPUT_SCRATCH)
		else
			OutputBlocks(Cv, SourceBlock, BlockLength, Flags, OUTPUT_SCRATCH, FullBlocks, FullBlocks)
		end
		buffer.copy(Output, Produced, OUTPUT_SCRATCH, 0, Remaining)
	end

	return Output
end

@native
local function ProcessMessage(InitialHashVector: buffer, Flags: number, Message: buffer, Length: number): buffer
	local MessageLength: number = buffer.len(Message)
	if MessageLength <= BLOCK_SIZE then
		local RootFlags = Flags + SINGLE_ROOT_FLAGS
		local Block = Message
		if MessageLength == 0 then
			Block = ZERO_BLOCK
		elseif MessageLength < BLOCK_SIZE then
			Block = PADDED_SCRATCH
			buffer.writef64(Block, 0, 0)
			buffer.writef64(Block, 8, 0)
			buffer.writef64(Block, 16, 0)
			buffer.writef64(Block, 24, 0)
			buffer.writef64(Block, 32, 0)
			buffer.writef64(Block, 40, 0)
			buffer.writef64(Block, 48, 0)
			buffer.writef64(Block, 56, 0)
			buffer.copy(Block, 0, Message, 0, MessageLength)
		end

		if Length ~= CV_SIZE then
			return EmitOutput(InitialHashVector, Block, 0, MessageLength, RootFlags, Length)
		end

		local Output = buffer.create(CV_SIZE)
		CompressBlocks(InitialHashVector, Block, 0, 0, MessageLength, RootFlags, 1, Output)
		return Output
	end

	local BlockOffset, StateCounter, StackSize = 0, 0, 0
	if MessageLength > CHUNK_SIZE then
		BlockOffset, StateCounter, StackSize = ProcessChunks(InitialHashVector, Flags, Message, MessageLength)
	end

	local StateCv = STATE_CV_SCRATCH
	local StateStartFlag = CHUNK_START
	local Remaining = MessageLength - BlockOffset
	if Remaining > BLOCK_SIZE then
		local Count = (Remaining - 1) // BLOCK_SIZE
		CompressBlocks(
			InitialHashVector,
			Message,
			BlockOffset,
			StateCounter,
			BLOCK_SIZE,
			if Count == 1 then Flags + CHUNK_START else Flags,
			Count,
			StateCv
		)
		BlockOffset += Count * BLOCK_SIZE
		StateStartFlag = 0
	end

	local LastLength = MessageLength - BlockOffset
	local LastBlock: buffer
	local LastOffset: number
	if LastLength == BLOCK_SIZE then
		LastBlock = Message
		LastOffset = BlockOffset
	else
		LastBlock = PADDED_SCRATCH
		LastOffset = 0
		buffer.writef64(LastBlock, 0, 0)
		buffer.writef64(LastBlock, 8, 0)
		buffer.writef64(LastBlock, 16, 0)
		buffer.writef64(LastBlock, 24, 0)
		buffer.writef64(LastBlock, 32, 0)
		buffer.writef64(LastBlock, 40, 0)
		buffer.writef64(LastBlock, 48, 0)
		buffer.writef64(LastBlock, 56, 0)
		buffer.copy(LastBlock, 0, Message, BlockOffset, LastLength)
	end

	if StateCounter > 0 then
		local StateCvs = STACK_SCRATCH
		local MergeBlock = MERGE_BLOCK_SCRATCH
		local MergeCv = MERGE_CV_SCRATCH
		local FlagsParent = Flags + PARENT_FLAG
		local ChunkCv = if StateStartFlag == CHUNK_START then InitialHashVector else StateCv
		CompressBlocks(
			ChunkCv,
			LastBlock,
			LastOffset,
			StateCounter,
			LastLength,
			Flags + StateStartFlag + CHUNK_END,
			1,
			MergeCv
		)
		for Index = StackSize, 2, -1 do
			CopyCv(MergeBlock, 0, StateCvs, (Index - 1) * CV_SIZE)
			CopyCv(MergeBlock, CV_SIZE, MergeCv, 0)
			CompressBlocks(InitialHashVector, MergeBlock, 0, 0, BLOCK_SIZE, FlagsParent, 1, MergeCv)
		end

		local OutputBlock = OUTPUT_BLOCK_SCRATCH
		CopyCv(OutputBlock, 0, StateCvs, 0)
		CopyCv(OutputBlock, CV_SIZE, MergeCv, 0)
		return EmitOutput(InitialHashVector, OutputBlock, 0, BLOCK_SIZE, Flags + ROOT_FLAG + PARENT_FLAG, Length)
	end

	return EmitOutput(StateCv, LastBlock, LastOffset, LastLength, Flags + CHUNK_END + ROOT_FLAG, Length)
end

local KEYSTREAM_FLAGS = HASH_FLAG + SINGLE_ROOT_FLAGS

local function KeystreamInto(Key: buffer, OutPool: buffer, BlockCount: number): ()
	OutputBlocks(Key, ZERO_BLOCK, 0, KEYSTREAM_FLAGS, OutPool, 1, BlockCount)
	CompressBlocks(Key, ZERO_BLOCK, 0, 0, 0, KEYSTREAM_FLAGS, 1, Key)
end

local function ClearCaches(): ()
	buffer.fill(BLOCK_SCRATCH, 0, 0)
	buffer.fill(PAIR_SCRATCH, 0, 0)
	buffer.fill(OUTPUT_SCRATCH, 0, 0)
	buffer.fill(STACK_SCRATCH, 0, 0)
	buffer.fill(STATE_CV_SCRATCH, 0, 0)
	buffer.fill(LANE_CV_SCRATCH_B, 0, 0)
	buffer.fill(MERGE_BLOCK_SCRATCH, 0, 0)
	buffer.fill(MERGE_CV_SCRATCH, 0, 0)
	buffer.fill(PADDED_SCRATCH, 0, 0)
	buffer.fill(OUTPUT_BLOCK_SCRATCH, 0, 0)
end

Caches.Register(ClearCaches)

return table.freeze({
	ProcessMessage = ProcessMessage,
	KeystreamInto = KeystreamInto,
	INITIAL_VECTORS = INITIAL_VECTORS,
	HASH_FLAG = HASH_FLAG,
	DERIVE_CONTEXT_FLAG = DERIVE_CONTEXT_FLAG,
	DERIVE_MATERIAL_FLAG = DERIVE_MATERIAL_FLAG,
})
