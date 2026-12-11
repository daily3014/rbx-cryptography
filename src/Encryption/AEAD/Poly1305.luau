--!strict
--!optimize 2

--[=[
	Cryptography library: Poly1305

	Sizes:
		Key: 32 bytes
		Tag: 16 bytes

	Return type: buffer

	Layout notes:
		Uses unscaled 6x22-bit signed limbs (22, 22, 22, 22, 22, 20 = 130 bits,
		wrap factor 20) decoded via six overlapping readu32 loads so per-block
		scale multiplies are eliminated. Short inputs (< 512 B) use a 1-block
		loop with 2-pass parallel carry; larger inputs precompute r..r^8 in
		registers and run an 8-block batch (128 B/iter, staying under 57% of
		2^53) in ascending offset order with H added last (block 0) so the 7
		independent blocks overlap the previous carry chain with zero negative
		ARM64 offsets. Finalization is branchless and constant-time.

	Example usage:
		local Message = buffer.fromstring("Hello World")
		local Key = CSPRNG.RandomBytes(32)

		local Tag = Poly1305.Tag(Message, Key)
--]=]

local Caches = require("../../Caches")

local TAG_SIZE = 16
local BLOCK_SIZE = 16
local POLY1305_KEY_SIZE = 32
local HIGH_BIT_INT = 0x40000
local BATCH8_BYTES = 512

local CONTEXT: buffer = buffer.create(704)
local TAIL: buffer = buffer.create(16)

local Poly1305 = {}

local FormatTagError: (unknown, unknown) -> string
FormatTagError = function(Message: unknown, Key: unknown): string
	if Message == nil then
		return "Message cannot be nil"
	end
	if typeof(Message) ~= "buffer" then
		return `Message must be a buffer, got {typeof(Message)}`
	end
	if Key == nil then
		return "Key cannot be nil"
	end
	if typeof(Key) ~= "buffer" then
		return `Key must be a buffer, got {typeof(Key)}`
	end
	return `Key must be exactly {POLY1305_KEY_SIZE} bytes long, got {buffer.len(Key)} bytes`
end

@native
local function PreparePowers(
	Context: buffer,
	R0: number,
	R1: number,
	R2: number,
	R3: number,
	R4: number,
	R5: number,
	S1: number,
	S2: number,
	S3: number,
	S4: number,
	S5: number
): ()
	-- stylua: ignore start
	buffer.writef64(Context, 0, R0)
buffer.writef64(Context, 80, S5)
	buffer.writef64(Context, 8, R1)
buffer.writef64(Context, 16, R2)
buffer.writef64(Context, 24, R3)
	buffer.writef64(Context, 32, R4)
buffer.writef64(Context, 40, R5)
buffer.writef64(Context, 48, S1)
	buffer.writef64(Context, 56, S2)
buffer.writef64(Context, 64, S3)
buffer.writef64(Context, 72, S4)
	local H0, H1, H2, H3, H4, H5 = R0, R1, R2, R3, R4, R5
	for OutputOffset = 88, 616, 88 do
		local A0 = ((H0 * R0 + H1 * S5) + (H2 * S4 + H3 * S3)) + (H4 * S2 + H5 * S1); local A1 = ((H0 * R1 + H1 * R0) + (H2 * S5 + H3 * S4)) + (H4 * S3 + H5 * S2)
		local A2 = ((H0 * R2 + H1 * R1) + (H2 * R0 + H3 * S5)) + (H4 * S4 + H5 * S3); local A3 = ((H0 * R3 + H1 * R2) + (H2 * R1 + H3 * R0)) + (H4 * S5 + H5 * S4)
		local A4 = ((H0 * R4 + H1 * R3) + (H2 * R2 + H3 * R1)) + (H4 * R0 + H5 * S5); local A5 = ((H0 * R5 + H1 * R4) + (H2 * R3 + H3 * R2)) + (H4 * R1 + H5 * R0)
		local C0 = A0 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C1 = A1 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C2 = A2 + 3 * 2 ^ 73 - 3 * 2 ^ 73
		local C3 = A3 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C4 = A4 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C5 = A5 + 3 * 2 ^ 71 - 3 * 2 ^ 71
		local B0 = (A0 - C0) + C5 * (5 * 2 ^ -20); local B1 = (A1 - C1) + C0 * 2 ^ -22; local B2 = (A2 - C2) + C1 * 2 ^ -22
		local B3 = (A3 - C3) + C2 * 2 ^ -22; local B4 = (A4 - C4) + C3 * 2 ^ -22; local B5 = (A5 - C5) + C4 * 2 ^ -22
		local D0 = B0 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D1 = B1 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D2 = B2 + 3 * 2 ^ 73 - 3 * 2 ^ 73
		local D3 = B3 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D4 = B4 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D5 = B5 + 3 * 2 ^ 71 - 3 * 2 ^ 71
		H0 = (B0 - D0) + D5 * (5 * 2 ^ -20); H1 = (B1 - D1) + D0 * 2 ^ -22; H2 = (B2 - D2) + D1 * 2 ^ -22
		H3 = (B3 - D3) + D2 * 2 ^ -22; H4 = (B4 - D4) + D3 * 2 ^ -22; H5 = (B5 - D5) + D4 * 2 ^ -22
		buffer.writef64(Context, OutputOffset, H0); buffer.writef64(Context, OutputOffset + 80, H5 * 20) -- anchors base + upper bound for all 11 writes
		buffer.writef64(Context, OutputOffset + 8, H1); buffer.writef64(Context, OutputOffset + 16, H2); buffer.writef64(Context, OutputOffset + 24, H3)
		buffer.writef64(Context, OutputOffset + 32, H4); buffer.writef64(Context, OutputOffset + 40, H5); buffer.writef64(Context, OutputOffset + 48, H1 * 20)
		buffer.writef64(Context, OutputOffset + 56, H2 * 20); buffer.writef64(Context, OutputOffset + 64, H3 * 20); buffer.writef64(Context, OutputOffset + 72, H4 * 20)
	end
	-- stylua: ignore end
end

@native
local function CopyTail(Tail: buffer, Data: buffer, Offset: number, TailLength: number): ()
	buffer.writef64(Tail, 0, 0)
	buffer.writef64(Tail, 8, 0)
	local Position = 0
	if TailLength >= 8 then
		buffer.writef64(Tail, 0, buffer.readf64(Data, Offset))
		Position = 8
	end
	if TailLength - Position >= 4 then
		buffer.writeu32(Tail, Position, buffer.readu32(Data, Offset + Position))
		Position += 4
	end
	while Position < TailLength do
		buffer.writeu8(Tail, Position, buffer.readu8(Data, Offset + Position))
		Position += 1
	end
end

@native
local function AbsorbRegs(
	Data: buffer,
	Offset: number,
	EndOffset: number,
	HighBit: number,
	H0: number,
	H1: number,
	H2: number,
	H3: number,
	H4: number,
	H5: number,
	R0: number,
	R1: number,
	R2: number,
	R3: number,
	R4: number,
	R5: number,
	S1: number,
	S2: number,
	S3: number,
	S4: number,
	S5: number
): (number, number, number, number, number, number)
	-- stylua: ignore start
	for Position = Offset, EndOffset - 16, 16 do
		local X0 = H0 + bit32.band(buffer.readu32(Data, Position), 0x3fffff)
		local X1 = H1 + bit32.band(bit32.rshift(buffer.readu32(Data, Position + 2), 6), 0x3fffff)
		local X2 = H2 + bit32.band(bit32.rshift(buffer.readu32(Data, Position + 5), 4), 0x3fffff)
		local X3 = H3 + bit32.band(bit32.rshift(buffer.readu32(Data, Position + 8), 2), 0x3fffff)
		local X4 = H4 + bit32.band(buffer.readu32(Data, Position + 11), 0x3fffff)
		local X5 = H5 + bit32.bor(bit32.rshift(buffer.readu32(Data, Position + 12), 14), HighBit)
		local A0 = ((X0 * R0 + X1 * S5) + (X2 * S4 + X3 * S3)) + (X4 * S2 + X5 * S1); local A1 = ((X0 * R1 + X1 * R0) + (X2 * S5 + X3 * S4)) + (X4 * S3 + X5 * S2)
		local A2 = ((X0 * R2 + X1 * R1) + (X2 * R0 + X3 * S5)) + (X4 * S4 + X5 * S3); local A3 = ((X0 * R3 + X1 * R2) + (X2 * R1 + X3 * R0)) + (X4 * S5 + X5 * S4)
		local A4 = ((X0 * R4 + X1 * R3) + (X2 * R2 + X3 * R1)) + (X4 * R0 + X5 * S5); local A5 = ((X0 * R5 + X1 * R4) + (X2 * R3 + X3 * R2)) + (X4 * R1 + X5 * R0)
		local C0 = A0 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C1 = A1 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C2 = A2 + 3 * 2 ^ 73 - 3 * 2 ^ 73
		local C3 = A3 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C4 = A4 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C5 = A5 + 3 * 2 ^ 71 - 3 * 2 ^ 71
		local B0 = (A0 - C0) + C5 * (5 * 2 ^ -20); local B1 = (A1 - C1) + C0 * 2 ^ -22; local B2 = (A2 - C2) + C1 * 2 ^ -22
		local B3 = (A3 - C3) + C2 * 2 ^ -22; local B4 = (A4 - C4) + C3 * 2 ^ -22; local B5 = (A5 - C5) + C4 * 2 ^ -22
		local D0 = B0 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D1 = B1 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D2 = B2 + 3 * 2 ^ 73 - 3 * 2 ^ 73
		local D3 = B3 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D4 = B4 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D5 = B5 + 3 * 2 ^ 71 - 3 * 2 ^ 71
		H0 = (B0 - D0) + D5 * (5 * 2 ^ -20); H1 = (B1 - D1) + D0 * 2 ^ -22; H2 = (B2 - D2) + D1 * 2 ^ -22
		H3 = (B3 - D3) + D2 * 2 ^ -22; H4 = (B4 - D4) + D3 * 2 ^ -22; H5 = (B5 - D5) + D4 * 2 ^ -22
	end
	-- stylua: ignore end
	return H0, H1, H2, H3, H4, H5
end

@native
local function AbsorbBatch8(
	Context: buffer,
	Data: buffer,
	BatchBytes: number,
	H0: number,
	H1: number,
	H2: number,
	H3: number,
	H4: number,
	H5: number
): (number, number, number, number, number, number)
	-- stylua: ignore start
	for Position = 0, BatchBytes - 128, 128 do
		local A0, A1, A2, A3, A4, A5 = 0, 0, 0, 0, 0, 0
		local _ = buffer.readu32(Data, Position) -- anchors positive base so blocks 1..7 emit zero negative offsets
		do
			local X0 = bit32.band(buffer.readu32(Data, Position + 16), 0x3fffff); local X1 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 16 + 2), 6), 0x3fffff); local X2 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 16 + 5), 4), 0x3fffff)
			local X3 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 16 + 8), 2), 0x3fffff); local X4 = bit32.band(buffer.readu32(Data, Position + 16 + 11), 0x3fffff); local X5 = bit32.bor(bit32.rshift(buffer.readu32(Data, Position + 16 + 12), 14), 0x40000)
			local P0, P1, P2, P3, P4, P5 = buffer.readf64(Context, 528), buffer.readf64(Context, 536), buffer.readf64(Context, 544), buffer.readf64(Context, 552), buffer.readf64(Context, 560), buffer.readf64(Context, 568)
			local S1, S2, S3, S4, S5 = buffer.readf64(Context, 576), buffer.readf64(Context, 584), buffer.readf64(Context, 592), buffer.readf64(Context, 600), buffer.readf64(Context, 608)
			A0 = ((X0 * P0 + X1 * S5) + (X2 * S4 + X3 * S3)) + (X4 * S2 + X5 * S1); A1 = ((X0 * P1 + X1 * P0) + (X2 * S5 + X3 * S4)) + (X4 * S3 + X5 * S2)
			A2 = ((X0 * P2 + X1 * P1) + (X2 * P0 + X3 * S5)) + (X4 * S4 + X5 * S3); A3 = ((X0 * P3 + X1 * P2) + (X2 * P1 + X3 * P0)) + (X4 * S5 + X5 * S4)
			A4 = ((X0 * P4 + X1 * P3) + (X2 * P2 + X3 * P1)) + (X4 * P0 + X5 * S5); A5 = ((X0 * P5 + X1 * P4) + (X2 * P3 + X3 * P2)) + (X4 * P1 + X5 * P0)
		end
		do
			local X0 = bit32.band(buffer.readu32(Data, Position + 32), 0x3fffff); local X1 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 32 + 2), 6), 0x3fffff); local X2 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 32 + 5), 4), 0x3fffff)
			local X3 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 32 + 8), 2), 0x3fffff); local X4 = bit32.band(buffer.readu32(Data, Position + 32 + 11), 0x3fffff); local X5 = bit32.bor(bit32.rshift(buffer.readu32(Data, Position + 32 + 12), 14), 0x40000)
			local P0, P1, P2, P3, P4, P5 = buffer.readf64(Context, 440), buffer.readf64(Context, 448), buffer.readf64(Context, 456), buffer.readf64(Context, 464), buffer.readf64(Context, 472), buffer.readf64(Context, 480)
			local S1, S2, S3, S4, S5 = buffer.readf64(Context, 488), buffer.readf64(Context, 496), buffer.readf64(Context, 504), buffer.readf64(Context, 512), buffer.readf64(Context, 520)
			A0 += ((X0 * P0 + X1 * S5) + (X2 * S4 + X3 * S3)) + (X4 * S2 + X5 * S1); A1 += ((X0 * P1 + X1 * P0) + (X2 * S5 + X3 * S4)) + (X4 * S3 + X5 * S2)
			A2 += ((X0 * P2 + X1 * P1) + (X2 * P0 + X3 * S5)) + (X4 * S4 + X5 * S3); A3 += ((X0 * P3 + X1 * P2) + (X2 * P1 + X3 * P0)) + (X4 * S5 + X5 * S4)
			A4 += ((X0 * P4 + X1 * P3) + (X2 * P2 + X3 * P1)) + (X4 * P0 + X5 * S5); A5 += ((X0 * P5 + X1 * P4) + (X2 * P3 + X3 * P2)) + (X4 * P1 + X5 * P0)
		end
		do
			local X0 = bit32.band(buffer.readu32(Data, Position + 48), 0x3fffff); local X1 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 48 + 2), 6), 0x3fffff); local X2 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 48 + 5), 4), 0x3fffff)
			local X3 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 48 + 8), 2), 0x3fffff); local X4 = bit32.band(buffer.readu32(Data, Position + 48 + 11), 0x3fffff); local X5 = bit32.bor(bit32.rshift(buffer.readu32(Data, Position + 48 + 12), 14), 0x40000)
			local P0, P1, P2, P3, P4, P5 = buffer.readf64(Context, 352), buffer.readf64(Context, 360), buffer.readf64(Context, 368), buffer.readf64(Context, 376), buffer.readf64(Context, 384), buffer.readf64(Context, 392)
			local S1, S2, S3, S4, S5 = buffer.readf64(Context, 400), buffer.readf64(Context, 408), buffer.readf64(Context, 416), buffer.readf64(Context, 424), buffer.readf64(Context, 432)
			A0 += ((X0 * P0 + X1 * S5) + (X2 * S4 + X3 * S3)) + (X4 * S2 + X5 * S1); A1 += ((X0 * P1 + X1 * P0) + (X2 * S5 + X3 * S4)) + (X4 * S3 + X5 * S2)
			A2 += ((X0 * P2 + X1 * P1) + (X2 * P0 + X3 * S5)) + (X4 * S4 + X5 * S3); A3 += ((X0 * P3 + X1 * P2) + (X2 * P1 + X3 * P0)) + (X4 * S5 + X5 * S4)
			A4 += ((X0 * P4 + X1 * P3) + (X2 * P2 + X3 * P1)) + (X4 * P0 + X5 * S5); A5 += ((X0 * P5 + X1 * P4) + (X2 * P3 + X3 * P2)) + (X4 * P1 + X5 * P0)
		end
		do
			local X0 = bit32.band(buffer.readu32(Data, Position + 64), 0x3fffff); local X1 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 64 + 2), 6), 0x3fffff); local X2 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 64 + 5), 4), 0x3fffff)
			local X3 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 64 + 8), 2), 0x3fffff); local X4 = bit32.band(buffer.readu32(Data, Position + 64 + 11), 0x3fffff); local X5 = bit32.bor(bit32.rshift(buffer.readu32(Data, Position + 64 + 12), 14), 0x40000)
			local P0, P1, P2, P3, P4, P5 = buffer.readf64(Context, 264), buffer.readf64(Context, 272), buffer.readf64(Context, 280), buffer.readf64(Context, 288), buffer.readf64(Context, 296), buffer.readf64(Context, 304)
			local S1, S2, S3, S4, S5 = buffer.readf64(Context, 312), buffer.readf64(Context, 320), buffer.readf64(Context, 328), buffer.readf64(Context, 336), buffer.readf64(Context, 344)
			A0 += ((X0 * P0 + X1 * S5) + (X2 * S4 + X3 * S3)) + (X4 * S2 + X5 * S1); A1 += ((X0 * P1 + X1 * P0) + (X2 * S5 + X3 * S4)) + (X4 * S3 + X5 * S2)
			A2 += ((X0 * P2 + X1 * P1) + (X2 * P0 + X3 * S5)) + (X4 * S4 + X5 * S3); A3 += ((X0 * P3 + X1 * P2) + (X2 * P1 + X3 * P0)) + (X4 * S5 + X5 * S4)
			A4 += ((X0 * P4 + X1 * P3) + (X2 * P2 + X3 * P1)) + (X4 * P0 + X5 * S5); A5 += ((X0 * P5 + X1 * P4) + (X2 * P3 + X3 * P2)) + (X4 * P1 + X5 * P0)
		end
		do
			local X0 = bit32.band(buffer.readu32(Data, Position + 80), 0x3fffff); local X1 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 80 + 2), 6), 0x3fffff); local X2 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 80 + 5), 4), 0x3fffff)
			local X3 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 80 + 8), 2), 0x3fffff); local X4 = bit32.band(buffer.readu32(Data, Position + 80 + 11), 0x3fffff); local X5 = bit32.bor(bit32.rshift(buffer.readu32(Data, Position + 80 + 12), 14), 0x40000)
			local P0, P1, P2, P3, P4, P5 = buffer.readf64(Context, 176), buffer.readf64(Context, 184), buffer.readf64(Context, 192), buffer.readf64(Context, 200), buffer.readf64(Context, 208), buffer.readf64(Context, 216)
			local S1, S2, S3, S4, S5 = buffer.readf64(Context, 224), buffer.readf64(Context, 232), buffer.readf64(Context, 240), buffer.readf64(Context, 248), buffer.readf64(Context, 256)
			A0 += ((X0 * P0 + X1 * S5) + (X2 * S4 + X3 * S3)) + (X4 * S2 + X5 * S1); A1 += ((X0 * P1 + X1 * P0) + (X2 * S5 + X3 * S4)) + (X4 * S3 + X5 * S2)
			A2 += ((X0 * P2 + X1 * P1) + (X2 * P0 + X3 * S5)) + (X4 * S4 + X5 * S3); A3 += ((X0 * P3 + X1 * P2) + (X2 * P1 + X3 * P0)) + (X4 * S5 + X5 * S4)
			A4 += ((X0 * P4 + X1 * P3) + (X2 * P2 + X3 * P1)) + (X4 * P0 + X5 * S5); A5 += ((X0 * P5 + X1 * P4) + (X2 * P3 + X3 * P2)) + (X4 * P1 + X5 * P0)
		end
		do
			local X0 = bit32.band(buffer.readu32(Data, Position + 96), 0x3fffff); local X1 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 96 + 2), 6), 0x3fffff); local X2 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 96 + 5), 4), 0x3fffff)
			local X3 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 96 + 8), 2), 0x3fffff); local X4 = bit32.band(buffer.readu32(Data, Position + 96 + 11), 0x3fffff); local X5 = bit32.bor(bit32.rshift(buffer.readu32(Data, Position + 96 + 12), 14), 0x40000)
			local P0, P1, P2, P3, P4, P5 = buffer.readf64(Context, 88), buffer.readf64(Context, 96), buffer.readf64(Context, 104), buffer.readf64(Context, 112), buffer.readf64(Context, 120), buffer.readf64(Context, 128)
			local S1, S2, S3, S4, S5 = buffer.readf64(Context, 136), buffer.readf64(Context, 144), buffer.readf64(Context, 152), buffer.readf64(Context, 160), buffer.readf64(Context, 168)
			A0 += ((X0 * P0 + X1 * S5) + (X2 * S4 + X3 * S3)) + (X4 * S2 + X5 * S1); A1 += ((X0 * P1 + X1 * P0) + (X2 * S5 + X3 * S4)) + (X4 * S3 + X5 * S2)
			A2 += ((X0 * P2 + X1 * P1) + (X2 * P0 + X3 * S5)) + (X4 * S4 + X5 * S3); A3 += ((X0 * P3 + X1 * P2) + (X2 * P1 + X3 * P0)) + (X4 * S5 + X5 * S4)
			A4 += ((X0 * P4 + X1 * P3) + (X2 * P2 + X3 * P1)) + (X4 * P0 + X5 * S5); A5 += ((X0 * P5 + X1 * P4) + (X2 * P3 + X3 * P2)) + (X4 * P1 + X5 * P0)
		end
		do
			local X0 = bit32.band(buffer.readu32(Data, Position + 112), 0x3fffff); local X1 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 112 + 2), 6), 0x3fffff); local X2 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 112 + 5), 4), 0x3fffff)
			local X3 = bit32.band(bit32.rshift(buffer.readu32(Data, Position + 112 + 8), 2), 0x3fffff); local X4 = bit32.band(buffer.readu32(Data, Position + 112 + 11), 0x3fffff); local X5 = bit32.bor(bit32.rshift(buffer.readu32(Data, Position + 112 + 12), 14), 0x40000)
			local P0, P1, P2, P3, P4, P5 = buffer.readf64(Context, 0), buffer.readf64(Context, 8), buffer.readf64(Context, 16), buffer.readf64(Context, 24), buffer.readf64(Context, 32), buffer.readf64(Context, 40)
			local S1, S2, S3, S4, S5 = buffer.readf64(Context, 48), buffer.readf64(Context, 56), buffer.readf64(Context, 64), buffer.readf64(Context, 72), buffer.readf64(Context, 80)
			A0 += ((X0 * P0 + X1 * S5) + (X2 * S4 + X3 * S3)) + (X4 * S2 + X5 * S1); A1 += ((X0 * P1 + X1 * P0) + (X2 * S5 + X3 * S4)) + (X4 * S3 + X5 * S2)
			A2 += ((X0 * P2 + X1 * P1) + (X2 * P0 + X3 * S5)) + (X4 * S4 + X5 * S3); A3 += ((X0 * P3 + X1 * P2) + (X2 * P1 + X3 * P0)) + (X4 * S5 + X5 * S4)
			A4 += ((X0 * P4 + X1 * P3) + (X2 * P2 + X3 * P1)) + (X4 * P0 + X5 * S5); A5 += ((X0 * P5 + X1 * P4) + (X2 * P3 + X3 * P2)) + (X4 * P1 + X5 * P0)
		end
		do
			local X0 = H0 + bit32.band(buffer.readu32(Data, Position), 0x3fffff); local X1 = H1 + bit32.band(bit32.rshift(buffer.readu32(Data, Position + 2), 6), 0x3fffff); local X2 = H2 + bit32.band(bit32.rshift(buffer.readu32(Data, Position + 5), 4), 0x3fffff)
			local X3 = H3 + bit32.band(bit32.rshift(buffer.readu32(Data, Position + 8), 2), 0x3fffff); local X4 = H4 + bit32.band(buffer.readu32(Data, Position + 11), 0x3fffff); local X5 = H5 + bit32.bor(bit32.rshift(buffer.readu32(Data, Position + 12), 14), 0x40000)
			local P0, P1, P2, P3, P4, P5 = buffer.readf64(Context, 616), buffer.readf64(Context, 624), buffer.readf64(Context, 632), buffer.readf64(Context, 640), buffer.readf64(Context, 648), buffer.readf64(Context, 656)
			local S1, S2, S3, S4, S5 = buffer.readf64(Context, 664), buffer.readf64(Context, 672), buffer.readf64(Context, 680), buffer.readf64(Context, 688), buffer.readf64(Context, 696)
			A0 += ((X0 * P0 + X1 * S5) + (X2 * S4 + X3 * S3)) + (X4 * S2 + X5 * S1); A1 += ((X0 * P1 + X1 * P0) + (X2 * S5 + X3 * S4)) + (X4 * S3 + X5 * S2)
			A2 += ((X0 * P2 + X1 * P1) + (X2 * P0 + X3 * S5)) + (X4 * S4 + X5 * S3); A3 += ((X0 * P3 + X1 * P2) + (X2 * P1 + X3 * P0)) + (X4 * S5 + X5 * S4)
			A4 += ((X0 * P4 + X1 * P3) + (X2 * P2 + X3 * P1)) + (X4 * P0 + X5 * S5); A5 += ((X0 * P5 + X1 * P4) + (X2 * P3 + X3 * P2)) + (X4 * P1 + X5 * P0)
		end
		local C0 = A0 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C3 = A3 + 3 * 2 ^ 73 - 3 * 2 ^ 73
		H0 = A0 - C0; H3 = A3 - C3; A1 += C0 * 2 ^ -22; A4 += C3 * 2 ^ -22
		local C1 = A1 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C4 = A4 + 3 * 2 ^ 73 - 3 * 2 ^ 73
		H1 = A1 - C1; H4 = A4 - C4; A2 += C1 * 2 ^ -22; A5 += C4 * 2 ^ -22
		local C2 = A2 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C5 = A5 + 3 * 2 ^ 71 - 3 * 2 ^ 71
		H2 = A2 - C2; H5 = A5 - C5; H0 += C5 * (5 * 2 ^ -20); H3 += C2 * 2 ^ -22
		local D0 = H0 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D3 = H3 + 3 * 2 ^ 73 - 3 * 2 ^ 73
		H0 -= D0; H3 -= D3; H1 += D0 * 2 ^ -22; H4 += D3 * 2 ^ -22
	end
	-- stylua: ignore end
	return H0, H1, H2, H3, H4, H5
end

@native
local function AbsorbLarge(
	Data: buffer,
	FullBytes: number,
	PowersReady: boolean,
	H0: number,
	H1: number,
	H2: number,
	H3: number,
	H4: number,
	H5: number,
	R0: number,
	R1: number,
	R2: number,
	R3: number,
	R4: number,
	R5: number,
	S1: number,
	S2: number,
	S3: number,
	S4: number,
	S5: number
): (boolean, number, number, number, number, number, number)
	if not PowersReady then
		PreparePowers(CONTEXT, R0, R1, R2, R3, R4, R5, S1, S2, S3, S4, S5)
		PowersReady = true
	end
	local BatchBytes = bit32.band(FullBytes, 0xffffff80)
	H0, H1, H2, H3, H4, H5 = AbsorbBatch8(CONTEXT, Data, BatchBytes, H0, H1, H2, H3, H4, H5)
	if BatchBytes < FullBytes then
		H0, H1, H2, H3, H4, H5 = AbsorbRegs(
			Data,
			BatchBytes,
			FullBytes,
			HIGH_BIT_INT,
			H0,
			H1,
			H2,
			H3,
			H4,
			H5,
			R0,
			R1,
			R2,
			R3,
			R4,
			R5,
			S1,
			S2,
			S3,
			S4,
			S5
		)
	end
	return PowersReady, H0, H1, H2, H3, H4, H5
end

@native
local function AeadHash(Key: buffer, AdditionalData: buffer?, Ciphertext: buffer): (number, number, number, number)
	local AadLength = if AdditionalData then buffer.len(AdditionalData) else 0
	local CiphertextLength: number = buffer.len(Ciphertext)
	local KW0 = bit32.band(buffer.readu32(Key, 0), 0x0fffffff)
	local KW1 = bit32.band(buffer.readu32(Key, 4), 0x0ffffffc)
	local KW2 = bit32.band(buffer.readu32(Key, 8), 0x0ffffffc)
	local KW3 = bit32.band(buffer.readu32(Key, 12), 0x0ffffffc)
	local KA0 = bit32.band(KW0, 0x3fffff)
	local KA1 = bit32.bor(bit32.rshift(KW0, 22), bit32.lshift(bit32.band(KW1, 0xfff), 10))
	local KA2 = bit32.bor(bit32.rshift(KW1, 12), bit32.lshift(bit32.band(KW2, 3), 20))
	local KA3 = bit32.band(bit32.rshift(KW2, 2), 0x3fffff)
	local KA4 = bit32.bor(bit32.rshift(KW2, 24), bit32.lshift(bit32.band(KW3, 0x3fff), 8))
	local KA5 = bit32.rshift(KW3, 14)
	local KC0 = KA0 + 3 * 2 ^ 73 - 3 * 2 ^ 73
	local KC1 = KA1 + 3 * 2 ^ 73 - 3 * 2 ^ 73
	local KC2 = KA2 + 3 * 2 ^ 73 - 3 * 2 ^ 73
	local KC3 = KA3 + 3 * 2 ^ 73 - 3 * 2 ^ 73
	local KC4 = KA4 + 3 * 2 ^ 73 - 3 * 2 ^ 73
	local R0 = KA0 - KC0
	local R1 = (KA1 - KC1) + KC0 * 2 ^ -22
	local R2 = (KA2 - KC2) + KC1 * 2 ^ -22
	local R3 = (KA3 - KC3) + KC2 * 2 ^ -22
	local R4 = (KA4 - KC4) + KC3 * 2 ^ -22
	local R5 = KA5 + KC4 * 2 ^ -22
	local S1, S2, S3, S4, S5 = R1 * 20, R2 * 20, R3 * 20, R4 * 20, R5 * 20
	local H0, H1, H2, H3, H4, H5 = 0, 0, 0, 0, 0, 0
	local PowersReady = false

	if AdditionalData and AadLength > 0 then
		local TailLength = bit32.band(AadLength, 15)
		local FullBytes = AadLength - TailLength
		if FullBytes >= BATCH8_BYTES then
			PowersReady, H0, H1, H2, H3, H4, H5 = AbsorbLarge(
				AdditionalData,
				FullBytes,
				PowersReady,
				H0,
				H1,
				H2,
				H3,
				H4,
				H5,
				R0,
				R1,
				R2,
				R3,
				R4,
				R5,
				S1,
				S2,
				S3,
				S4,
				S5
			)
		elseif FullBytes > 0 then
			H0, H1, H2, H3, H4, H5 = AbsorbRegs(
				AdditionalData,
				0,
				FullBytes,
				HIGH_BIT_INT,
				H0,
				H1,
				H2,
				H3,
				H4,
				H5,
				R0,
				R1,
				R2,
				R3,
				R4,
				R5,
				S1,
				S2,
				S3,
				S4,
				S5
			)
		end
		if TailLength > 0 then
			local Tail: buffer = TAIL
			CopyTail(Tail, AdditionalData, FullBytes, TailLength)
			H0, H1, H2, H3, H4, H5 = AbsorbRegs(
				Tail,
				0,
				BLOCK_SIZE,
				HIGH_BIT_INT,
				H0,
				H1,
				H2,
				H3,
				H4,
				H5,
				R0,
				R1,
				R2,
				R3,
				R4,
				R5,
				S1,
				S2,
				S3,
				S4,
				S5
			)
		end
	end

	if CiphertextLength > 0 then
		local TailLength = bit32.band(CiphertextLength, 15)
		local FullBytes = CiphertextLength - TailLength
		if FullBytes >= BATCH8_BYTES then
			PowersReady, H0, H1, H2, H3, H4, H5 = AbsorbLarge(
				Ciphertext,
				FullBytes,
				PowersReady,
				H0,
				H1,
				H2,
				H3,
				H4,
				H5,
				R0,
				R1,
				R2,
				R3,
				R4,
				R5,
				S1,
				S2,
				S3,
				S4,
				S5
			)
		elseif FullBytes > 0 then
			-- stylua: ignore start
			for Position = 0, FullBytes - 16, 16 do
				local X0 = H0 + bit32.band(buffer.readu32(Ciphertext, Position), 0x3fffff)
				local X1 = H1 + bit32.band(bit32.rshift(buffer.readu32(Ciphertext, Position + 2), 6), 0x3fffff)
				local X2 = H2 + bit32.band(bit32.rshift(buffer.readu32(Ciphertext, Position + 5), 4), 0x3fffff)
				local X3 = H3 + bit32.band(bit32.rshift(buffer.readu32(Ciphertext, Position + 8), 2), 0x3fffff)
				local X4 = H4 + bit32.band(buffer.readu32(Ciphertext, Position + 11), 0x3fffff)
				local X5 = H5 + bit32.bor(bit32.rshift(buffer.readu32(Ciphertext, Position + 12), 14), HIGH_BIT_INT)
				local A0 = ((X0 * R0 + X1 * S5) + (X2 * S4 + X3 * S3)) + (X4 * S2 + X5 * S1); local A1 = ((X0 * R1 + X1 * R0) + (X2 * S5 + X3 * S4)) + (X4 * S3 + X5 * S2)
				local A2 = ((X0 * R2 + X1 * R1) + (X2 * R0 + X3 * S5)) + (X4 * S4 + X5 * S3); local A3 = ((X0 * R3 + X1 * R2) + (X2 * R1 + X3 * R0)) + (X4 * S5 + X5 * S4)
				local A4 = ((X0 * R4 + X1 * R3) + (X2 * R2 + X3 * R1)) + (X4 * R0 + X5 * S5); local A5 = ((X0 * R5 + X1 * R4) + (X2 * R3 + X3 * R2)) + (X4 * R1 + X5 * R0)
				local C0 = A0 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C1 = A1 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C2 = A2 + 3 * 2 ^ 73 - 3 * 2 ^ 73
				local C3 = A3 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C4 = A4 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C5 = A5 + 3 * 2 ^ 71 - 3 * 2 ^ 71
				local B0 = (A0 - C0) + C5 * (5 * 2 ^ -20); local B1 = (A1 - C1) + C0 * 2 ^ -22; local B2 = (A2 - C2) + C1 * 2 ^ -22
				local B3 = (A3 - C3) + C2 * 2 ^ -22; local B4 = (A4 - C4) + C3 * 2 ^ -22; local B5 = (A5 - C5) + C4 * 2 ^ -22
				local D0 = B0 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D1 = B1 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D2 = B2 + 3 * 2 ^ 73 - 3 * 2 ^ 73
				local D3 = B3 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D4 = B4 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D5 = B5 + 3 * 2 ^ 71 - 3 * 2 ^ 71
				H0 = (B0 - D0) + D5 * (5 * 2 ^ -20); H1 = (B1 - D1) + D0 * 2 ^ -22; H2 = (B2 - D2) + D1 * 2 ^ -22
				H3 = (B3 - D3) + D2 * 2 ^ -22; H4 = (B4 - D4) + D3 * 2 ^ -22; H5 = (B5 - D5) + D4 * 2 ^ -22
			end
			-- stylua: ignore end
		end
		if TailLength > 0 then
			local Tail: buffer = TAIL
			CopyTail(Tail, Ciphertext, FullBytes, TailLength)
			H0, H1, H2, H3, H4, H5 = AbsorbRegs(
				Tail,
				0,
				BLOCK_SIZE,
				HIGH_BIT_INT,
				H0,
				H1,
				H2,
				H3,
				H4,
				H5,
				R0,
				R1,
				R2,
				R3,
				R4,
				R5,
				S1,
				S2,
				S3,
				S4,
				S5
			)
		end
	end

	-- stylua: ignore start
	do
		local X0 = H0 + bit32.band(AadLength, 0x3fffff)
		local X1 = H1 + bit32.rshift(AadLength, 22)
		local X2 = H2 + bit32.lshift(bit32.band(CiphertextLength, 3), 20)
		local X3 = H3 + bit32.band(bit32.rshift(CiphertextLength, 2), 0x3fffff)
		local X4 = H4 + bit32.rshift(CiphertextLength, 24)
		local X5 = H5 + HIGH_BIT_INT
		local A0 = ((X0 * R0 + X1 * S5) + (X2 * S4 + X3 * S3)) + (X4 * S2 + X5 * S1); local A1 = ((X0 * R1 + X1 * R0) + (X2 * S5 + X3 * S4)) + (X4 * S3 + X5 * S2)
		local A2 = ((X0 * R2 + X1 * R1) + (X2 * R0 + X3 * S5)) + (X4 * S4 + X5 * S3); local A3 = ((X0 * R3 + X1 * R2) + (X2 * R1 + X3 * R0)) + (X4 * S5 + X5 * S4)
		local A4 = ((X0 * R4 + X1 * R3) + (X2 * R2 + X3 * R1)) + (X4 * R0 + X5 * S5); local A5 = ((X0 * R5 + X1 * R4) + (X2 * R3 + X3 * R2)) + (X4 * R1 + X5 * R0)
		local C0 = A0 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C1 = A1 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C2 = A2 + 3 * 2 ^ 73 - 3 * 2 ^ 73
		local C3 = A3 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C4 = A4 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C5 = A5 + 3 * 2 ^ 71 - 3 * 2 ^ 71
		local B0 = (A0 - C0) + C5 * (5 * 2 ^ -20); local B1 = (A1 - C1) + C0 * 2 ^ -22; local B2 = (A2 - C2) + C1 * 2 ^ -22
		local B3 = (A3 - C3) + C2 * 2 ^ -22; local B4 = (A4 - C4) + C3 * 2 ^ -22; local B5 = (A5 - C5) + C4 * 2 ^ -22
		local D0 = B0 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D1 = B1 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D2 = B2 + 3 * 2 ^ 73 - 3 * 2 ^ 73
		local D3 = B3 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D4 = B4 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D5 = B5 + 3 * 2 ^ 71 - 3 * 2 ^ 71
		H0 = (B0 - D0) + D5 * (5 * 2 ^ -20); H1 = (B1 - D1) + D0 * 2 ^ -22; H2 = (B2 - D2) + D1 * 2 ^ -22
		H3 = (B3 - D3) + D2 * 2 ^ -22; H4 = (B4 - D4) + D3 * 2 ^ -22; H5 = (B5 - D5) + D4 * 2 ^ -22
	end
	-- stylua: ignore end

	local T0 = H0 + H1 * 2 ^ 22
	local C0 = math.floor(T0 * 2 ^ -32)
	local T1 = C0 + H2 * 2 ^ 12
	local C1 = math.floor(T1 * 2 ^ -32)
	local T2 = C1 + H3 * 4 + H4 * 2 ^ 24
	local C2 = math.floor(T2 * 2 ^ -32)
	local T3 = C2 + H5 * 2 ^ 14
	local Top = math.floor(T3 * 2 ^ -32)
	local F0 = (T0 - C0 * 2 ^ 32) + math.floor(Top * 0.25) * 5 + buffer.readu32(Key, 16)
	local W0 = bit32.bor(F0, 0)
	local F1 = (T1 - C1 * 2 ^ 32) + buffer.readu32(Key, 20) + math.floor(F0 * 2 ^ -32)
	local W1 = bit32.bor(F1, 0)
	local F2 = (T2 - C2 * 2 ^ 32) + buffer.readu32(Key, 24) + math.floor(F1 * 2 ^ -32)
	local W2 = bit32.bor(F2, 0)
	local W3 = bit32.bor((T3 - Top * 2 ^ 32) + buffer.readu32(Key, 28) + math.floor(F2 * 2 ^ -32), 0)
	return W0, W1, W2, W3
end

@native
function Poly1305.Tag(Message: buffer, Key: buffer): buffer
	if typeof(Message) ~= "buffer" or typeof(Key) ~= "buffer" or buffer.len(Key) ~= POLY1305_KEY_SIZE then
		error(FormatTagError(Message, Key), 2)
	end

	local Length: number = buffer.len(Message)
	local TailLength = bit32.band(Length, 15)
	local FullBytes = Length - TailLength
	local KW0 = bit32.band(buffer.readu32(Key, 0), 0x0fffffff)
	local KW1 = bit32.band(buffer.readu32(Key, 4), 0x0ffffffc)
	local KW2 = bit32.band(buffer.readu32(Key, 8), 0x0ffffffc)
	local KW3 = bit32.band(buffer.readu32(Key, 12), 0x0ffffffc)
	local KA0 = bit32.band(KW0, 0x3fffff)
	local KA1 = bit32.bor(bit32.rshift(KW0, 22), bit32.lshift(bit32.band(KW1, 0xfff), 10))
	local KA2 = bit32.bor(bit32.rshift(KW1, 12), bit32.lshift(bit32.band(KW2, 3), 20))
	local KA3 = bit32.band(bit32.rshift(KW2, 2), 0x3fffff)
	local KA4 = bit32.bor(bit32.rshift(KW2, 24), bit32.lshift(bit32.band(KW3, 0x3fff), 8))
	local KA5 = bit32.rshift(KW3, 14)
	local KC0 = KA0 + 3 * 2 ^ 73 - 3 * 2 ^ 73
	local KC1 = KA1 + 3 * 2 ^ 73 - 3 * 2 ^ 73
	local KC2 = KA2 + 3 * 2 ^ 73 - 3 * 2 ^ 73
	local KC3 = KA3 + 3 * 2 ^ 73 - 3 * 2 ^ 73
	local KC4 = KA4 + 3 * 2 ^ 73 - 3 * 2 ^ 73
	local R0 = KA0 - KC0
	local R1 = (KA1 - KC1) + KC0 * 2 ^ -22
	local R2 = (KA2 - KC2) + KC1 * 2 ^ -22
	local R3 = (KA3 - KC3) + KC2 * 2 ^ -22
	local R4 = (KA4 - KC4) + KC3 * 2 ^ -22
	local R5 = KA5 + KC4 * 2 ^ -22
	local S1, S2, S3, S4, S5 = R1 * 20, R2 * 20, R3 * 20, R4 * 20, R5 * 20
	local H0, H1, H2, H3, H4, H5 = 0, 0, 0, 0, 0, 0

	if FullBytes >= BATCH8_BYTES then
		local _
		_, H0, H1, H2, H3, H4, H5 =
			AbsorbLarge(Message, FullBytes, false, H0, H1, H2, H3, H4, H5, R0, R1, R2, R3, R4, R5, S1, S2, S3, S4, S5)
	elseif FullBytes > 0 then
		-- stylua: ignore start
		for Position = 0, FullBytes - 16, 16 do
			local X0 = H0 + bit32.band(buffer.readu32(Message, Position), 0x3fffff)
			local X1 = H1 + bit32.band(bit32.rshift(buffer.readu32(Message, Position + 2), 6), 0x3fffff)
			local X2 = H2 + bit32.band(bit32.rshift(buffer.readu32(Message, Position + 5), 4), 0x3fffff)
			local X3 = H3 + bit32.band(bit32.rshift(buffer.readu32(Message, Position + 8), 2), 0x3fffff)
			local X4 = H4 + bit32.band(buffer.readu32(Message, Position + 11), 0x3fffff)
			local X5 = H5 + bit32.bor(bit32.rshift(buffer.readu32(Message, Position + 12), 14), HIGH_BIT_INT)
			local A0 = ((X0 * R0 + X1 * S5) + (X2 * S4 + X3 * S3)) + (X4 * S2 + X5 * S1); local A1 = ((X0 * R1 + X1 * R0) + (X2 * S5 + X3 * S4)) + (X4 * S3 + X5 * S2)
			local A2 = ((X0 * R2 + X1 * R1) + (X2 * R0 + X3 * S5)) + (X4 * S4 + X5 * S3); local A3 = ((X0 * R3 + X1 * R2) + (X2 * R1 + X3 * R0)) + (X4 * S5 + X5 * S4)
			local A4 = ((X0 * R4 + X1 * R3) + (X2 * R2 + X3 * R1)) + (X4 * R0 + X5 * S5); local A5 = ((X0 * R5 + X1 * R4) + (X2 * R3 + X3 * R2)) + (X4 * R1 + X5 * R0)
			local C0 = A0 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C1 = A1 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C2 = A2 + 3 * 2 ^ 73 - 3 * 2 ^ 73
			local C3 = A3 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C4 = A4 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local C5 = A5 + 3 * 2 ^ 71 - 3 * 2 ^ 71
			local B0 = (A0 - C0) + C5 * (5 * 2 ^ -20); local B1 = (A1 - C1) + C0 * 2 ^ -22; local B2 = (A2 - C2) + C1 * 2 ^ -22
			local B3 = (A3 - C3) + C2 * 2 ^ -22; local B4 = (A4 - C4) + C3 * 2 ^ -22; local B5 = (A5 - C5) + C4 * 2 ^ -22
			local D0 = B0 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D1 = B1 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D2 = B2 + 3 * 2 ^ 73 - 3 * 2 ^ 73
			local D3 = B3 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D4 = B4 + 3 * 2 ^ 73 - 3 * 2 ^ 73; local D5 = B5 + 3 * 2 ^ 71 - 3 * 2 ^ 71
			H0 = (B0 - D0) + D5 * (5 * 2 ^ -20); H1 = (B1 - D1) + D0 * 2 ^ -22; H2 = (B2 - D2) + D1 * 2 ^ -22
			H3 = (B3 - D3) + D2 * 2 ^ -22; H4 = (B4 - D4) + D3 * 2 ^ -22; H5 = (B5 - D5) + D4 * 2 ^ -22
		end
		-- stylua: ignore end
	end

	if TailLength > 0 then
		local Tail: buffer = TAIL
		CopyTail(Tail, Message, FullBytes, TailLength)
		buffer.writeu8(Tail, TailLength, 1)
		H0, H1, H2, H3, H4, H5 =
			AbsorbRegs(Tail, 0, BLOCK_SIZE, 0, H0, H1, H2, H3, H4, H5, R0, R1, R2, R3, R4, R5, S1, S2, S3, S4, S5)
	end

	local T0 = H0 + H1 * 2 ^ 22
	local C0 = math.floor(T0 * 2 ^ -32)
	local T1 = C0 + H2 * 2 ^ 12
	local C1 = math.floor(T1 * 2 ^ -32)
	local T2 = C1 + H3 * 4 + H4 * 2 ^ 24
	local C2 = math.floor(T2 * 2 ^ -32)
	local T3 = C2 + H5 * 2 ^ 14
	local Top = math.floor(T3 * 2 ^ -32)
	local F0 = (T0 - C0 * 2 ^ 32) + math.floor(Top * 0.25) * 5 + buffer.readu32(Key, 16)
	local W0 = bit32.bor(F0, 0)
	local F1 = (T1 - C1 * 2 ^ 32) + buffer.readu32(Key, 20) + math.floor(F0 * 2 ^ -32)
	local W1 = bit32.bor(F1, 0)
	local F2 = (T2 - C2 * 2 ^ 32) + buffer.readu32(Key, 24) + math.floor(F1 * 2 ^ -32)
	local W2 = bit32.bor(F2, 0)
	local W3 = bit32.bor((T3 - Top * 2 ^ 32) + buffer.readu32(Key, 28) + math.floor(F2 * 2 ^ -32), 0)
	local Output = buffer.create(TAG_SIZE)
	buffer.writeu32(Output, 0, W0)
	buffer.writeu32(Output, 4, W1)
	buffer.writeu32(Output, 8, W2)
	buffer.writeu32(Output, 12, W3)
	return Output
end

@native
function Poly1305.AeadTag(Key: buffer, AdditionalData: buffer?, Ciphertext: buffer): buffer
	local W0, W1, W2, W3 = AeadHash(Key, AdditionalData, Ciphertext)
	local Output = buffer.create(TAG_SIZE)
	buffer.writeu32(Output, 0, W0)
	buffer.writeu32(Output, 4, W1)
	buffer.writeu32(Output, 8, W2)
	buffer.writeu32(Output, 12, W3)
	return Output
end

@native
function Poly1305.AeadVerify(Key: buffer, AdditionalData: buffer?, Ciphertext: buffer, Tag: buffer): boolean
	local W0, W1, W2, W3 = AeadHash(Key, AdditionalData, Ciphertext)
	local Diff = bit32.bor(
		bit32.bxor(W0, buffer.readu32(Tag, 0)),
		bit32.bxor(W1, buffer.readu32(Tag, 4)),
		bit32.bxor(W2, buffer.readu32(Tag, 8)),
		bit32.bxor(W3, buffer.readu32(Tag, 12))
	)
	return Diff == 0
end

local function ClearCaches(): ()
	buffer.fill(CONTEXT, 0, 0)
	buffer.fill(TAIL, 0, 0)
end

Caches.Register(ClearCaches)

return table.freeze(Poly1305)
