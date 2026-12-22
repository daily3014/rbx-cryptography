--[=[
	Cryptography library: Field Quadratic (Curve25519 Scalar Field)

	Arithmetic modulo the Ed25519 group order L = 2^252 + c using
	11 radix-2^24 limbs and direct constant-time reduction.

	Example usage:
		local ScalarA = FieldQuadratic.Decode(SomeBytes)
		local ScalarB = FieldQuadratic.Decode(OtherBytes)
		local Product = FieldQuadratic.Mul(ScalarA, ScalarB)
		local EncodedResult = FieldQuadratic.Encode(Product)
--]=]

--!strict
--!optimize 2

local SIZE = 96
local INV24 = 2 ^ -24
local INV12 = 2 ^ -12
local RADIX = 16777216

local INV32 = 2 ^ -32

local L0, L1, L2, L3, L4, L5 = 16110573, 6494812, 14047250, 10680220, 14612958, 20
local L10 = 4096

local PROD_SCRATCH: buffer = buffer.create(176)

-- stylua: ignore start
@native
local function Reduce22ToCanonical(S: buffer, Out: buffer): ()
	local _ = buffer.readf64(Out, 88); local X21, X20, X19, X18 = buffer.readf64(S, 168), buffer.readf64(S, 160), buffer.readf64(S, 152), buffer.readf64(S, 144); local X17, X16, X15, X14, X13, X12 = buffer.readf64(S, 136), buffer.readf64(S, 128), buffer.readf64(S, 120), buffer.readf64(S, 112), buffer.readf64(S, 104), buffer.readf64(S, 96); local X11, X10, X09, X08, X07, X06 = buffer.readf64(S, 88), buffer.readf64(S, 80), buffer.readf64(S, 72), buffer.readf64(S, 64), buffer.readf64(S, 56), buffer.readf64(S, 48)
	local X05, X04, X03, X02, X01, X00 = buffer.readf64(S, 40), buffer.readf64(S, 32), buffer.readf64(S, 24), buffer.readf64(S, 16), buffer.readf64(S, 8), buffer.readf64(S, 0)
	local Q0 = math.floor(X15 * INV12); X15 -= Q0 * 4096; local R16 = math.floor(X16 * INV12); Q0 += (X16 - R16 * 4096) * 4096; local R17 = math.floor(X17 * INV12); local Q1 = R16 + (X17 - R17 * 4096) * 4096; local R18 = math.floor(X18 * INV12); local Q2 = R17 + (X18 - R18 * 4096) * 4096; local R19 = math.floor(X19 * INV12); local Q3 = R18 + (X19 - R19 * 4096) * 4096; local R20 = math.floor(X20 * INV12); local Q4 = R19 + (X20 - R20 * 4096) * 4096; local R21 = math.floor(X21 * INV12); local Q5 = R20 + (X21 - R21 * 4096) * 4096; local Q6 = R21
	local C: number; X05 -= Q0 * L0; C = math.floor(X05 * INV24); X05 -= C * RADIX; X06 += C - (Q0 * L1 + Q1 * L0); C = math.floor(X06 * INV24); X06 -= C * RADIX; X07 += C - (Q0 * L2 + Q1 * L1 + Q2 * L0); C = math.floor(X07 * INV24); X07 -= C * RADIX; X08 += C - (Q0 * L3 + Q1 * L2 + Q2 * L1 + Q3 * L0); C = math.floor(X08 * INV24); X08 -= C * RADIX; X09 += C - (Q0 * L4 + Q1 * L3 + Q2 * L2 + Q3 * L1 + Q4 * L0)
	C = math.floor(X09 * INV24); X09 -= C * RADIX; X10 += C - (Q0 * L5 + Q1 * L4 + Q2 * L3 + Q3 * L2 + Q4 * L1 + Q5 * L0); C = math.floor(X10 * INV24); X10 -= C * RADIX; X11 += C - (Q1 * L5 + Q2 * L4 + Q3 * L3 + Q4 * L2 + Q5 * L1 + Q6 * L0); C = math.floor(X11 * INV24); X11 -= C * RADIX; X12 += C - (Q2 * L5 + Q3 * L4 + Q4 * L3 + Q5 * L2 + Q6 * L1); C = math.floor(X12 * INV24); X12 -= C * RADIX; X13 += C - (Q3 * L5 + Q4 * L4 + Q5 * L3 + Q6 * L2)
	C = math.floor(X13 * INV24); X13 -= C * RADIX; X14 += C - (Q4 * L5 + Q5 * L4 + Q6 * L3); C = math.floor(X14 * INV24); X14 -= C * RADIX; X15 += C - (Q5 * L5 + Q6 * L4); C = math.floor(X15 * INV24); X15 -= C * RADIX; local X16n = C - Q6 * L5
	Q0 = math.floor(X10 * INV12); X10 -= Q0 * 4096; local R11 = math.floor(X11 * INV12); Q0 += (X11 - R11 * 4096) * 4096; local R12 = math.floor(X12 * INV12); Q1 = R11 + (X12 - R12 * 4096) * 4096; local R13 = math.floor(X13 * INV12); Q2 = R12 + (X13 - R13 * 4096) * 4096; local R14 = math.floor(X14 * INV12); Q3 = R13 + (X14 - R14 * 4096) * 4096; local R15 = math.floor(X15 * INV12); Q4 = R14 + (X15 - R15 * 4096) * 4096; Q5 = R15 + X16n * 4096
	X00 -= Q0 * L0; C = math.floor(X00 * INV24); X00 -= C * RADIX; X01 += C - (Q0 * L1 + Q1 * L0); C = math.floor(X01 * INV24); X01 -= C * RADIX; X02 += C - (Q0 * L2 + Q1 * L1 + Q2 * L0); C = math.floor(X02 * INV24); X02 -= C * RADIX; X03 += C - (Q0 * L3 + Q1 * L2 + Q2 * L1 + Q3 * L0); C = math.floor(X03 * INV24); X03 -= C * RADIX; X04 += C - (Q0 * L4 + Q1 * L3 + Q2 * L2 + Q3 * L1 + Q4 * L0)
	C = math.floor(X04 * INV24); X04 -= C * RADIX; X05 += C - (Q0 * L5 + Q1 * L4 + Q2 * L3 + Q3 * L2 + Q4 * L1 + Q5 * L0); C = math.floor(X05 * INV24); X05 -= C * RADIX; X06 += C - (Q1 * L5 + Q2 * L4 + Q3 * L3 + Q4 * L2 + Q5 * L1); C = math.floor(X06 * INV24); X06 -= C * RADIX; X07 += C - (Q2 * L5 + Q3 * L4 + Q4 * L3 + Q5 * L2); C = math.floor(X07 * INV24); X07 -= C * RADIX; X08 += C - (Q3 * L5 + Q4 * L4 + Q5 * L3); C = math.floor(X08 * INV24); X08 -= C * RADIX; X09 += C - (Q4 * L5 + Q5 * L4); C = math.floor(X09 * INV24); X09 -= C * RADIX; X10 += C - Q5 * L5
	local Q = math.floor(X10 * INV12); X10 -= Q * 4096; X00 -= Q * L0; C = math.floor(X00 * INV24); X00 -= C * RADIX; X01 += C - Q * L1; C = math.floor(X01 * INV24); X01 -= C * RADIX; X02 += C - Q * L2; C = math.floor(X02 * INV24); X02 -= C * RADIX; X03 += C - Q * L3; C = math.floor(X03 * INV24); X03 -= C * RADIX; X04 += C - Q * L4; C = math.floor(X04 * INV24); X04 -= C * RADIX; X05 += C - Q * L5; C = math.floor(X05 * INV24); X05 -= C * RADIX; X06 += C; C = math.floor(X06 * INV24); X06 -= C * RADIX; X07 += C; C = math.floor(X07 * INV24); X07 -= C * RADIX; X08 += C
	C = math.floor(X08 * INV24); X08 -= C * RADIX; X09 += C; C = math.floor(X09 * INV24); X09 -= C * RADIX; X10 += C
	local Neg = bit32.rshift(bit32.bor(X10), 31); X00 += Neg * L0; C = math.floor(X00 * INV24); X00 -= C * RADIX; X01 += C + Neg * L1; C = math.floor(X01 * INV24); X01 -= C * RADIX; X02 += C + Neg * L2; C = math.floor(X02 * INV24); X02 -= C * RADIX; X03 += C + Neg * L3; C = math.floor(X03 * INV24); X03 -= C * RADIX; X04 += C + Neg * L4; C = math.floor(X04 * INV24); X04 -= C * RADIX; X05 += C + Neg * L5; C = math.floor(X05 * INV24); X05 -= C * RADIX; X06 += C; C = math.floor(X06 * INV24); X06 -= C * RADIX; X07 += C; C = math.floor(X07 * INV24); X07 -= C * RADIX; X08 += C
	C = math.floor(X08 * INV24); X08 -= C * RADIX; X09 += C; C = math.floor(X09 * INV24); X09 -= C * RADIX; X10 += C + Neg * L10
	local T00 = X00 - L0; C = math.floor(T00 * INV24); T00 -= C * RADIX; local T01 = X01 - L1 + C; C = math.floor(T01 * INV24); T01 -= C * RADIX; local T02 = X02 - L2 + C; C = math.floor(T02 * INV24); T02 -= C * RADIX; local T03 = X03 - L3 + C; C = math.floor(T03 * INV24); T03 -= C * RADIX; local T04 = X04 - L4 + C; C = math.floor(T04 * INV24); T04 -= C * RADIX; local T05 = X05 - L5 + C; C = math.floor(T05 * INV24); T05 -= C * RADIX; local T06 = X06 + C; C = math.floor(T06 * INV24); T06 -= C * RADIX; local T07 = X07 + C; C = math.floor(T07 * INV24); T07 -= C * RADIX; local T08 = X08 + C
	C = math.floor(T08 * INV24); T08 -= C * RADIX; local T09 = X09 + C; C = math.floor(T09 * INV24); T09 -= C * RADIX; local T10 = X10 - L10 + C; C = math.floor(T10 * INV24); T10 -= C * RADIX; local Sub = 1 + C
	buffer.writef64(Out, 0, X00 + Sub * (T00 - X00)); buffer.writef64(Out, 8, X01 + Sub * (T01 - X01)); buffer.writef64(Out, 16, X02 + Sub * (T02 - X02)); buffer.writef64(Out, 24, X03 + Sub * (T03 - X03)); buffer.writef64(Out, 32, X04 + Sub * (T04 - X04)); buffer.writef64(Out, 40, X05 + Sub * (T05 - X05)); buffer.writef64(Out, 48, X06 + Sub * (T06 - X06)); buffer.writef64(Out, 56, X07 + Sub * (T07 - X07)); buffer.writef64(Out, 64, X08 + Sub * (T08 - X08)); buffer.writef64(Out, 72, X09 + Sub * (T09 - X09)); buffer.writef64(Out, 80, X10 + Sub * (T10 - X10)); buffer.writef64(Out, 88, 0)
end

@native
local function MulCore(A: buffer, B: buffer, Out: buffer): ()
	local S = PROD_SCRATCH; local _ = buffer.readf64(S, 168); local A10, A09, A08, A07, A06 = buffer.readf64(A, 80), buffer.readf64(A, 72), buffer.readf64(A, 64), buffer.readf64(A, 56), buffer.readf64(A, 48); local A05, A04, A03, A02, A01, A00 = buffer.readf64(A, 40), buffer.readf64(A, 32), buffer.readf64(A, 24), buffer.readf64(A, 16), buffer.readf64(A, 8), buffer.readf64(A, 0); local B10, B09, B08, B07, B06 = buffer.readf64(B, 80), buffer.readf64(B, 72), buffer.readf64(B, 64), buffer.readf64(B, 56), buffer.readf64(B, 48)
	local B05, B04, B03, B02, B01, B00 = buffer.readf64(B, 40), buffer.readf64(B, 32), buffer.readf64(B, 24), buffer.readf64(B, 16), buffer.readf64(B, 8), buffer.readf64(B, 0)
	local T: number, C: number; T = A00 * B00; C = math.floor(T * INV24); buffer.writef64(S, 0, T - C * RADIX); T = A01 * B00 + A00 * B01 + C; C = math.floor(T * INV24); buffer.writef64(S, 8, T - C * RADIX); T = A02 * B00 + A01 * B01 + A00 * B02 + C; C = math.floor(T * INV24); buffer.writef64(S, 16, T - C * RADIX); T = A03 * B00 + A02 * B01 + A01 * B02 + A00 * B03 + C; C = math.floor(T * INV24); buffer.writef64(S, 24, T - C * RADIX); T = A04 * B00 + A03 * B01 + A02 * B02 + A01 * B03 + A00 * B04 + C; C = math.floor(T * INV24); buffer.writef64(S, 32, T - C * RADIX)
	T = A05 * B00 + A04 * B01 + A03 * B02 + A02 * B03 + A01 * B04 + A00 * B05 + C; C = math.floor(T * INV24); buffer.writef64(S, 40, T - C * RADIX); T = A06 * B00 + A05 * B01 + A04 * B02 + A03 * B03 + A02 * B04 + A01 * B05 + A00 * B06 + C; C = math.floor(T * INV24); buffer.writef64(S, 48, T - C * RADIX); T = A07 * B00 + A06 * B01 + A05 * B02 + A04 * B03 + A03 * B04 + A02 * B05 + A01 * B06 + A00 * B07 + C; C = math.floor(T * INV24); buffer.writef64(S, 56, T - C * RADIX)
	T = A08 * B00 + A07 * B01 + A06 * B02 + A05 * B03 + A04 * B04 + A03 * B05 + A02 * B06 + A01 * B07 + A00 * B08 + C; C = math.floor(T * INV24); buffer.writef64(S, 64, T - C * RADIX); T = A09 * B00 + A08 * B01 + A07 * B02 + A06 * B03 + A05 * B04 + A04 * B05 + A03 * B06 + A02 * B07 + A01 * B08 + A00 * B09 + C; C = math.floor(T * INV24); buffer.writef64(S, 72, T - C * RADIX); T = A10 * B00 + A09 * B01 + A08 * B02 + A07 * B03 + A06 * B04 + A05 * B05 + A04 * B06 + A03 * B07 + A02 * B08 + A01 * B09 + A00 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 80, T - C * RADIX)
	T = A10 * B01 + A09 * B02 + A08 * B03 + A07 * B04 + A06 * B05 + A05 * B06 + A04 * B07 + A03 * B08 + A02 * B09 + A01 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 88, T - C * RADIX); T = A10 * B02 + A09 * B03 + A08 * B04 + A07 * B05 + A06 * B06 + A05 * B07 + A04 * B08 + A03 * B09 + A02 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 96, T - C * RADIX); T = A10 * B03 + A09 * B04 + A08 * B05 + A07 * B06 + A06 * B07 + A05 * B08 + A04 * B09 + A03 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 104, T - C * RADIX)
	T = A10 * B04 + A09 * B05 + A08 * B06 + A07 * B07 + A06 * B08 + A05 * B09 + A04 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 112, T - C * RADIX); T = A10 * B05 + A09 * B06 + A08 * B07 + A07 * B08 + A06 * B09 + A05 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 120, T - C * RADIX); T = A10 * B06 + A09 * B07 + A08 * B08 + A07 * B09 + A06 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 128, T - C * RADIX); T = A10 * B07 + A09 * B08 + A08 * B09 + A07 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 136, T - C * RADIX)
	T = A10 * B08 + A09 * B09 + A08 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 144, T - C * RADIX); T = A10 * B09 + A09 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 152, T - C * RADIX); T = A10 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 160, T - C * RADIX); buffer.writef64(S, 168, C)
	Reduce22ToCanonical(S, Out)
end
-- stylua: ignore end

local FieldQuadratic = {}

-- stylua: ignore start
@native
local function IsValidScalarAt(ScalarBytes: buffer, Offset: number): boolean
	local _ = buffer.readu32(ScalarBytes, Offset); local _2 = buffer.readu32(ScalarBytes, Offset + 28)
	local Borrow = -math.floor((buffer.readu32(ScalarBytes, Offset) - 0x5CF5D3ED) * INV32)
	Borrow = -math.floor((buffer.readu32(ScalarBytes, Offset + 4) - 0x5812631A - Borrow) * INV32)
	Borrow = -math.floor((buffer.readu32(ScalarBytes, Offset + 8) - 0xA2F79CD6 - Borrow) * INV32)
	Borrow = -math.floor((buffer.readu32(ScalarBytes, Offset + 12) - 0x14DEF9DE - Borrow) * INV32)
	Borrow = -math.floor((buffer.readu32(ScalarBytes, Offset + 16) - Borrow) * INV32)
	Borrow = -math.floor((buffer.readu32(ScalarBytes, Offset + 20) - Borrow) * INV32)
	Borrow = -math.floor((buffer.readu32(ScalarBytes, Offset + 24) - Borrow) * INV32)
	Borrow = -math.floor((buffer.readu32(ScalarBytes, Offset + 28) - 0x10000000 - Borrow) * INV32)
	return Borrow == 1
end
-- stylua: ignore end

FieldQuadratic.IsValidScalarAt = IsValidScalarAt

@native
function FieldQuadratic.IsValidScalar(ScalarBytes: buffer): boolean
	return IsValidScalarAt(ScalarBytes, 0)
end

-- stylua: ignore start
@native
function FieldQuadratic.Add(ScalarA: buffer, ScalarB: buffer, Out: buffer?): buffer
	local Dest = Out or buffer.create(SIZE); local _ = buffer.readf64(Dest, 88); local _a = buffer.readf64(ScalarA, 80); local _b = buffer.readf64(ScalarB, 80); local C = 0; local X00 = buffer.readf64(ScalarA, 0) + buffer.readf64(ScalarB, 0)
	C = math.floor(X00 * INV24); X00 -= C * RADIX; local X01 = buffer.readf64(ScalarA, 8) + buffer.readf64(ScalarB, 8) + C; C = math.floor(X01 * INV24); X01 -= C * RADIX; local X02 = buffer.readf64(ScalarA, 16) + buffer.readf64(ScalarB, 16) + C; C = math.floor(X02 * INV24); X02 -= C * RADIX; local X03 = buffer.readf64(ScalarA, 24) + buffer.readf64(ScalarB, 24) + C; C = math.floor(X03 * INV24); X03 -= C * RADIX; local X04 = buffer.readf64(ScalarA, 32) + buffer.readf64(ScalarB, 32) + C
	C = math.floor(X04 * INV24); X04 -= C * RADIX; local X05 = buffer.readf64(ScalarA, 40) + buffer.readf64(ScalarB, 40) + C; C = math.floor(X05 * INV24); X05 -= C * RADIX; local X06 = buffer.readf64(ScalarA, 48) + buffer.readf64(ScalarB, 48) + C; C = math.floor(X06 * INV24); X06 -= C * RADIX; local X07 = buffer.readf64(ScalarA, 56) + buffer.readf64(ScalarB, 56) + C; C = math.floor(X07 * INV24); X07 -= C * RADIX; local X08 = buffer.readf64(ScalarA, 64) + buffer.readf64(ScalarB, 64) + C
	C = math.floor(X08 * INV24); X08 -= C * RADIX; local X09 = buffer.readf64(ScalarA, 72) + buffer.readf64(ScalarB, 72) + C; C = math.floor(X09 * INV24); X09 -= C * RADIX; local X10 = buffer.readf64(ScalarA, 80) + buffer.readf64(ScalarB, 80) + C
	local T00 = X00 - L0; C = math.floor(T00 * INV24); T00 -= C * RADIX; local T01 = X01 - L1 + C; C = math.floor(T01 * INV24); T01 -= C * RADIX; local T02 = X02 - L2 + C; C = math.floor(T02 * INV24); T02 -= C * RADIX; local T03 = X03 - L3 + C; C = math.floor(T03 * INV24); T03 -= C * RADIX; local T04 = X04 - L4 + C; C = math.floor(T04 * INV24); T04 -= C * RADIX; local T05 = X05 - L5 + C; C = math.floor(T05 * INV24); T05 -= C * RADIX; local T06 = X06 + C; C = math.floor(T06 * INV24); T06 -= C * RADIX; local T07 = X07 + C; C = math.floor(T07 * INV24); T07 -= C * RADIX; local T08 = X08 + C
	C = math.floor(T08 * INV24); T08 -= C * RADIX; local T09 = X09 + C; C = math.floor(T09 * INV24); T09 -= C * RADIX; local T10 = X10 - L10 + C; C = math.floor(T10 * INV24); T10 -= C * RADIX; local Sub = 1 + C
	buffer.writef64(Dest, 0, X00 + Sub * (T00 - X00)); buffer.writef64(Dest, 8, X01 + Sub * (T01 - X01)); buffer.writef64(Dest, 16, X02 + Sub * (T02 - X02)); buffer.writef64(Dest, 24, X03 + Sub * (T03 - X03)); buffer.writef64(Dest, 32, X04 + Sub * (T04 - X04)); buffer.writef64(Dest, 40, X05 + Sub * (T05 - X05)); buffer.writef64(Dest, 48, X06 + Sub * (T06 - X06)); buffer.writef64(Dest, 56, X07 + Sub * (T07 - X07)); buffer.writef64(Dest, 64, X08 + Sub * (T08 - X08)); buffer.writef64(Dest, 72, X09 + Sub * (T09 - X09)); buffer.writef64(Dest, 80, X10 + Sub * (T10 - X10)); buffer.writef64(Dest, 88, 0)
	return Dest
end
-- stylua: ignore end

function FieldQuadratic.Mul(ScalarA: buffer, ScalarB: buffer, Out: buffer?): buffer
	local Dest = Out or buffer.create(SIZE)
	MulCore(ScalarA, ScalarB, Dest)
	return Dest
end

-- stylua: ignore start
@native
local function MulHalfBytesCore(HalfBuf: buffer, HalfOff: number, SBytes: buffer, SOff: number, Out: buffer, HiOff: number): ()
	local A00, A01, A02 = buffer.readf64(HalfBuf, HalfOff), buffer.readf64(HalfBuf, HalfOff + 8), buffer.readf64(HalfBuf, HalfOff + 16); local A03, A04, A05 = buffer.readf64(HalfBuf, HalfOff + 24), buffer.readf64(HalfBuf, HalfOff + 32), buffer.readf64(HalfBuf, HalfOff + 40)
	local W0, W1, W2, W3 = buffer.readu32(SBytes, SOff), buffer.readu32(SBytes, SOff + 4), buffer.readu32(SBytes, SOff + 8), buffer.readu32(SBytes, SOff + 12); local W4, W5, W6, W7 = buffer.readu32(SBytes, SOff + 16), buffer.readu32(SBytes, SOff + 20), buffer.readu32(SBytes, SOff + 24), buffer.readu32(SBytes, SOff + 28); local B00 = bit32.band(W0, 0xFFFFFF); local B01 = bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8)); local B02 = bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16)); local B03 = bit32.rshift(W2, 8)
	local B04 = bit32.band(W3, 0xFFFFFF); local B05 = bit32.bor(bit32.rshift(W3, 24), bit32.lshift(bit32.band(W4, 0xFFFF), 8)); local B06 = bit32.bor(bit32.rshift(W4, 16), bit32.lshift(bit32.band(W5, 0xFF), 16)); local B07 = bit32.rshift(W5, 8); local B08 = bit32.band(W6, 0xFFFFFF); local B09 = bit32.bor(bit32.rshift(W6, 24), bit32.lshift(bit32.band(W7, 0xFFFF), 8)); local B10 = bit32.rshift(W7, 16)
	local S = PROD_SCRATCH; local T: number, C: number; T = A00 * B00; C = math.floor(T * INV24); buffer.writef64(S, 0, T - C * RADIX); T = A01 * B00 + A00 * B01 + C; C = math.floor(T * INV24); buffer.writef64(S, 8, T - C * RADIX); T = A02 * B00 + A01 * B01 + A00 * B02 + C; C = math.floor(T * INV24); buffer.writef64(S, 16, T - C * RADIX); T = A03 * B00 + A02 * B01 + A01 * B02 + A00 * B03 + C; C = math.floor(T * INV24); buffer.writef64(S, 24, T - C * RADIX); T = A04 * B00 + A03 * B01 + A02 * B02 + A01 * B03 + A00 * B04 + C; C = math.floor(T * INV24); buffer.writef64(S, 32, T - C * RADIX)
	T = A05 * B00 + A04 * B01 + A03 * B02 + A02 * B03 + A01 * B04 + A00 * B05 + C; C = math.floor(T * INV24); buffer.writef64(S, 40, T - C * RADIX); T = A05 * B01 + A04 * B02 + A03 * B03 + A02 * B04 + A01 * B05 + A00 * B06 + C; C = math.floor(T * INV24); buffer.writef64(S, 48, T - C * RADIX); T = A05 * B02 + A04 * B03 + A03 * B04 + A02 * B05 + A01 * B06 + A00 * B07 + C; C = math.floor(T * INV24); buffer.writef64(S, 56, T - C * RADIX); T = A05 * B03 + A04 * B04 + A03 * B05 + A02 * B06 + A01 * B07 + A00 * B08 + C; C = math.floor(T * INV24); buffer.writef64(S, 64, T - C * RADIX)
	T = A05 * B04 + A04 * B05 + A03 * B06 + A02 * B07 + A01 * B08 + A00 * B09 + C; C = math.floor(T * INV24); buffer.writef64(S, 72, T - C * RADIX); T = A05 * B05 + A04 * B06 + A03 * B07 + A02 * B08 + A01 * B09 + A00 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 80, T - C * RADIX); T = A05 * B06 + A04 * B07 + A03 * B08 + A02 * B09 + A01 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 88, T - C * RADIX); T = A05 * B07 + A04 * B08 + A03 * B09 + A02 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 96, T - C * RADIX)
	T = A05 * B08 + A04 * B09 + A03 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 104, T - C * RADIX); T = A05 * B09 + A04 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 112, T - C * RADIX); T = A05 * B10 + C; C = math.floor(T * INV24); buffer.writef64(S, 120, T - C * RADIX); buffer.writef64(S, 128, C); buffer.writef64(S, 136, 0); buffer.writef64(S, 144, 0); buffer.writef64(S, 152, 0); buffer.writef64(S, 160, 0); buffer.writef64(S, 168, 0)
	Reduce22ToCanonical(S, S); local U0, U1, U2, U3 = bit32.bor(buffer.readf64(S, 0)), bit32.bor(buffer.readf64(S, 8)), bit32.bor(buffer.readf64(S, 16)), bit32.bor(buffer.readf64(S, 24)); local U4, U5, U6, U7 = bit32.bor(buffer.readf64(S, 32)), bit32.bor(buffer.readf64(S, 40)), bit32.bor(buffer.readf64(S, 48)), bit32.bor(buffer.readf64(S, 56)); local U8, U9, U10 = bit32.bor(buffer.readf64(S, 64)), bit32.bor(buffer.readf64(S, 72)), bit32.bor(buffer.readf64(S, 80))
	buffer.writeu32(Out, 0, bit32.bor(U0, bit32.lshift(U1, 24))); buffer.writeu32(Out, 4, bit32.bor(bit32.rshift(U1, 8), bit32.lshift(U2, 16))); buffer.writeu32(Out, 8, bit32.bor(bit32.rshift(U2, 16), bit32.lshift(U3, 8))); buffer.writeu32(Out, 12, bit32.bor(U4, bit32.lshift(U5, 24))); buffer.writeu32(Out, HiOff, bit32.bor(bit32.rshift(U5, 8), bit32.lshift(U6, 16))); buffer.writeu32(Out, HiOff + 4, bit32.bor(bit32.rshift(U6, 16), bit32.lshift(U7, 8))); buffer.writeu32(Out, HiOff + 8, bit32.bor(U8, bit32.lshift(U9, 24))); buffer.writeu32(Out, HiOff + 12, bit32.bor(bit32.rshift(U9, 8), bit32.lshift(U10, 16)))
end

function FieldQuadratic.MulHalfBytesAt(HalfBuf: buffer, HalfOff: number, SBytes: buffer, SOff: number, OutSplit40: buffer): ()
	MulHalfBytesCore(HalfBuf, HalfOff, SBytes, SOff, OutSplit40, 20)
end

function FieldQuadratic.MulHalfBytes(HalfBuf: buffer, HalfOff: number, SBytes: buffer, Out32: buffer): ()
	MulHalfBytesCore(HalfBuf, HalfOff, SBytes, 0, Out32, 16)
end

@native
local function EncodeIntoAtCore(Scalar: buffer, Out: buffer, OutOff: number): ()
	local U0, U1, U2, U3 = bit32.bor(buffer.readf64(Scalar, 0)), bit32.bor(buffer.readf64(Scalar, 8)), bit32.bor(buffer.readf64(Scalar, 16)), bit32.bor(buffer.readf64(Scalar, 24)); local U4, U5, U6, U7 = bit32.bor(buffer.readf64(Scalar, 32)), bit32.bor(buffer.readf64(Scalar, 40)), bit32.bor(buffer.readf64(Scalar, 48)), bit32.bor(buffer.readf64(Scalar, 56)); local U8, U9, U10 = bit32.bor(buffer.readf64(Scalar, 64)), bit32.bor(buffer.readf64(Scalar, 72)), bit32.bor(buffer.readf64(Scalar, 80))
	buffer.writeu32(Out, OutOff, bit32.bor(U0, bit32.lshift(U1, 24))); buffer.writeu32(Out, OutOff + 4, bit32.bor(bit32.rshift(U1, 8), bit32.lshift(U2, 16))); buffer.writeu32(Out, OutOff + 8, bit32.bor(bit32.rshift(U2, 16), bit32.lshift(U3, 8))); buffer.writeu32(Out, OutOff + 12, bit32.bor(U4, bit32.lshift(U5, 24))); buffer.writeu32(Out, OutOff + 16, bit32.bor(bit32.rshift(U5, 8), bit32.lshift(U6, 16))); buffer.writeu32(Out, OutOff + 20, bit32.bor(bit32.rshift(U6, 16), bit32.lshift(U7, 8))); buffer.writeu32(Out, OutOff + 24, bit32.bor(U8, bit32.lshift(U9, 24))); buffer.writeu32(Out, OutOff + 28, bit32.bor(bit32.rshift(U9, 8), bit32.lshift(U10, 16)))
end

FieldQuadratic.EncodeIntoAt = EncodeIntoAtCore

@native
function FieldQuadratic.EncodeInto(Scalar: buffer, Out32: buffer): ()
	EncodeIntoAtCore(Scalar, Out32, 0)
end

@native
function FieldQuadratic.Decode(EncodedBuffer: buffer, Out: buffer?): buffer
	local Dest = Out or buffer.create(SIZE); local S = PROD_SCRATCH; local W0, W1, W2, W3 = buffer.readu32(EncodedBuffer, 0), buffer.readu32(EncodedBuffer, 4), buffer.readu32(EncodedBuffer, 8), buffer.readu32(EncodedBuffer, 12); local W4, W5, W6, W7 = buffer.readu32(EncodedBuffer, 16), buffer.readu32(EncodedBuffer, 20), buffer.readu32(EncodedBuffer, 24), buffer.readu32(EncodedBuffer, 28)
	buffer.writef64(S, 0, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 8, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 16, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 24, bit32.rshift(W2, 8)); buffer.writef64(S, 32, bit32.band(W3, 0xFFFFFF)); buffer.writef64(S, 40, bit32.bor(bit32.rshift(W3, 24), bit32.lshift(bit32.band(W4, 0xFFFF), 8))); buffer.writef64(S, 48, bit32.bor(bit32.rshift(W4, 16), bit32.lshift(bit32.band(W5, 0xFF), 16))); buffer.writef64(S, 56, bit32.rshift(W5, 8))
	buffer.writef64(S, 64, bit32.band(W6, 0xFFFFFF)); buffer.writef64(S, 72, bit32.bor(bit32.rshift(W6, 24), bit32.lshift(bit32.band(W7, 0xFFFF), 8))); buffer.writef64(S, 80, bit32.rshift(W7, 16))
	for Off = 88, 168, 8 do buffer.writef64(S, Off, 0) end
	Reduce22ToCanonical(S, Dest)
	return Dest
end

@native
function FieldQuadratic.DecodeWide(WideBuffer: buffer, Out: buffer?): buffer
	local Dest = Out or buffer.create(SIZE); local S = PROD_SCRATCH; local _ = buffer.readu32(WideBuffer, 60); local _s = buffer.readf64(S, 168)
	do local W0, W1, W2 = buffer.readu32(WideBuffer, 0), buffer.readu32(WideBuffer, 4), buffer.readu32(WideBuffer, 8); buffer.writef64(S, 0, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 8, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 16, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 24, bit32.rshift(W2, 8)) end
	do local W0, W1, W2 = buffer.readu32(WideBuffer, 12), buffer.readu32(WideBuffer, 16), buffer.readu32(WideBuffer, 20); buffer.writef64(S, 32, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 40, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 48, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 56, bit32.rshift(W2, 8)) end
	do local W0, W1, W2 = buffer.readu32(WideBuffer, 24), buffer.readu32(WideBuffer, 28), buffer.readu32(WideBuffer, 32); buffer.writef64(S, 64, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 72, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 80, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 88, bit32.rshift(W2, 8)) end
	do local W0, W1, W2 = buffer.readu32(WideBuffer, 36), buffer.readu32(WideBuffer, 40), buffer.readu32(WideBuffer, 44); buffer.writef64(S, 96, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 104, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 112, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 120, bit32.rshift(W2, 8)) end
	do local W0, W1, W2, W3 = buffer.readu32(WideBuffer, 48), buffer.readu32(WideBuffer, 52), buffer.readu32(WideBuffer, 56), buffer.readu32(WideBuffer, 60); buffer.writef64(S, 128, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 136, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 144, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 152, bit32.rshift(W2, 8)); buffer.writef64(S, 160, bit32.band(W3, 0xFFFFFF)); buffer.writef64(S, 168, bit32.rshift(W3, 24)) end
	Reduce22ToCanonical(S, Dest)
	return Dest
end

@native
function FieldQuadratic.DecodeWideToBytes(WideBuffer: buffer, Out32: buffer): ()
	local S = PROD_SCRATCH; local _ = buffer.readu32(WideBuffer, 60); local _s = buffer.readf64(S, 168)
	do local W0, W1, W2 = buffer.readu32(WideBuffer, 0), buffer.readu32(WideBuffer, 4), buffer.readu32(WideBuffer, 8); buffer.writef64(S, 0, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 8, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 16, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 24, bit32.rshift(W2, 8)) end
	do local W0, W1, W2 = buffer.readu32(WideBuffer, 12), buffer.readu32(WideBuffer, 16), buffer.readu32(WideBuffer, 20); buffer.writef64(S, 32, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 40, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 48, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 56, bit32.rshift(W2, 8)) end
	do local W0, W1, W2 = buffer.readu32(WideBuffer, 24), buffer.readu32(WideBuffer, 28), buffer.readu32(WideBuffer, 32); buffer.writef64(S, 64, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 72, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 80, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 88, bit32.rshift(W2, 8)) end
	do local W0, W1, W2 = buffer.readu32(WideBuffer, 36), buffer.readu32(WideBuffer, 40), buffer.readu32(WideBuffer, 44); buffer.writef64(S, 96, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 104, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 112, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 120, bit32.rshift(W2, 8)) end
	do local W0, W1, W2, W3 = buffer.readu32(WideBuffer, 48), buffer.readu32(WideBuffer, 52), buffer.readu32(WideBuffer, 56), buffer.readu32(WideBuffer, 60); buffer.writef64(S, 128, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 136, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 144, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 152, bit32.rshift(W2, 8)); buffer.writef64(S, 160, bit32.band(W3, 0xFFFFFF)); buffer.writef64(S, 168, bit32.rshift(W3, 24)) end
	Reduce22ToCanonical(S, S)
	local U0, U1, U2, U3 = bit32.bor(buffer.readf64(S, 0)), bit32.bor(buffer.readf64(S, 8)), bit32.bor(buffer.readf64(S, 16)), bit32.bor(buffer.readf64(S, 24)); local U4, U5, U6, U7 = bit32.bor(buffer.readf64(S, 32)), bit32.bor(buffer.readf64(S, 40)), bit32.bor(buffer.readf64(S, 48)), bit32.bor(buffer.readf64(S, 56)); local U8, U9, U10 = bit32.bor(buffer.readf64(S, 64)), bit32.bor(buffer.readf64(S, 72)), bit32.bor(buffer.readf64(S, 80))
	buffer.writeu32(Out32, 0, bit32.bor(U0, bit32.lshift(U1, 24))); buffer.writeu32(Out32, 4, bit32.bor(bit32.rshift(U1, 8), bit32.lshift(U2, 16))); buffer.writeu32(Out32, 8, bit32.bor(bit32.rshift(U2, 16), bit32.lshift(U3, 8))); buffer.writeu32(Out32, 12, bit32.bor(U4, bit32.lshift(U5, 24))); buffer.writeu32(Out32, 16, bit32.bor(bit32.rshift(U5, 8), bit32.lshift(U6, 16))); buffer.writeu32(Out32, 20, bit32.bor(bit32.rshift(U6, 16), bit32.lshift(U7, 8))); buffer.writeu32(Out32, 24, bit32.bor(U8, bit32.lshift(U9, 24))); buffer.writeu32(Out32, 28, bit32.bor(bit32.rshift(U9, 8), bit32.lshift(U10, 16)))
end

@native
function FieldQuadratic.DecodeWideIntoAndBytes(WideBuffer: buffer, OutLimbs: buffer, Out32: buffer): ()
	local S = PROD_SCRATCH; local _ = buffer.readu32(WideBuffer, 60); local _s = buffer.readf64(S, 168)
	do local W0, W1, W2 = buffer.readu32(WideBuffer, 0), buffer.readu32(WideBuffer, 4), buffer.readu32(WideBuffer, 8); buffer.writef64(S, 0, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 8, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 16, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 24, bit32.rshift(W2, 8)) end
	do local W0, W1, W2 = buffer.readu32(WideBuffer, 12), buffer.readu32(WideBuffer, 16), buffer.readu32(WideBuffer, 20); buffer.writef64(S, 32, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 40, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 48, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 56, bit32.rshift(W2, 8)) end
	do local W0, W1, W2 = buffer.readu32(WideBuffer, 24), buffer.readu32(WideBuffer, 28), buffer.readu32(WideBuffer, 32); buffer.writef64(S, 64, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 72, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 80, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 88, bit32.rshift(W2, 8)) end
	do local W0, W1, W2 = buffer.readu32(WideBuffer, 36), buffer.readu32(WideBuffer, 40), buffer.readu32(WideBuffer, 44); buffer.writef64(S, 96, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 104, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 112, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 120, bit32.rshift(W2, 8)) end
	do local W0, W1, W2, W3 = buffer.readu32(WideBuffer, 48), buffer.readu32(WideBuffer, 52), buffer.readu32(WideBuffer, 56), buffer.readu32(WideBuffer, 60); buffer.writef64(S, 128, bit32.band(W0, 0xFFFFFF)); buffer.writef64(S, 136, bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))); buffer.writef64(S, 144, bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))); buffer.writef64(S, 152, bit32.rshift(W2, 8)); buffer.writef64(S, 160, bit32.band(W3, 0xFFFFFF)); buffer.writef64(S, 168, bit32.rshift(W3, 24)) end
	Reduce22ToCanonical(S, OutLimbs)
	local U0, U1, U2, U3 = bit32.bor(buffer.readf64(OutLimbs, 0)), bit32.bor(buffer.readf64(OutLimbs, 8)), bit32.bor(buffer.readf64(OutLimbs, 16)), bit32.bor(buffer.readf64(OutLimbs, 24)); local U4, U5, U6, U7 = bit32.bor(buffer.readf64(OutLimbs, 32)), bit32.bor(buffer.readf64(OutLimbs, 40)), bit32.bor(buffer.readf64(OutLimbs, 48)), bit32.bor(buffer.readf64(OutLimbs, 56)); local U8, U9, U10 = bit32.bor(buffer.readf64(OutLimbs, 64)), bit32.bor(buffer.readf64(OutLimbs, 72)), bit32.bor(buffer.readf64(OutLimbs, 80))
	buffer.writeu32(Out32, 0, bit32.bor(U0, bit32.lshift(U1, 24))); buffer.writeu32(Out32, 4, bit32.bor(bit32.rshift(U1, 8), bit32.lshift(U2, 16))); buffer.writeu32(Out32, 8, bit32.bor(bit32.rshift(U2, 16), bit32.lshift(U3, 8))); buffer.writeu32(Out32, 12, bit32.bor(U4, bit32.lshift(U5, 24))); buffer.writeu32(Out32, 16, bit32.bor(bit32.rshift(U5, 8), bit32.lshift(U6, 16))); buffer.writeu32(Out32, 20, bit32.bor(bit32.rshift(U6, 16), bit32.lshift(U7, 8))); buffer.writeu32(Out32, 24, bit32.bor(U8, bit32.lshift(U9, 24))); buffer.writeu32(Out32, 28, bit32.bor(bit32.rshift(U9, 8), bit32.lshift(U10, 16)))
end
-- stylua: ignore end

function FieldQuadratic.ClearCaches(): ()
	buffer.fill(PROD_SCRATCH, 0, 0)
end

return table.freeze(FieldQuadratic)
