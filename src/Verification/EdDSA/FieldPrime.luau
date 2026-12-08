--[=[
	Cryptography library: Field Prime (Curve25519 Base Field)

	Arithmetic in GF(2^255 - 19) using 12 weighted IEEE-754 f64 limbs
	and 2-half split carry propagation.
	
	Example usage:
		local ElementA = FieldPrime.Num(42)
		local ElementB = FieldPrime.Num(17)
		local Product = FieldPrime.Mul(ElementA, ElementB)
		local Encoded = FieldPrime.Encode(Product)
--]=]

--!strict
--!optimize 2

local SIZE = 96
local C19 = 19 / 2 ^ 255
local C38 = 38 / 2 ^ 255
local M00, M01, M02, M03 = 3 * 2 ^ 73, 3 * 2 ^ 94, 3 * 2 ^ 115, 3 * 2 ^ 136
local M04, M05, M06, M07 = 3 * 2 ^ 158, 3 * 2 ^ 179, 3 * 2 ^ 200, 3 * 2 ^ 221
local M08, M09, M10, M11 = 3 * 2 ^ 243, 3 * 2 ^ 264, 3 * 2 ^ 285, 3 * 2 ^ 306

local SQUARES: buffer = buffer.fromstring("\000\000\000\000\096\065\045\065\000\000\000\000\080\058\137\066\z
	\000\000\000\000\195\157\232\067\000\000\000\000\240\200\047\069\z
	\000\000\000\000\128\180\026\070\000\000\000\000\140\161\199\071\z
	\000\000\000\000\167\215\059\073\000\000\000\000\188\039\099\074\z
	\000\000\000\000\128\166\197\075\000\000\000\000\176\240\253\076\z
	\000\000\000\000\248\009\096\078\000\000\000\000\146\193\197\079")

local CANON_SCRATCH: buffer = buffer.create(SIZE)
local INV_T0: buffer = buffer.create(SIZE)
local INV_T1: buffer = buffer.create(SIZE)
local INV_T2: buffer = buffer.create(SIZE)
local INV_T3: buffer = buffer.create(SIZE)
local INV_T4: buffer = buffer.create(SIZE)

local FieldPrime = {}

function FieldPrime.Num(Number: number): buffer
	local Buf = buffer.create(SIZE)
	buffer.writef64(Buf, 0, Number)
	return Buf
end

@native
function FieldPrime.Neg(ElementA: buffer, Storage: buffer?): buffer
	local Buf = Storage or buffer.create(SIZE)
	buffer.writef64(Buf, 0, -buffer.readf64(ElementA, 0)); buffer.writef64(Buf, 8, -buffer.readf64(ElementA, 8)); buffer.writef64(Buf, 16, -buffer.readf64(ElementA, 16)); buffer.writef64(Buf, 24, -buffer.readf64(ElementA, 24))
	buffer.writef64(Buf, 32, -buffer.readf64(ElementA, 32)); buffer.writef64(Buf, 40, -buffer.readf64(ElementA, 40)); buffer.writef64(Buf, 48, -buffer.readf64(ElementA, 48)); buffer.writef64(Buf, 56, -buffer.readf64(ElementA, 56))
	buffer.writef64(Buf, 64, -buffer.readf64(ElementA, 64)); buffer.writef64(Buf, 72, -buffer.readf64(ElementA, 72)); buffer.writef64(Buf, 80, -buffer.readf64(ElementA, 80)); buffer.writef64(Buf, 88, -buffer.readf64(ElementA, 88))
	return Buf
end

@native
function FieldPrime.Add(ElementA: buffer, ElementB: buffer, Storage: buffer?): buffer
	local Buf = Storage or buffer.create(SIZE)
	buffer.writef64(Buf, 0, buffer.readf64(ElementA, 0) + buffer.readf64(ElementB, 0)); buffer.writef64(Buf, 8, buffer.readf64(ElementA, 8) + buffer.readf64(ElementB, 8)); buffer.writef64(Buf, 16, buffer.readf64(ElementA, 16) + buffer.readf64(ElementB, 16)); buffer.writef64(Buf, 24, buffer.readf64(ElementA, 24) + buffer.readf64(ElementB, 24))
	buffer.writef64(Buf, 32, buffer.readf64(ElementA, 32) + buffer.readf64(ElementB, 32)); buffer.writef64(Buf, 40, buffer.readf64(ElementA, 40) + buffer.readf64(ElementB, 40)); buffer.writef64(Buf, 48, buffer.readf64(ElementA, 48) + buffer.readf64(ElementB, 48)); buffer.writef64(Buf, 56, buffer.readf64(ElementA, 56) + buffer.readf64(ElementB, 56))
	buffer.writef64(Buf, 64, buffer.readf64(ElementA, 64) + buffer.readf64(ElementB, 64)); buffer.writef64(Buf, 72, buffer.readf64(ElementA, 72) + buffer.readf64(ElementB, 72)); buffer.writef64(Buf, 80, buffer.readf64(ElementA, 80) + buffer.readf64(ElementB, 80)); buffer.writef64(Buf, 88, buffer.readf64(ElementA, 88) + buffer.readf64(ElementB, 88))
	return Buf
end

@native
function FieldPrime.Sub(ElementA: buffer, ElementB: buffer, Storage: buffer?): buffer
	local Buf = Storage or buffer.create(SIZE)
	buffer.writef64(Buf, 0, buffer.readf64(ElementA, 0) - buffer.readf64(ElementB, 0)); buffer.writef64(Buf, 8, buffer.readf64(ElementA, 8) - buffer.readf64(ElementB, 8)); buffer.writef64(Buf, 16, buffer.readf64(ElementA, 16) - buffer.readf64(ElementB, 16)); buffer.writef64(Buf, 24, buffer.readf64(ElementA, 24) - buffer.readf64(ElementB, 24))
	buffer.writef64(Buf, 32, buffer.readf64(ElementA, 32) - buffer.readf64(ElementB, 32)); buffer.writef64(Buf, 40, buffer.readf64(ElementA, 40) - buffer.readf64(ElementB, 40)); buffer.writef64(Buf, 48, buffer.readf64(ElementA, 48) - buffer.readf64(ElementB, 48)); buffer.writef64(Buf, 56, buffer.readf64(ElementA, 56) - buffer.readf64(ElementB, 56))
	buffer.writef64(Buf, 64, buffer.readf64(ElementA, 64) - buffer.readf64(ElementB, 64)); buffer.writef64(Buf, 72, buffer.readf64(ElementA, 72) - buffer.readf64(ElementB, 72)); buffer.writef64(Buf, 80, buffer.readf64(ElementA, 80) - buffer.readf64(ElementB, 80)); buffer.writef64(Buf, 88, buffer.readf64(ElementA, 88) - buffer.readf64(ElementB, 88))
	return Buf
end

@native
local function CarryCore(ElementA: buffer, Out: buffer): ()
	local _ = buffer.readf64(Out, 88)
	local C11, C10, C09, C08, C07, C06 = buffer.readf64(ElementA, 88), buffer.readf64(ElementA, 80), buffer.readf64(ElementA, 72), buffer.readf64(ElementA, 64), buffer.readf64(ElementA, 56), buffer.readf64(ElementA, 48)
	local C05, C04, C03, C02, C01, C00 = buffer.readf64(ElementA, 40), buffer.readf64(ElementA, 32), buffer.readf64(ElementA, 24), buffer.readf64(ElementA, 16), buffer.readf64(ElementA, 8), buffer.readf64(ElementA, 0)
	local K: number
	K = C00 + M00 - M00; C00 -= K; C01 += K
	K = C06 + M06 - M06; C06 -= K; C07 += K
	K = C01 + M01 - M01; C01 -= K; C02 += K
	K = C07 + M07 - M07; C07 -= K; C08 += K
	K = C02 + M02 - M02; C02 -= K; C03 += K
	K = C08 + M08 - M08; C08 -= K; C09 += K
	K = C03 + M03 - M03; C03 -= K; C04 += K
	K = C09 + M09 - M09; C09 -= K; C10 += K
	K = C04 + M04 - M04; C04 -= K; C05 += K
	K = C10 + M10 - M10; C10 -= K; C11 += K
	K = C05 + M05 - M05; C05 -= K; C06 += K
	K = C11 + M11 - M11; C11 -= K; C00 += K * C19
	K = C06 + M06 - M06; C06 -= K; C07 += K
	K = C00 + M00 - M00; C00 -= K; C01 += K
	buffer.writef64(Out, 0, C00); buffer.writef64(Out, 8, C01); buffer.writef64(Out, 16, C02); buffer.writef64(Out, 24, C03)
	buffer.writef64(Out, 32, C04); buffer.writef64(Out, 40, C05); buffer.writef64(Out, 48, C06); buffer.writef64(Out, 56, C07)
	buffer.writef64(Out, 64, C08); buffer.writef64(Out, 72, C09); buffer.writef64(Out, 80, C10); buffer.writef64(Out, 88, C11)
end

function FieldPrime.Carry(ElementA: buffer, Storage: buffer?): buffer
	local Buf = Storage or buffer.create(SIZE)
	CarryCore(ElementA, Buf)
	return Buf
end

@native
local function MulCore(A: buffer, B: buffer, Out: buffer): ()
	local _ = buffer.readf64(Out, 88)
	local A11, A10, A09, A08, A07, A06 = buffer.readf64(A, 88), buffer.readf64(A, 80), buffer.readf64(A, 72), buffer.readf64(A, 64), buffer.readf64(A, 56), buffer.readf64(A, 48)
	local A05, A04, A03, A02, A01, A00 = buffer.readf64(A, 40), buffer.readf64(A, 32), buffer.readf64(A, 24), buffer.readf64(A, 16), buffer.readf64(A, 8), buffer.readf64(A, 0)
	local B11, B10, B09, B08, B07, B06 = buffer.readf64(B, 88), buffer.readf64(B, 80), buffer.readf64(B, 72), buffer.readf64(B, 64), buffer.readf64(B, 56), buffer.readf64(B, 48)
	local B05, B04, B03, B02, B01, B00 = buffer.readf64(B, 40), buffer.readf64(B, 32), buffer.readf64(B, 24), buffer.readf64(B, 16), buffer.readf64(B, 8), buffer.readf64(B, 0)

	local C00 = A01 * B11
	C00 += A02 * B10; local C01 = A02 * B11
	C00 += A03 * B09; C01 += A03 * B10; local C02 = A03 * B11
	C00 += A04 * B08; C01 += A04 * B09; C02 += A04 * B10; local C03 = A04 * B11
	C00 += A05 * B07; C01 += A05 * B08; C02 += A05 * B09; C03 += A05 * B10
	C00 += A06 * B06; C01 += A06 * B07; C02 += A06 * B08; C03 += A06 * B09
	C00 += A07 * B05; C01 += A07 * B06; C02 += A07 * B07; C03 += A07 * B08
	C00 += A08 * B04; C01 += A08 * B05; C02 += A08 * B06; C03 += A08 * B07
	C00 += A09 * B03; C01 += A09 * B04; C02 += A09 * B05; C03 += A09 * B06
	C00 += A10 * B02; C01 += A10 * B03; C02 += A10 * B04; C03 += A10 * B05
	C00 += A11 * B01; C01 += A11 * B02; C02 += A11 * B03; C03 += A11 * B04
	C00 = C00 * C19 + A00 * B00; C01 = C01 * C19 + A00 * B01; C02 = C02 * C19 + A00 * B02; C03 = C03 * C19 + A00 * B03
	C01 += A01 * B00; C02 += A01 * B01; C03 += A01 * B02
	C02 += A02 * B00; C03 += A02 * B01
	C03 += A03 * B00

	local C04 = A05 * B11
	C04 += A06 * B10; local C05 = A06 * B11
	C04 += A07 * B09; C05 += A07 * B10; local C06 = A07 * B11
	C04 += A08 * B08; C05 += A08 * B09; C06 += A08 * B10; local C07 = A08 * B11
	C04 += A09 * B07; C05 += A09 * B08; C06 += A09 * B09; C07 += A09 * B10
	C04 += A10 * B06; C05 += A10 * B07; C06 += A10 * B08; C07 += A10 * B09
	C04 += A11 * B05; C05 += A11 * B06; C06 += A11 * B07; C07 += A11 * B08
	C04 = C04 * C19 + A00 * B04; C05 = C05 * C19 + A00 * B05; C06 = C06 * C19 + A00 * B06; C07 = C07 * C19 + A00 * B07
	C04 += A01 * B03; C05 += A01 * B04; C06 += A01 * B05; C07 += A01 * B06
	C04 += A02 * B02; C05 += A02 * B03; C06 += A02 * B04; C07 += A02 * B05
	C04 += A03 * B01; C05 += A03 * B02; C06 += A03 * B03; C07 += A03 * B04
	C04 += A04 * B00; C05 += A04 * B01; C06 += A04 * B02; C07 += A04 * B03
	C05 += A05 * B00; C06 += A05 * B01; C07 += A05 * B02
	C06 += A06 * B00; C07 += A06 * B01
	C07 += A07 * B00

	local C08 = A09 * B11
	C08 += A10 * B10; local C09 = A10 * B11
	C08 += A11 * B09; C09 += A11 * B10; local C10 = A11 * B11
	C08 = C08 * C19 + A00 * B08; C09 = C09 * C19 + A00 * B09; C10 = C10 * C19 + A00 * B10; local C11 = A00 * B11
	C08 += A01 * B07; C09 += A01 * B08; C10 += A01 * B09; C11 += A01 * B10
	C08 += A02 * B06; C09 += A02 * B07; C10 += A02 * B08; C11 += A02 * B09
	C08 += A03 * B05; C09 += A03 * B06; C10 += A03 * B07; C11 += A03 * B08
	C08 += A04 * B04; C09 += A04 * B05; C10 += A04 * B06; C11 += A04 * B07
	C08 += A05 * B03; C09 += A05 * B04; C10 += A05 * B05; C11 += A05 * B06
	C08 += A06 * B02; C09 += A06 * B03; C10 += A06 * B04; C11 += A06 * B05
	C08 += A07 * B01; C09 += A07 * B02; C10 += A07 * B03; C11 += A07 * B04
	C08 += A08 * B00; C09 += A08 * B01; C10 += A08 * B02; C11 += A08 * B03
	C09 += A09 * B00; C10 += A09 * B01; C11 += A09 * B02
	C10 += A10 * B00; C11 += A10 * B01
	C11 += A11 * B00

	local K: number
	K = C00 + M00 - M00; C00 -= K; C01 += K
	K = C06 + M06 - M06; C06 -= K; C07 += K
	K = C01 + M01 - M01; C01 -= K; C02 += K
	K = C07 + M07 - M07; C07 -= K; C08 += K
	K = C02 + M02 - M02; C02 -= K; C03 += K
	K = C08 + M08 - M08; C08 -= K; C09 += K
	K = C03 + M03 - M03; C03 -= K; C04 += K
	K = C09 + M09 - M09; C09 -= K; C10 += K
	K = C04 + M04 - M04; C04 -= K; C05 += K
	K = C10 + M10 - M10; C10 -= K; C11 += K
	K = C05 + M05 - M05; C05 -= K; C06 += K
	K = C11 + M11 - M11; C11 -= K; C00 += K * C19
	K = C06 + M06 - M06; C06 -= K; C07 += K
	K = C00 + M00 - M00; C00 -= K; C01 += K
	buffer.writef64(Out, 0, C00); buffer.writef64(Out, 8, C01); buffer.writef64(Out, 16, C02); buffer.writef64(Out, 24, C03)
	buffer.writef64(Out, 32, C04); buffer.writef64(Out, 40, C05); buffer.writef64(Out, 48, C06); buffer.writef64(Out, 56, C07)
	buffer.writef64(Out, 64, C08); buffer.writef64(Out, 72, C09); buffer.writef64(Out, 80, C10); buffer.writef64(Out, 88, C11)
end

function FieldPrime.Mul(ElementA: buffer, ElementB: buffer, Storage: buffer?): buffer
	local Buf = Storage or buffer.create(SIZE)
	MulCore(ElementA, ElementB, Buf)
	return Buf
end

@native
local function SquareCore(A: buffer, Out: buffer): ()
	local _ = buffer.readf64(Out, 88)
	local A11, A10, A09, A08, A07, A06 = buffer.readf64(A, 88), buffer.readf64(A, 80), buffer.readf64(A, 72), buffer.readf64(A, 64), buffer.readf64(A, 56), buffer.readf64(A, 48)
	local A05, A04, A03, A02, A01, A00 = buffer.readf64(A, 40), buffer.readf64(A, 32), buffer.readf64(A, 24), buffer.readf64(A, 16), buffer.readf64(A, 8), buffer.readf64(A, 0)
	local S07, S08, S09, S10, S11 = A07 * C38, A08 * C38, A09 * C38, A10 * C38, A11 * C38
	local D00 = A00 * 2

	local C00 = A00 * A00 + A06 * (A06 * C19)
	local C01 = A01 * D00
	local C02 = A02 * D00 + A01 * A01 + A07 * (A07 * C19)
	local C03 = A03 * D00 + A02 * (A01 * 2)
	C00 += A01 * S11; C01 += A02 * S11; C02 += A03 * S11; C03 += A04 * S11
	C00 += A02 * S10; C01 += A03 * S10; C02 += A04 * S10; C03 += A05 * S10
	C00 += A03 * S09; C01 += A04 * S09; C02 += A05 * S09; C03 += A06 * S09
	C00 += A04 * S08; C01 += A05 * S08; C02 += A06 * S08; C03 += A07 * S08
	C00 += A05 * S07; C01 += A06 * S07

	local D01, D02, D03 = A01 * 2, A02 * 2, A03 * 2
	local C04 = A04 * D00 + A02 * A02 + A08 * (A08 * C19) + A03 * D01
	local C05 = A05 * D00 + A04 * D01 + A03 * D02
	local C06 = A06 * D00 + A05 * D01 + A04 * D02 + A03 * A03 + A09 * (A09 * C19)
	local C07 = A07 * D00 + A06 * D01 + A05 * D02 + A04 * D03
	C04 += A05 * S11; C05 += A06 * S11; C06 += A07 * S11; C07 += A08 * S11
	C04 += A06 * S10; C05 += A07 * S10; C06 += A08 * S10; C07 += A09 * S10
	C04 += A07 * S09; C05 += A08 * S09

	local D04, D05 = A04 * 2, A05 * 2
	local C08 = A08 * D00 + A07 * D01 + A06 * D02 + A05 * D03 + A04 * A04 + A10 * (A10 * C19) + A09 * S11
	local C09 = A09 * D00 + A08 * D01 + A07 * D02 + A06 * D03 + A05 * D04 + A10 * S11
	local C10 = A10 * D00 + A09 * D01 + A08 * D02 + A07 * D03 + A06 * D04 + A05 * A05 + A11 * (A11 * C19)
	local C11 = A11 * D00 + A10 * D01 + A09 * D02 + A08 * D03 + A07 * D04 + A06 * D05

	local K: number
	K = C00 + M00 - M00; C00 -= K; C01 += K
	K = C06 + M06 - M06; C06 -= K; C07 += K
	K = C01 + M01 - M01; C01 -= K; C02 += K
	K = C07 + M07 - M07; C07 -= K; C08 += K
	K = C02 + M02 - M02; C02 -= K; C03 += K
	K = C08 + M08 - M08; C08 -= K; C09 += K
	K = C03 + M03 - M03; C03 -= K; C04 += K
	K = C09 + M09 - M09; C09 -= K; C10 += K
	K = C04 + M04 - M04; C04 -= K; C05 += K
	K = C10 + M10 - M10; C10 -= K; C11 += K
	K = C05 + M05 - M05; C05 -= K; C06 += K
	K = C11 + M11 - M11; C11 -= K; C00 += K * C19
	K = C06 + M06 - M06; C06 -= K; C07 += K
	K = C00 + M00 - M00; C00 -= K; C01 += K
	buffer.writef64(Out, 0, C00); buffer.writef64(Out, 8, C01); buffer.writef64(Out, 16, C02); buffer.writef64(Out, 24, C03)
	buffer.writef64(Out, 32, C04); buffer.writef64(Out, 40, C05); buffer.writef64(Out, 48, C06); buffer.writef64(Out, 56, C07)
	buffer.writef64(Out, 64, C08); buffer.writef64(Out, 72, C09); buffer.writef64(Out, 80, C10); buffer.writef64(Out, 88, C11)
end

function FieldPrime.Square(ElementA: buffer, Storage: buffer?): buffer
	local Buf = Storage or buffer.create(SIZE)
	SquareCore(ElementA, Buf)
	return Buf
end

@native
local function NSquareCore(ElementA: buffer, SquareCount: number, Out: buffer): ()
	local _ = buffer.readf64(Out, 88)
	local A11, A10, A09, A08, A07, A06 = buffer.readf64(ElementA, 88), buffer.readf64(ElementA, 80), buffer.readf64(ElementA, 72), buffer.readf64(ElementA, 64), buffer.readf64(ElementA, 56), buffer.readf64(ElementA, 48)
	local A05, A04, A03, A02, A01, A00 = buffer.readf64(ElementA, 40), buffer.readf64(ElementA, 32), buffer.readf64(ElementA, 24), buffer.readf64(ElementA, 16), buffer.readf64(ElementA, 8), buffer.readf64(ElementA, 0)
	for _ = 1, SquareCount do
		local S07, S08, S09, S10, S11 = A07 * C38, A08 * C38, A09 * C38, A10 * C38, A11 * C38
		local D00 = A00 * 2

		local C00 = A00 * A00 + A06 * (A06 * C19)
		local C01 = A01 * D00
		local C02 = A02 * D00 + A01 * A01 + A07 * (A07 * C19)
		local C03 = A03 * D00 + A02 * (A01 * 2)
		C00 += A01 * S11; C01 += A02 * S11; C02 += A03 * S11; C03 += A04 * S11
		C00 += A02 * S10; C01 += A03 * S10; C02 += A04 * S10; C03 += A05 * S10
		C00 += A03 * S09; C01 += A04 * S09; C02 += A05 * S09; C03 += A06 * S09
		C00 += A04 * S08; C01 += A05 * S08; C02 += A06 * S08; C03 += A07 * S08
		C00 += A05 * S07; C01 += A06 * S07

		local D01, D02, D03 = A01 * 2, A02 * 2, A03 * 2
		local C04 = A04 * D00 + A02 * A02 + A08 * (A08 * C19) + A03 * D01
		local C05 = A05 * D00 + A04 * D01 + A03 * D02
		local C06 = A06 * D00 + A05 * D01 + A04 * D02 + A03 * A03 + A09 * (A09 * C19)
		local C07 = A07 * D00 + A06 * D01 + A05 * D02 + A04 * D03
		C04 += A05 * S11; C05 += A06 * S11; C06 += A07 * S11; C07 += A08 * S11
		C04 += A06 * S10; C05 += A07 * S10; C06 += A08 * S10; C07 += A09 * S10
		C04 += A07 * S09; C05 += A08 * S09

		local D04, D05 = A04 * 2, A05 * 2
		local C08 = A08 * D00 + A07 * D01 + A06 * D02 + A05 * D03 + A04 * A04 + A10 * (A10 * C19) + A09 * S11
		local C09 = A09 * D00 + A08 * D01 + A07 * D02 + A06 * D03 + A05 * D04 + A10 * S11
		local C10 = A10 * D00 + A09 * D01 + A08 * D02 + A07 * D03 + A06 * D04 + A05 * A05 + A11 * (A11 * C19)
		local C11 = A11 * D00 + A10 * D01 + A09 * D02 + A08 * D03 + A07 * D04 + A06 * D05

		local K: number
		K = C00 + M00 - M00; C00 -= K; C01 += K
		K = C06 + M06 - M06; C06 -= K; C07 += K
		K = C01 + M01 - M01; C01 -= K; C02 += K
		K = C07 + M07 - M07; C07 -= K; C08 += K
		K = C02 + M02 - M02; C02 -= K; C03 += K
		K = C08 + M08 - M08; C08 -= K; C09 += K
		K = C03 + M03 - M03; C03 -= K; C04 += K
		K = C09 + M09 - M09; C09 -= K; C10 += K
		K = C04 + M04 - M04; C04 -= K; C05 += K
		K = C10 + M10 - M10; C10 -= K; C11 += K
		K = C05 + M05 - M05; C05 -= K; C06 += K
		K = C11 + M11 - M11; C11 -= K; C00 += K * C19
		K = C06 + M06 - M06; C06 -= K; C07 += K
		K = C00 + M00 - M00; C00 -= K; C01 += K
		A00, A01, A02, A03, A04, A05 = C00, C01, C02, C03, C04, C05
		A06, A07, A08, A09, A10, A11 = C06, C07, C08, C09, C10, C11
	end
	buffer.writef64(Out, 0, A00); buffer.writef64(Out, 8, A01); buffer.writef64(Out, 16, A02); buffer.writef64(Out, 24, A03)
	buffer.writef64(Out, 32, A04); buffer.writef64(Out, 40, A05); buffer.writef64(Out, 48, A06); buffer.writef64(Out, 56, A07)
	buffer.writef64(Out, 64, A08); buffer.writef64(Out, 72, A09); buffer.writef64(Out, 80, A10); buffer.writef64(Out, 88, A11)
end

function FieldPrime.NSquare(ElementA: buffer, SquareCount: number, Storage: buffer?): buffer
	if SquareCount <= 0 then
		if Storage and Storage ~= ElementA then
			buffer.copy(Storage, 0, ElementA, 0, SIZE)
			return Storage
		end
		return ElementA
	end
	local Buf = Storage or buffer.create(SIZE)
	NSquareCore(ElementA, SquareCount, Buf)
	return Buf
end

local MAX_L00 = 2 ^ 22 - 19
local SUM_MAX_1_11 = 9 * (2 ^ 21 - 1) + 2 * (2 ^ 22 - 1)

@native
local function CanonicalizeCore(ElementA: buffer, Out: buffer): ()
	local _ = buffer.readf64(Out, 88)
	local A11, A10, A09, A08, A07, A06 = buffer.readf64(ElementA, 88), buffer.readf64(ElementA, 80), buffer.readf64(ElementA, 72), buffer.readf64(ElementA, 64), buffer.readf64(ElementA, 56), buffer.readf64(ElementA, 48)
	local A05, A04, A03, A02, A01, A00 = buffer.readf64(ElementA, 40), buffer.readf64(ElementA, 32), buffer.readf64(ElementA, 24), buffer.readf64(ElementA, 16), buffer.readf64(ElementA, 8), buffer.readf64(ElementA, 0)
	local Q: number

	for _ = 1, 2 do
		Q = math.floor(A00 * 2 ^ -22) * 2 ^ 22; A00 -= Q; A01 += Q
		Q = math.floor(A01 * 2 ^ -43) * 2 ^ 43; A01 -= Q; A02 += Q
		Q = math.floor(A02 * 2 ^ -64) * 2 ^ 64; A02 -= Q; A03 += Q
		Q = math.floor(A03 * 2 ^ -85) * 2 ^ 85; A03 -= Q; A04 += Q
		Q = math.floor(A04 * 2 ^ -107) * 2 ^ 107; A04 -= Q; A05 += Q
		Q = math.floor(A05 * 2 ^ -128) * 2 ^ 128; A05 -= Q; A06 += Q
		Q = math.floor(A06 * 2 ^ -149) * 2 ^ 149; A06 -= Q; A07 += Q
		Q = math.floor(A07 * 2 ^ -170) * 2 ^ 170; A07 -= Q; A08 += Q
		Q = math.floor(A08 * 2 ^ -192) * 2 ^ 192; A08 -= Q; A09 += Q
		Q = math.floor(A09 * 2 ^ -213) * 2 ^ 213; A09 -= Q; A10 += Q
		Q = math.floor(A10 * 2 ^ -234) * 2 ^ 234; A10 -= Q; A11 += Q
		Q = math.floor(A11 * 2 ^ -255) * 2 ^ 255; A11 -= Q; A00 += Q * C19
	end

	local Diff = SUM_MAX_1_11 - (A01 * 2 ^ -22 + A02 * 2 ^ -43 + A03 * 2 ^ -64 + A04 * 2 ^ -85 + A05 * 2 ^ -107 + A06 * 2 ^ -128 + A07 * 2 ^ -149 + A08 * 2 ^ -170 + A09 * 2 ^ -192 + A10 * 2 ^ -213 + A11 * 2 ^ -234)
	local Mask = -math.floor((Diff - math.floor((A00 + 19) * 2 ^ -22)) * 2 ^ -30)
	local Keep = 1 - Mask
	buffer.writef64(Out, 0, A00 - Mask * MAX_L00); buffer.writef64(Out, 8, A01 * Keep); buffer.writef64(Out, 16, A02 * Keep); buffer.writef64(Out, 24, A03 * Keep)
	buffer.writef64(Out, 32, A04 * Keep); buffer.writef64(Out, 40, A05 * Keep); buffer.writef64(Out, 48, A06 * Keep); buffer.writef64(Out, 56, A07 * Keep)
	buffer.writef64(Out, 64, A08 * Keep); buffer.writef64(Out, 72, A09 * Keep); buffer.writef64(Out, 80, A10 * Keep); buffer.writef64(Out, 88, A11 * Keep)
end

function FieldPrime.Canonicalize(ElementA: buffer, Storage: buffer?): buffer
	local Buf = Storage or buffer.create(SIZE)
	CanonicalizeCore(ElementA, Buf)
	return Buf
end

@native
function FieldPrime.Eqz(ElementA: buffer): boolean
	local Canonical = CANON_SCRATCH
	CanonicalizeCore(ElementA, Canonical)
	return buffer.readf64(Canonical, 0)
		+ buffer.readf64(Canonical, 8)
		+ buffer.readf64(Canonical, 16)
		+ buffer.readf64(Canonical, 24)
		+ buffer.readf64(Canonical, 32)
		+ buffer.readf64(Canonical, 40)
		+ buffer.readf64(Canonical, 48)
		+ buffer.readf64(Canonical, 56)
		+ buffer.readf64(Canonical, 64)
		+ buffer.readf64(Canonical, 72)
		+ buffer.readf64(Canonical, 80)
		+ buffer.readf64(Canonical, 88) == 0
end

@native
function FieldPrime.EqzAt(Point: buffer, Offset: number): boolean
	local Canonical = CANON_SCRATCH
	for Off = 0, 88, 8 do
		buffer.writef64(Canonical, Off, buffer.readf64(Point, Offset + Off))
	end
	CanonicalizeCore(Canonical, Canonical)
	return buffer.readf64(Canonical, 0)
		+ buffer.readf64(Canonical, 8)
		+ buffer.readf64(Canonical, 16)
		+ buffer.readf64(Canonical, 24)
		+ buffer.readf64(Canonical, 32)
		+ buffer.readf64(Canonical, 40)
		+ buffer.readf64(Canonical, 48)
		+ buffer.readf64(Canonical, 56)
		+ buffer.readf64(Canonical, 64)
		+ buffer.readf64(Canonical, 72)
		+ buffer.readf64(Canonical, 80)
		+ buffer.readf64(Canonical, 88) == 0
end

@native
local function EqCore(ElementA: buffer, ElementB: buffer): boolean
	local Scratch = CANON_SCRATCH
	buffer.writef64(Scratch, 0, buffer.readf64(ElementA, 0) - buffer.readf64(ElementB, 0)); buffer.writef64(Scratch, 8, buffer.readf64(ElementA, 8) - buffer.readf64(ElementB, 8)); buffer.writef64(Scratch, 16, buffer.readf64(ElementA, 16) - buffer.readf64(ElementB, 16)); buffer.writef64(Scratch, 24, buffer.readf64(ElementA, 24) - buffer.readf64(ElementB, 24))
	buffer.writef64(Scratch, 32, buffer.readf64(ElementA, 32) - buffer.readf64(ElementB, 32)); buffer.writef64(Scratch, 40, buffer.readf64(ElementA, 40) - buffer.readf64(ElementB, 40)); buffer.writef64(Scratch, 48, buffer.readf64(ElementA, 48) - buffer.readf64(ElementB, 48)); buffer.writef64(Scratch, 56, buffer.readf64(ElementA, 56) - buffer.readf64(ElementB, 56))
	buffer.writef64(Scratch, 64, buffer.readf64(ElementA, 64) - buffer.readf64(ElementB, 64)); buffer.writef64(Scratch, 72, buffer.readf64(ElementA, 72) - buffer.readf64(ElementB, 72)); buffer.writef64(Scratch, 80, buffer.readf64(ElementA, 80) - buffer.readf64(ElementB, 80)); buffer.writef64(Scratch, 88, buffer.readf64(ElementA, 88) - buffer.readf64(ElementB, 88))
	CanonicalizeCore(Scratch, Scratch)
	local Acc = 0
	for LimbIndex = 0, 88, 8 do
		Acc = bit32.bor(Acc, buffer.readu32(Scratch, LimbIndex), buffer.readu32(Scratch, LimbIndex + 4))
	end
	return Acc == 0
end

FieldPrime.Eq = EqCore

local INV_RADIX26 = 2 ^ -26
local INV19_MOD_2_26 = 7064091
local M26 = 3 * 2 ^ 77
local M21 = 3 * 2 ^ 72
local C19_21 = 19 / 2097152
local TWO_POW_32 = 4294967296

@native
local function Divsteps26(ZetaIn: number, FIn: number, GIn: number): (number, number, number, number, number)
	local Zeta = bit32.bor(ZetaIn, 0)
	local F = bit32.bor(FIn, 0)
	local G = bit32.bor(GIn, 0)
	local U, V, Q, R = 1, 0, 0, 1

	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end
	do
		local C2 = bit32.arshift(bit32.lshift(G, 31), 31)
		local C1 = bit32.band(bit32.arshift(Zeta, 31), C2)
		Zeta = bit32.bor(bit32.bxor(Zeta, C1) - 1, 0)
		local TF = bit32.bxor(bit32.band(F, C2), C1)
		local TU = bit32.bxor(bit32.band(U, C2), C1)
		local TV = bit32.bxor(bit32.band(V, C2), C1)
		F = bit32.bxor(bit32.band(bit32.bxor(F, G), C1), F)
		U = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(U, Q), C1), U), 1)
		V = bit32.lshift(bit32.bxor(bit32.band(bit32.bxor(V, R), C1), V), 1)
		G = bit32.arshift(bit32.bor(bit32.bor(G + TF, 0) - C1, 0), 1)
		Q = bit32.bor(bit32.bor(Q + TU, 0) - C1, 0)
		R = bit32.bor(bit32.bor(R + TV, 0) - C1, 0)
	end

	return Zeta,
		U - bit32.rshift(U, 31) * TWO_POW_32,
		V - bit32.rshift(V, 31) * TWO_POW_32,
		Q - bit32.rshift(Q, 31) * TWO_POW_32,
		R - bit32.rshift(R, 31) * TWO_POW_32
end

@native
local function InvertCore(ElementA: buffer, Out: buffer, Canonical: buffer, FB: buffer, GB: buffer, DB: buffer, EB: buffer): ()
	CanonicalizeCore(ElementA, Canonical)

	buffer.writef64(FB, 0, -19)
	for Off = 8, 64, 8 do
		buffer.writef64(FB, Off, 0)
	end
	buffer.writef64(FB, 72, 2097152)

	local Acc = buffer.readf64(Canonical, 0) + buffer.readf64(Canonical, 8)
	local K = Acc + M26 - M26; buffer.writef64(GB, 0, Acc - K); Acc = K * INV_RADIX26
	Acc += buffer.readf64(Canonical, 16) * 2 ^ -26
	K = Acc + M26 - M26; buffer.writef64(GB, 8, Acc - K); Acc = K * INV_RADIX26
	Acc += buffer.readf64(Canonical, 24) * 2 ^ -52
	K = Acc + M26 - M26; buffer.writef64(GB, 16, Acc - K); Acc = K * INV_RADIX26
	Acc += buffer.readf64(Canonical, 32) * 2 ^ -78
	K = Acc + M26 - M26; buffer.writef64(GB, 24, Acc - K); Acc = K * INV_RADIX26
	Acc += (buffer.readf64(Canonical, 40) + buffer.readf64(Canonical, 48)) * 2 ^ -104
	K = Acc + M26 - M26; buffer.writef64(GB, 32, Acc - K); Acc = K * INV_RADIX26
	Acc += buffer.readf64(Canonical, 56) * 2 ^ -130
	K = Acc + M26 - M26; buffer.writef64(GB, 40, Acc - K); Acc = K * INV_RADIX26
	Acc += buffer.readf64(Canonical, 64) * 2 ^ -156
	K = Acc + M26 - M26; buffer.writef64(GB, 48, Acc - K); Acc = K * INV_RADIX26
	Acc += buffer.readf64(Canonical, 72) * 2 ^ -182
	K = Acc + M26 - M26; buffer.writef64(GB, 56, Acc - K); Acc = K * INV_RADIX26
	Acc += buffer.readf64(Canonical, 80) * 2 ^ -208
	K = Acc + M26 - M26; buffer.writef64(GB, 64, Acc - K); Acc = K * INV_RADIX26
	buffer.writef64(GB, 72, Acc + buffer.readf64(Canonical, 88) * 2 ^ -234)

	for Off = 0, 72, 8 do
		buffer.writef64(DB, Off, 0)
		buffer.writef64(EB, Off, 0)
	end

	local Zeta = 0xFFFFFFFF
	do
		local U: number, V: number, Q: number, R: number
		Zeta, U, V, Q, R = Divsteps26(Zeta, buffer.readf64(FB, 0), buffer.readf64(GB, 0))
		local CF = (U * buffer.readf64(FB, 0) + V * buffer.readf64(GB, 0)) * INV_RADIX26
		local CG = (Q * buffer.readf64(FB, 0) + R * buffer.readf64(GB, 0)) * INV_RADIX26
		for Off = 8, 72, 8 do
			local Fi, Gi = buffer.readf64(FB, Off), buffer.readf64(GB, Off)
			local TF = U * Fi + V * Gi + CF
			local K1 = TF + M26 - M26
			buffer.writef64(FB, Off - 8, TF - K1)
			CF = K1 * INV_RADIX26
			local TG = Q * Fi + R * Gi + CG
			K1 = TG + M26 - M26
			buffer.writef64(GB, Off - 8, TG - K1)
			CG = K1 * INV_RADIX26
		end
		buffer.writef64(FB, 72, CF)
		buffer.writef64(GB, 72, CG)

		local MD = V - (V + M26 - M26)
		local PD = MD * INV19_MOD_2_26
		local KD = PD - (PD + M26 - M26)
		local TD8 = KD * 2097152
		local K8D = TD8 + M26 - M26
		buffer.writef64(DB, 64, TD8 - K8D)
		local CD = K8D * INV_RADIX26
		local TopD = CD + M21 - M21
		buffer.writef64(DB, 72, CD - TopD)
		buffer.writef64(DB, 0, (V - 19 * KD) * INV_RADIX26 + TopD * C19_21)

		local ME = R - (R + M26 - M26)
		local PE = ME * INV19_MOD_2_26
		local KE = PE - (PE + M26 - M26)
		local TE8 = KE * 2097152
		local K8E = TE8 + M26 - M26
		buffer.writef64(EB, 64, TE8 - K8E)
		local CE = K8E * INV_RADIX26
		local TopE = CE + M21 - M21
		buffer.writef64(EB, 72, CE - TopE)
		buffer.writef64(EB, 0, (R - 19 * KE) * INV_RADIX26 + TopE * C19_21)
	end

	for Step = 2, 22 do
		local U: number, V: number, Q: number, R: number
		Zeta, U, V, Q, R = Divsteps26(Zeta, buffer.readf64(FB, 0), buffer.readf64(GB, 0))

		local CF = (U * buffer.readf64(FB, 0) + V * buffer.readf64(GB, 0)) * INV_RADIX26
		local CG = (Q * buffer.readf64(FB, 0) + R * buffer.readf64(GB, 0)) * INV_RADIX26
		if Step <= 14 then
			do local Fi, Gi = buffer.readf64(FB, 8), buffer.readf64(GB, 8); local TF = U * Fi + V * Gi + CF; local K1 = TF + M26 - M26; buffer.writef64(FB, 0, TF - K1); CF = K1 * INV_RADIX26; local TG = Q * Fi + R * Gi + CG; K1 = TG + M26 - M26; buffer.writef64(GB, 0, TG - K1); CG = K1 * INV_RADIX26 end
			do local Fi, Gi = buffer.readf64(FB, 16), buffer.readf64(GB, 16); local TF = U * Fi + V * Gi + CF; local K1 = TF + M26 - M26; buffer.writef64(FB, 8, TF - K1); CF = K1 * INV_RADIX26; local TG = Q * Fi + R * Gi + CG; K1 = TG + M26 - M26; buffer.writef64(GB, 8, TG - K1); CG = K1 * INV_RADIX26 end
			do local Fi, Gi = buffer.readf64(FB, 24), buffer.readf64(GB, 24); local TF = U * Fi + V * Gi + CF; local K1 = TF + M26 - M26; buffer.writef64(FB, 16, TF - K1); CF = K1 * INV_RADIX26; local TG = Q * Fi + R * Gi + CG; K1 = TG + M26 - M26; buffer.writef64(GB, 16, TG - K1); CG = K1 * INV_RADIX26 end
			do local Fi, Gi = buffer.readf64(FB, 32), buffer.readf64(GB, 32); local TF = U * Fi + V * Gi + CF; local K1 = TF + M26 - M26; buffer.writef64(FB, 24, TF - K1); CF = K1 * INV_RADIX26; local TG = Q * Fi + R * Gi + CG; K1 = TG + M26 - M26; buffer.writef64(GB, 24, TG - K1); CG = K1 * INV_RADIX26 end
			do local Fi, Gi = buffer.readf64(FB, 40), buffer.readf64(GB, 40); local TF = U * Fi + V * Gi + CF; local K1 = TF + M26 - M26; buffer.writef64(FB, 32, TF - K1); CF = K1 * INV_RADIX26; local TG = Q * Fi + R * Gi + CG; K1 = TG + M26 - M26; buffer.writef64(GB, 32, TG - K1); CG = K1 * INV_RADIX26 end
			do local Fi, Gi = buffer.readf64(FB, 48), buffer.readf64(GB, 48); local TF = U * Fi + V * Gi + CF; local K1 = TF + M26 - M26; buffer.writef64(FB, 40, TF - K1); CF = K1 * INV_RADIX26; local TG = Q * Fi + R * Gi + CG; K1 = TG + M26 - M26; buffer.writef64(GB, 40, TG - K1); CG = K1 * INV_RADIX26 end
			do local Fi, Gi = buffer.readf64(FB, 56), buffer.readf64(GB, 56); local TF = U * Fi + V * Gi + CF; local K1 = TF + M26 - M26; buffer.writef64(FB, 48, TF - K1); CF = K1 * INV_RADIX26; local TG = Q * Fi + R * Gi + CG; K1 = TG + M26 - M26; buffer.writef64(GB, 48, TG - K1); CG = K1 * INV_RADIX26 end
			do local Fi, Gi = buffer.readf64(FB, 64), buffer.readf64(GB, 64); local TF = U * Fi + V * Gi + CF; local K1 = TF + M26 - M26; buffer.writef64(FB, 56, TF - K1); CF = K1 * INV_RADIX26; local TG = Q * Fi + R * Gi + CG; K1 = TG + M26 - M26; buffer.writef64(GB, 56, TG - K1); CG = K1 * INV_RADIX26 end
			do local Fi, Gi = buffer.readf64(FB, 72), buffer.readf64(GB, 72); local TF = U * Fi + V * Gi + CF; local K1 = TF + M26 - M26; buffer.writef64(FB, 64, TF - K1); CF = K1 * INV_RADIX26; local TG = Q * Fi + R * Gi + CG; K1 = TG + M26 - M26; buffer.writef64(GB, 64, TG - K1); CG = K1 * INV_RADIX26 end
			buffer.writef64(FB, 72, CF)
			buffer.writef64(GB, 72, CG)
		else
			local LastOff = (23 - Step) * 8
			for Off = 8, LastOff, 8 do
				local Fi, Gi = buffer.readf64(FB, Off), buffer.readf64(GB, Off)
				local TF = U * Fi + V * Gi + CF
				local K1 = TF + M26 - M26
				buffer.writef64(FB, Off - 8, TF - K1)
				CF = K1 * INV_RADIX26
				local TG = Q * Fi + R * Gi + CG
				K1 = TG + M26 - M26
				buffer.writef64(GB, Off - 8, TG - K1)
				CG = K1 * INV_RADIX26
			end
			buffer.writef64(FB, LastOff, CF)
			buffer.writef64(GB, LastOff, CG)
		end

		local D0 = buffer.readf64(DB, 0)
		local E0 = buffer.readf64(EB, 0)
		local TD0 = U * D0 + V * E0
		local MD = TD0 - (TD0 + M26 - M26)
		local PD = MD * INV19_MOD_2_26
		local KD = PD - (PD + M26 - M26)
		local CD = (TD0 - 19 * KD) * INV_RADIX26

		local TE0 = Q * D0 + R * E0
		local ME = TE0 - (TE0 + M26 - M26)
		local PE = ME * INV19_MOD_2_26
		local KE = PE - (PE + M26 - M26)
		local CE = (TE0 - 19 * KE) * INV_RADIX26

		do local Di, Ei = buffer.readf64(DB, 8), buffer.readf64(EB, 8); local TD = U * Di + V * Ei + CD; local K1 = TD + M26 - M26; buffer.writef64(DB, 0, TD - K1); CD = K1 * INV_RADIX26; local TE = Q * Di + R * Ei + CE; K1 = TE + M26 - M26; buffer.writef64(EB, 0, TE - K1); CE = K1 * INV_RADIX26 end
		do local Di, Ei = buffer.readf64(DB, 16), buffer.readf64(EB, 16); local TD = U * Di + V * Ei + CD; local K1 = TD + M26 - M26; buffer.writef64(DB, 8, TD - K1); CD = K1 * INV_RADIX26; local TE = Q * Di + R * Ei + CE; K1 = TE + M26 - M26; buffer.writef64(EB, 8, TE - K1); CE = K1 * INV_RADIX26 end
		do local Di, Ei = buffer.readf64(DB, 24), buffer.readf64(EB, 24); local TD = U * Di + V * Ei + CD; local K1 = TD + M26 - M26; buffer.writef64(DB, 16, TD - K1); CD = K1 * INV_RADIX26; local TE = Q * Di + R * Ei + CE; K1 = TE + M26 - M26; buffer.writef64(EB, 16, TE - K1); CE = K1 * INV_RADIX26 end
		do local Di, Ei = buffer.readf64(DB, 32), buffer.readf64(EB, 32); local TD = U * Di + V * Ei + CD; local K1 = TD + M26 - M26; buffer.writef64(DB, 24, TD - K1); CD = K1 * INV_RADIX26; local TE = Q * Di + R * Ei + CE; K1 = TE + M26 - M26; buffer.writef64(EB, 24, TE - K1); CE = K1 * INV_RADIX26 end
		do local Di, Ei = buffer.readf64(DB, 40), buffer.readf64(EB, 40); local TD = U * Di + V * Ei + CD; local K1 = TD + M26 - M26; buffer.writef64(DB, 32, TD - K1); CD = K1 * INV_RADIX26; local TE = Q * Di + R * Ei + CE; K1 = TE + M26 - M26; buffer.writef64(EB, 32, TE - K1); CE = K1 * INV_RADIX26 end
		do local Di, Ei = buffer.readf64(DB, 48), buffer.readf64(EB, 48); local TD = U * Di + V * Ei + CD; local K1 = TD + M26 - M26; buffer.writef64(DB, 40, TD - K1); CD = K1 * INV_RADIX26; local TE = Q * Di + R * Ei + CE; K1 = TE + M26 - M26; buffer.writef64(EB, 40, TE - K1); CE = K1 * INV_RADIX26 end
		do local Di, Ei = buffer.readf64(DB, 56), buffer.readf64(EB, 56); local TD = U * Di + V * Ei + CD; local K1 = TD + M26 - M26; buffer.writef64(DB, 48, TD - K1); CD = K1 * INV_RADIX26; local TE = Q * Di + R * Ei + CE; K1 = TE + M26 - M26; buffer.writef64(EB, 48, TE - K1); CE = K1 * INV_RADIX26 end
		do local Di, Ei = buffer.readf64(DB, 64), buffer.readf64(EB, 64); local TD = U * Di + V * Ei + CD; local K1 = TD + M26 - M26; buffer.writef64(DB, 56, TD - K1); CD = K1 * INV_RADIX26; local TE = Q * Di + R * Ei + CE; K1 = TE + M26 - M26; buffer.writef64(EB, 56, TE - K1); CE = K1 * INV_RADIX26 end

		local D9 = buffer.readf64(DB, 72)
		local E9 = buffer.readf64(EB, 72)
		local TD8 = U * D9 + V * E9 + CD + KD * 2097152
		local K8D = TD8 + M26 - M26
		buffer.writef64(DB, 64, TD8 - K8D)
		CD = K8D * INV_RADIX26
		local TopD = CD + M21 - M21
		buffer.writef64(DB, 72, CD - TopD)
		buffer.writef64(DB, 0, buffer.readf64(DB, 0) + TopD * C19_21)

		local TE8 = Q * D9 + R * E9 + CE + KE * 2097152
		local K8E = TE8 + M26 - M26
		buffer.writef64(EB, 64, TE8 - K8E)
		CE = K8E * INV_RADIX26
		local TopE = CE + M21 - M21
		buffer.writef64(EB, 72, CE - TopE)
		buffer.writef64(EB, 0, buffer.readf64(EB, 0) + TopE * C19_21)
	end

	do
		local U: number, V: number
		Zeta, U, V = Divsteps26(Zeta, buffer.readf64(FB, 0), buffer.readf64(GB, 0))
		local CF = (U * buffer.readf64(FB, 0) + V * buffer.readf64(GB, 0)) * INV_RADIX26
		buffer.writef64(FB, 0, U * buffer.readf64(FB, 8) + V * buffer.readf64(GB, 8) + CF)

		local TD0 = U * buffer.readf64(DB, 0) + V * buffer.readf64(EB, 0)
		local MD = TD0 - (TD0 + M26 - M26)
		local PD = MD * INV19_MOD_2_26
		local KD = PD - (PD + M26 - M26)
		local CD = (TD0 - 19 * KD) * INV_RADIX26
		for Off = 8, 64, 8 do
			local TD = U * buffer.readf64(DB, Off) + V * buffer.readf64(EB, Off) + CD
			local K1 = TD + M26 - M26
			buffer.writef64(DB, Off - 8, TD - K1)
			CD = K1 * INV_RADIX26
		end
		local TD8 = U * buffer.readf64(DB, 72) + V * buffer.readf64(EB, 72) + CD + KD * 2097152
		local K8D = TD8 + M26 - M26
		buffer.writef64(DB, 64, TD8 - K8D)
		CD = K8D * INV_RADIX26
		local TopD = CD + M21 - M21
		buffer.writef64(DB, 72, CD - TopD)
		buffer.writef64(DB, 0, buffer.readf64(DB, 0) + TopD * C19_21)
	end

	local Sign = 1 - 2 * bit32.rshift(bit32.bor(buffer.readf64(FB, 0), 0), 31)
	buffer.writef64(Out, 0, buffer.readf64(DB, 0) * Sign)
	buffer.writef64(Out, 8, buffer.readf64(DB, 8) * (Sign * 2 ^ 26))
	buffer.writef64(Out, 16, buffer.readf64(DB, 16) * (Sign * 2 ^ 52))
	buffer.writef64(Out, 24, buffer.readf64(DB, 24) * (Sign * 2 ^ 78))
	buffer.writef64(Out, 32, buffer.readf64(DB, 32) * (Sign * 2 ^ 104))
	buffer.writef64(Out, 40, 0)
	buffer.writef64(Out, 48, buffer.readf64(DB, 40) * (Sign * 2 ^ 130))
	buffer.writef64(Out, 56, buffer.readf64(DB, 48) * (Sign * 2 ^ 156))
	buffer.writef64(Out, 64, buffer.readf64(DB, 56) * (Sign * 2 ^ 182))
	buffer.writef64(Out, 72, buffer.readf64(DB, 64) * (Sign * 2 ^ 208))
	buffer.writef64(Out, 80, 0)
	buffer.writef64(Out, 88, buffer.readf64(DB, 72) * (Sign * 2 ^ 234))
	CarryCore(Out, Out)
end

function FieldPrime.Invert(ElementA: buffer, Storage: buffer?): buffer
	local Buf = Storage or buffer.create(SIZE)
	InvertCore(ElementA, Buf, CANON_SCRATCH, INV_T0, INV_T1, INV_T2, INV_T3)
	return Buf
end

@native
local function SqrtDivCore(ElementU: buffer, ElementV: buffer, Candidate: buffer): boolean
	local T0, T1, T2, T3, T4 = INV_T0, INV_T1, INV_T2, INV_T3, INV_T4

	CarryCore(ElementU, ElementU)

	SquareCore(ElementV, T0)
	MulCore(ElementV, T0, T1)
	MulCore(ElementU, T1, T1)
	SquareCore(T0, T0)
	MulCore(T1, T0, T0)

	SquareCore(T0, T2)
	MulCore(T2, T0, T2)
	NSquareCore(T2, 2, T3)
	MulCore(T3, T2, T3)
	NSquareCore(T3, 4, T4)
	MulCore(T4, T3, T3)
	NSquareCore(T3, 8, T4)
	MulCore(T4, T3, T3)
	NSquareCore(T3, 2, T4)
	MulCore(T4, T2, T2)
	NSquareCore(T3, 16, T4)
	MulCore(T4, T3, T3)
	NSquareCore(T3, 18, T3)
	MulCore(T3, T2, T2)
	NSquareCore(T2, 50, T3)
	MulCore(T3, T2, T3)
	NSquareCore(T3, 100, T4)
	MulCore(T4, T3, T3)
	NSquareCore(T3, 50, T3)
	MulCore(T3, T2, T3)
	NSquareCore(T3, 2, T3)
	MulCore(T3, T0, T3)

	MulCore(T1, T3, Candidate)
	SquareCore(Candidate, T0)
	MulCore(ElementV, T0, T0)

	if EqCore(T0, ElementU) then
		return true
	end

	MulCore(Candidate, SQUARES, Candidate)
	SquareCore(Candidate, T0)
	MulCore(ElementV, T0, T0)
	return EqCore(T0, ElementU)
end

function FieldPrime.SqrtDiv(ElementU: buffer, ElementV: buffer, Storage: buffer?): buffer?
	local Candidate = Storage or buffer.create(SIZE)
	if SqrtDivCore(ElementU, ElementV, Candidate) then
		return Candidate
	end
	return nil
end

@native
function FieldPrime.EncodeInto(ElementA: buffer, Out: buffer): ()
	local Canonical = CANON_SCRATCH
	CanonicalizeCore(ElementA, Canonical)

	local L0 = bit32.bor(buffer.readf64(Canonical, 0), 0)
	local L1 = bit32.bor(buffer.readf64(Canonical, 8) * 2 ^ -22, 0)
	local L2 = bit32.bor(buffer.readf64(Canonical, 16) * 2 ^ -43, 0)
	buffer.writeu32(Out, 0, bit32.bor(L0, bit32.lshift(L1, 22)))
	buffer.writeu32(Out, 4, bit32.bor(bit32.rshift(L1, 10), bit32.lshift(L2, 11)))

	local L3 = bit32.bor(buffer.readf64(Canonical, 24) * 2 ^ -64, 0)
	local L4 = bit32.bor(buffer.readf64(Canonical, 32) * 2 ^ -85, 0)
	local L5 = bit32.bor(buffer.readf64(Canonical, 40) * 2 ^ -107, 0)
	buffer.writeu32(Out, 8, bit32.bor(L3, bit32.lshift(L4, 21)))
	buffer.writeu32(Out, 12, bit32.bor(bit32.rshift(L4, 11), bit32.lshift(L5, 11)))

	local L6 = bit32.bor(buffer.readf64(Canonical, 48) * 2 ^ -128, 0)
	local L7 = bit32.bor(buffer.readf64(Canonical, 56) * 2 ^ -149, 0)
	local L8 = bit32.bor(buffer.readf64(Canonical, 64) * 2 ^ -170, 0)
	buffer.writeu32(Out, 16, bit32.bor(L6, bit32.lshift(L7, 21)))
	buffer.writeu32(Out, 20, bit32.bor(bit32.rshift(L7, 11), bit32.lshift(L8, 10)))

	local L9 = bit32.bor(buffer.readf64(Canonical, 72) * 2 ^ -192, 0)
	local L10 = bit32.bor(buffer.readf64(Canonical, 80) * 2 ^ -213, 0)
	local L11 = bit32.bor(buffer.readf64(Canonical, 88) * 2 ^ -234, 0)
	buffer.writeu32(Out, 24, bit32.bor(L9, bit32.lshift(L10, 21)))
	buffer.writeu32(Out, 28, bit32.bor(bit32.rshift(L10, 11), bit32.lshift(L11, 10)))
end

function FieldPrime.Encode(ElementA: buffer): buffer
	local Out = buffer.create(32)
	FieldPrime.EncodeInto(ElementA, Out)
	return Out
end

@native
function FieldPrime.DecodeInto(EncodedBytes: buffer, Out: buffer): ()
	local W0, W1 = buffer.readu32(EncodedBytes, 0), buffer.readu32(EncodedBytes, 4)
	buffer.writef64(Out, 0, bit32.band(W0, 0x3FFFFF))
	buffer.writef64(Out, 8, bit32.bor(bit32.rshift(W0, 22), bit32.lshift(bit32.band(W1, 0x7FF), 10)) * 2 ^ 22)
	buffer.writef64(Out, 16, bit32.rshift(W1, 11) * 2 ^ 43)

	local W2, W3 = buffer.readu32(EncodedBytes, 8), buffer.readu32(EncodedBytes, 12)
	buffer.writef64(Out, 24, bit32.band(W2, 0x1FFFFF) * 2 ^ 64)
	buffer.writef64(Out, 32, bit32.bor(bit32.rshift(W2, 21), bit32.lshift(bit32.band(W3, 0x7FF), 11)) * 2 ^ 85)
	buffer.writef64(Out, 40, bit32.rshift(W3, 11) * 2 ^ 107)

	local W4, W5 = buffer.readu32(EncodedBytes, 16), buffer.readu32(EncodedBytes, 20)
	buffer.writef64(Out, 48, bit32.band(W4, 0x1FFFFF) * 2 ^ 128)
	buffer.writef64(Out, 56, bit32.bor(bit32.rshift(W4, 21), bit32.lshift(bit32.band(W5, 0x3FF), 11)) * 2 ^ 149)
	buffer.writef64(Out, 64, bit32.rshift(W5, 10) * 2 ^ 170)

	local W6, W7 = buffer.readu32(EncodedBytes, 24), bit32.band(buffer.readu32(EncodedBytes, 28), 0x7FFFFFFF)
	buffer.writef64(Out, 72, bit32.band(W6, 0x1FFFFF) * 2 ^ 192)
	buffer.writef64(Out, 80, bit32.bor(bit32.rshift(W6, 21), bit32.lshift(bit32.band(W7, 0x3FF), 11)) * 2 ^ 213)
	buffer.writef64(Out, 88, bit32.rshift(W7, 10) * 2 ^ 234)
end

function FieldPrime.ClearCaches(): ()
	buffer.fill(CANON_SCRATCH, 0, 0)
	buffer.fill(INV_T0, 0, 0)
	buffer.fill(INV_T1, 0, 0)
	buffer.fill(INV_T2, 0, 0)
	buffer.fill(INV_T3, 0, 0)
	buffer.fill(INV_T4, 0, 0)
end

return table.freeze(FieldPrime)
