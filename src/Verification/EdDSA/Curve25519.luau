--[=[
	Cryptography library: Curve25519 Montgomery Ladder

	Performs X25519 scalar multiplication on the Montgomery curve
	using split-carry 12-limb field arithmetic.

	Example usage:
		Curve25519.LadderUnitZ(DiffX, SecretKey, OutX, OutZ)
--]=]

--!strict
--!optimize 2

local COORD_SIZE = 96
local C19 = 19 / 2 ^ 255
local M00, M01, M02, M03 = 3 * 2 ^ 73, 3 * 2 ^ 94, 3 * 2 ^ 115, 3 * 2 ^ 136
local M04, M05, M06, M07 = 3 * 2 ^ 158, 3 * 2 ^ 179, 3 * 2 ^ 200, 3 * 2 ^ 221
local M08, M09, M10, M11 = 3 * 2 ^ 243, 3 * 2 ^ 264, 3 * 2 ^ 285, 3 * 2 ^ 306
local C38 = 38 / 2 ^ 255

local BUF_X1: buffer = buffer.create(COORD_SIZE)
local BUF_Z1: buffer = buffer.create(COORD_SIZE)
local BUF_X2: buffer = buffer.create(COORD_SIZE)
local BUF_Z2: buffer = buffer.create(COORD_SIZE)
local BUF_A: buffer = buffer.create(COORD_SIZE)
local BUF_B: buffer = buffer.create(COORD_SIZE)
local BUF_C: buffer = buffer.create(COORD_SIZE)
local BUF_D: buffer = buffer.create(COORD_SIZE)
local BUF_AA: buffer = buffer.create(COORD_SIZE)
local BUF_BB: buffer = buffer.create(COORD_SIZE)
local SCALAR_SCRATCH: buffer = buffer.create(32)

local Curve25519 = {}

-- stylua: ignore start
@native
local function FieldMul(A: buffer, B: buffer, Out: buffer): ()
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

@native
local function FieldSquare(A: buffer, Out: buffer): ()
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

@native
local function MontDouble(X: buffer, Z: buffer, A: buffer, B: buffer, AA: buffer, BB: buffer, OutX: buffer, OutZ: buffer): ()
	local _ = buffer.readf64(OutX, 88)
	local _2 = buffer.readf64(OutZ, 88)
	for Offset = 0, 88, 8 do
		local P = buffer.readf64(X, Offset)
		local R = buffer.readf64(Z, Offset)
		buffer.writef64(A, Offset, P + R)
		buffer.writef64(B, Offset, P - R)
	end
	FieldSquare(A, AA)
	FieldSquare(B, BB)
	FieldMul(AA, BB, OutX)

	local E00 = buffer.readf64(AA, 0) - buffer.readf64(BB, 0); buffer.writef64(A, 0, E00); local E01 = buffer.readf64(AA, 8) - buffer.readf64(BB, 8); buffer.writef64(A, 8, E01)
	local E02 = buffer.readf64(AA, 16) - buffer.readf64(BB, 16); buffer.writef64(A, 16, E02); local E03 = buffer.readf64(AA, 24) - buffer.readf64(BB, 24); buffer.writef64(A, 24, E03)
	local E04 = buffer.readf64(AA, 32) - buffer.readf64(BB, 32); buffer.writef64(A, 32, E04); local E05 = buffer.readf64(AA, 40) - buffer.readf64(BB, 40); buffer.writef64(A, 40, E05)
	local E06 = buffer.readf64(AA, 48) - buffer.readf64(BB, 48); buffer.writef64(A, 48, E06); local E07 = buffer.readf64(AA, 56) - buffer.readf64(BB, 56); buffer.writef64(A, 56, E07)
	local E08 = buffer.readf64(AA, 64) - buffer.readf64(BB, 64); buffer.writef64(A, 64, E08); local E09 = buffer.readf64(AA, 72) - buffer.readf64(BB, 72); buffer.writef64(A, 72, E09)
	local E10 = buffer.readf64(AA, 80) - buffer.readf64(BB, 80); buffer.writef64(A, 80, E10); local E11 = buffer.readf64(AA, 88) - buffer.readf64(BB, 88); buffer.writef64(A, 88, E11)

	local K00, K01, K02, K03, K04, K05 = E00 * 121666, E01 * 121666, E02 * 121666, E03 * 121666, E04 * 121666, E05 * 121666
	local K06, K07, K08, K09, K10, K11 = E06 * 121666, E07 * 121666, E08 * 121666, E09 * 121666, E10 * 121666, E11 * 121666
	local K: number
	K = K00 + M00 - M00; K00 -= K; K01 += K
	K = K06 + M06 - M06; K06 -= K; K07 += K
	K = K01 + M01 - M01; K01 -= K; K02 += K
	K = K07 + M07 - M07; K07 -= K; K08 += K
	K = K02 + M02 - M02; K02 -= K; K03 += K
	K = K08 + M08 - M08; K08 -= K; K09 += K
	K = K03 + M03 - M03; K03 -= K; K04 += K
	K = K09 + M09 - M09; K09 -= K; K10 += K
	K = K04 + M04 - M04; K04 -= K; K05 += K
	K = K10 + M10 - M10; K10 -= K; K11 += K
	K = K05 + M05 - M05; K05 -= K; K06 += K
	K = K11 + M11 - M11; K11 -= K; K00 += K * C19
	K = K06 + M06 - M06; K06 -= K; K07 += K
	K = K00 + M00 - M00; K00 -= K; K01 += K
	buffer.writef64(B, 0, buffer.readf64(BB, 0) + K00); buffer.writef64(B, 8, buffer.readf64(BB, 8) + K01); buffer.writef64(B, 16, buffer.readf64(BB, 16) + K02); buffer.writef64(B, 24, buffer.readf64(BB, 24) + K03)
	buffer.writef64(B, 32, buffer.readf64(BB, 32) + K04); buffer.writef64(B, 40, buffer.readf64(BB, 40) + K05); buffer.writef64(B, 48, buffer.readf64(BB, 48) + K06); buffer.writef64(B, 56, buffer.readf64(BB, 56) + K07)
	buffer.writef64(B, 64, buffer.readf64(BB, 64) + K08); buffer.writef64(B, 72, buffer.readf64(BB, 72) + K09); buffer.writef64(B, 80, buffer.readf64(BB, 80) + K10); buffer.writef64(B, 88, buffer.readf64(BB, 88) + K11)

	FieldMul(A, B, OutZ)
end

@native
local function LadderCore(
	DiffX: buffer,
	Scalar: buffer,
	OutX: buffer,
	OutZ: buffer,
	X1: buffer,
	Z1: buffer,
	X2: buffer,
	Z2: buffer,
	A: buffer,
	B: buffer,
	C: buffer,
	D: buffer,
	AA: buffer,
	BB: buffer
): ()
	for Offset = 0, 88, 8 do
		buffer.writef64(X2, Offset, buffer.readf64(DiffX, Offset))
		buffer.writef64(Z2, Offset, 0)
	end
	buffer.writef64(Z2, 0, 1)
	MontDouble(X2, Z2, A, B, AA, BB, X1, Z1)

	local PrevBit = 1
	for BitIndex = 253, 3, -1 do
		local BitValue = bit32.band(bit32.rshift(buffer.readu8(Scalar, bit32.rshift(BitIndex, 3)), bit32.band(BitIndex, 7)), 1)
		local Swap = bit32.bxor(PrevBit, BitValue)
		PrevBit = BitValue

		do local P = buffer.readf64(X1, 0); local Q = buffer.readf64(X2, 0); local W = Swap * (Q - P); P += W; Q -= W; local R = buffer.readf64(Z1, 0); local U = buffer.readf64(Z2, 0); W = Swap * (U - R); R += W; U -= W; buffer.writef64(A, 0, P + R); buffer.writef64(B, 0, P - R); buffer.writef64(C, 0, Q + U); buffer.writef64(D, 0, Q - U) end
		do local P = buffer.readf64(X1, 8); local Q = buffer.readf64(X2, 8); local W = Swap * (Q - P); P += W; Q -= W; local R = buffer.readf64(Z1, 8); local U = buffer.readf64(Z2, 8); W = Swap * (U - R); R += W; U -= W; buffer.writef64(A, 8, P + R); buffer.writef64(B, 8, P - R); buffer.writef64(C, 8, Q + U); buffer.writef64(D, 8, Q - U) end
		do local P = buffer.readf64(X1, 16); local Q = buffer.readf64(X2, 16); local W = Swap * (Q - P); P += W; Q -= W; local R = buffer.readf64(Z1, 16); local U = buffer.readf64(Z2, 16); W = Swap * (U - R); R += W; U -= W; buffer.writef64(A, 16, P + R); buffer.writef64(B, 16, P - R); buffer.writef64(C, 16, Q + U); buffer.writef64(D, 16, Q - U) end
		do local P = buffer.readf64(X1, 24); local Q = buffer.readf64(X2, 24); local W = Swap * (Q - P); P += W; Q -= W; local R = buffer.readf64(Z1, 24); local U = buffer.readf64(Z2, 24); W = Swap * (U - R); R += W; U -= W; buffer.writef64(A, 24, P + R); buffer.writef64(B, 24, P - R); buffer.writef64(C, 24, Q + U); buffer.writef64(D, 24, Q - U) end
		do local P = buffer.readf64(X1, 32); local Q = buffer.readf64(X2, 32); local W = Swap * (Q - P); P += W; Q -= W; local R = buffer.readf64(Z1, 32); local U = buffer.readf64(Z2, 32); W = Swap * (U - R); R += W; U -= W; buffer.writef64(A, 32, P + R); buffer.writef64(B, 32, P - R); buffer.writef64(C, 32, Q + U); buffer.writef64(D, 32, Q - U) end
		do local P = buffer.readf64(X1, 40); local Q = buffer.readf64(X2, 40); local W = Swap * (Q - P); P += W; Q -= W; local R = buffer.readf64(Z1, 40); local U = buffer.readf64(Z2, 40); W = Swap * (U - R); R += W; U -= W; buffer.writef64(A, 40, P + R); buffer.writef64(B, 40, P - R); buffer.writef64(C, 40, Q + U); buffer.writef64(D, 40, Q - U) end
		do local P = buffer.readf64(X1, 48); local Q = buffer.readf64(X2, 48); local W = Swap * (Q - P); P += W; Q -= W; local R = buffer.readf64(Z1, 48); local U = buffer.readf64(Z2, 48); W = Swap * (U - R); R += W; U -= W; buffer.writef64(A, 48, P + R); buffer.writef64(B, 48, P - R); buffer.writef64(C, 48, Q + U); buffer.writef64(D, 48, Q - U) end
		do local P = buffer.readf64(X1, 56); local Q = buffer.readf64(X2, 56); local W = Swap * (Q - P); P += W; Q -= W; local R = buffer.readf64(Z1, 56); local U = buffer.readf64(Z2, 56); W = Swap * (U - R); R += W; U -= W; buffer.writef64(A, 56, P + R); buffer.writef64(B, 56, P - R); buffer.writef64(C, 56, Q + U); buffer.writef64(D, 56, Q - U) end
		do local P = buffer.readf64(X1, 64); local Q = buffer.readf64(X2, 64); local W = Swap * (Q - P); P += W; Q -= W; local R = buffer.readf64(Z1, 64); local U = buffer.readf64(Z2, 64); W = Swap * (U - R); R += W; U -= W; buffer.writef64(A, 64, P + R); buffer.writef64(B, 64, P - R); buffer.writef64(C, 64, Q + U); buffer.writef64(D, 64, Q - U) end
		do local P = buffer.readf64(X1, 72); local Q = buffer.readf64(X2, 72); local W = Swap * (Q - P); P += W; Q -= W; local R = buffer.readf64(Z1, 72); local U = buffer.readf64(Z2, 72); W = Swap * (U - R); R += W; U -= W; buffer.writef64(A, 72, P + R); buffer.writef64(B, 72, P - R); buffer.writef64(C, 72, Q + U); buffer.writef64(D, 72, Q - U) end
		do local P = buffer.readf64(X1, 80); local Q = buffer.readf64(X2, 80); local W = Swap * (Q - P); P += W; Q -= W; local R = buffer.readf64(Z1, 80); local U = buffer.readf64(Z2, 80); W = Swap * (U - R); R += W; U -= W; buffer.writef64(A, 80, P + R); buffer.writef64(B, 80, P - R); buffer.writef64(C, 80, Q + U); buffer.writef64(D, 80, Q - U) end
		do local P = buffer.readf64(X1, 88); local Q = buffer.readf64(X2, 88); local W = Swap * (Q - P); P += W; Q -= W; local R = buffer.readf64(Z1, 88); local U = buffer.readf64(Z2, 88); W = Swap * (U - R); R += W; U -= W; buffer.writef64(A, 88, P + R); buffer.writef64(B, 88, P - R); buffer.writef64(C, 88, Q + U); buffer.writef64(D, 88, Q - U) end

		FieldSquare(A, AA)
		FieldSquare(B, BB)
		FieldMul(D, A, A)
		FieldMul(C, B, B)

		do local DA = buffer.readf64(A, 0); local CB = buffer.readf64(B, 0); buffer.writef64(C, 0, DA + CB); buffer.writef64(D, 0, DA - CB) end
		do local DA = buffer.readf64(A, 8); local CB = buffer.readf64(B, 8); buffer.writef64(C, 8, DA + CB); buffer.writef64(D, 8, DA - CB) end
		do local DA = buffer.readf64(A, 16); local CB = buffer.readf64(B, 16); buffer.writef64(C, 16, DA + CB); buffer.writef64(D, 16, DA - CB) end
		do local DA = buffer.readf64(A, 24); local CB = buffer.readf64(B, 24); buffer.writef64(C, 24, DA + CB); buffer.writef64(D, 24, DA - CB) end
		do local DA = buffer.readf64(A, 32); local CB = buffer.readf64(B, 32); buffer.writef64(C, 32, DA + CB); buffer.writef64(D, 32, DA - CB) end
		do local DA = buffer.readf64(A, 40); local CB = buffer.readf64(B, 40); buffer.writef64(C, 40, DA + CB); buffer.writef64(D, 40, DA - CB) end
		do local DA = buffer.readf64(A, 48); local CB = buffer.readf64(B, 48); buffer.writef64(C, 48, DA + CB); buffer.writef64(D, 48, DA - CB) end
		do local DA = buffer.readf64(A, 56); local CB = buffer.readf64(B, 56); buffer.writef64(C, 56, DA + CB); buffer.writef64(D, 56, DA - CB) end
		do local DA = buffer.readf64(A, 64); local CB = buffer.readf64(B, 64); buffer.writef64(C, 64, DA + CB); buffer.writef64(D, 64, DA - CB) end
		do local DA = buffer.readf64(A, 72); local CB = buffer.readf64(B, 72); buffer.writef64(C, 72, DA + CB); buffer.writef64(D, 72, DA - CB) end
		do local DA = buffer.readf64(A, 80); local CB = buffer.readf64(B, 80); buffer.writef64(C, 80, DA + CB); buffer.writef64(D, 80, DA - CB) end
		do local DA = buffer.readf64(A, 88); local CB = buffer.readf64(B, 88); buffer.writef64(C, 88, DA + CB); buffer.writef64(D, 88, DA - CB) end

		FieldSquare(C, X2)
		FieldSquare(D, D)
		FieldMul(DiffX, D, Z2)
		FieldMul(AA, BB, X1)

		local E00 = buffer.readf64(AA, 0) - buffer.readf64(BB, 0); buffer.writef64(A, 0, E00); local E01 = buffer.readf64(AA, 8) - buffer.readf64(BB, 8); buffer.writef64(A, 8, E01)
		local E02 = buffer.readf64(AA, 16) - buffer.readf64(BB, 16); buffer.writef64(A, 16, E02); local E03 = buffer.readf64(AA, 24) - buffer.readf64(BB, 24); buffer.writef64(A, 24, E03)
		local E04 = buffer.readf64(AA, 32) - buffer.readf64(BB, 32); buffer.writef64(A, 32, E04); local E05 = buffer.readf64(AA, 40) - buffer.readf64(BB, 40); buffer.writef64(A, 40, E05)
		local E06 = buffer.readf64(AA, 48) - buffer.readf64(BB, 48); buffer.writef64(A, 48, E06); local E07 = buffer.readf64(AA, 56) - buffer.readf64(BB, 56); buffer.writef64(A, 56, E07)
		local E08 = buffer.readf64(AA, 64) - buffer.readf64(BB, 64); buffer.writef64(A, 64, E08); local E09 = buffer.readf64(AA, 72) - buffer.readf64(BB, 72); buffer.writef64(A, 72, E09)
		local E10 = buffer.readf64(AA, 80) - buffer.readf64(BB, 80); buffer.writef64(A, 80, E10); local E11 = buffer.readf64(AA, 88) - buffer.readf64(BB, 88); buffer.writef64(A, 88, E11)

		local K00, K01, K02, K03, K04, K05 = E00 * 121666, E01 * 121666, E02 * 121666, E03 * 121666, E04 * 121666, E05 * 121666
		local K06, K07, K08, K09, K10, K11 = E06 * 121666, E07 * 121666, E08 * 121666, E09 * 121666, E10 * 121666, E11 * 121666
		local K: number
		K = K00 + M00 - M00; K00 -= K; K01 += K
		K = K06 + M06 - M06; K06 -= K; K07 += K
		K = K01 + M01 - M01; K01 -= K; K02 += K
		K = K07 + M07 - M07; K07 -= K; K08 += K
		K = K02 + M02 - M02; K02 -= K; K03 += K
		K = K08 + M08 - M08; K08 -= K; K09 += K
		K = K03 + M03 - M03; K03 -= K; K04 += K
		K = K09 + M09 - M09; K09 -= K; K10 += K
		K = K04 + M04 - M04; K04 -= K; K05 += K
		K = K10 + M10 - M10; K10 -= K; K11 += K
		K = K05 + M05 - M05; K05 -= K; K06 += K
		K = K11 + M11 - M11; K11 -= K; K00 += K * C19
		K = K06 + M06 - M06; K06 -= K; K07 += K
		K = K00 + M00 - M00; K00 -= K; K01 += K
		buffer.writef64(B, 0, buffer.readf64(BB, 0) + K00); buffer.writef64(B, 8, buffer.readf64(BB, 8) + K01); buffer.writef64(B, 16, buffer.readf64(BB, 16) + K02); buffer.writef64(B, 24, buffer.readf64(BB, 24) + K03)
		buffer.writef64(B, 32, buffer.readf64(BB, 32) + K04); buffer.writef64(B, 40, buffer.readf64(BB, 40) + K05); buffer.writef64(B, 48, buffer.readf64(BB, 48) + K06); buffer.writef64(B, 56, buffer.readf64(BB, 56) + K07)
		buffer.writef64(B, 64, buffer.readf64(BB, 64) + K08); buffer.writef64(B, 72, buffer.readf64(BB, 72) + K09); buffer.writef64(B, 80, buffer.readf64(BB, 80) + K10); buffer.writef64(B, 88, buffer.readf64(BB, 88) + K11)

		FieldMul(A, B, Z1)
	end

	for Offset = 0, 88, 8 do
		local P = buffer.readf64(X1, Offset)
		local Q = buffer.readf64(X2, Offset)
		local R = buffer.readf64(Z1, Offset)
		local U = buffer.readf64(Z2, Offset)
		buffer.writef64(X1, Offset, P + PrevBit * (Q - P))
		buffer.writef64(Z1, Offset, R + PrevBit * (U - R))
	end

	MontDouble(X1, Z1, A, B, AA, BB, X1, Z1)
	MontDouble(X1, Z1, A, B, AA, BB, X1, Z1)
	MontDouble(X1, Z1, A, B, AA, BB, OutX, OutZ)
end
-- stylua: ignore end

@native
function Curve25519.LadderUnitZ(DiffX: buffer, SecretKey: buffer, OutX: buffer, OutZ: buffer): ()
	local Scalar = SCALAR_SCRATCH
	buffer.copy(Scalar, 0, SecretKey, 0, 32)
	buffer.writeu8(Scalar, 0, bit32.band(buffer.readu8(Scalar, 0), 0xF8))
	buffer.writeu8(Scalar, 31, bit32.bor(bit32.band(buffer.readu8(Scalar, 31), 0x7F), 0x40))

	LadderCore(DiffX, Scalar, OutX, OutZ, BUF_X1, BUF_Z1, BUF_X2, BUF_Z2, BUF_A, BUF_B, BUF_C, BUF_D, BUF_AA, BUF_BB)
end

function Curve25519.ClearCaches(): ()
	buffer.fill(BUF_X1, 0, 0)
	buffer.fill(BUF_Z1, 0, 0)
	buffer.fill(BUF_X2, 0, 0)
	buffer.fill(BUF_Z2, 0, 0)
	buffer.fill(BUF_A, 0, 0)
	buffer.fill(BUF_B, 0, 0)
	buffer.fill(BUF_C, 0, 0)
	buffer.fill(BUF_D, 0, 0)
	buffer.fill(BUF_AA, 0, 0)
	buffer.fill(BUF_BB, 0, 0)
	buffer.fill(SCALAR_SCRATCH, 0, 0)
end

return table.freeze(Curve25519)
