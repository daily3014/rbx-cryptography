--[=[
	Cryptography library: Edwards25519

	Extended twisted Edwards curve operations with split-carry 12-limb
	field arithmetic, lazy basepoint table construction, and joint
	windowed NAF scalar multiplication.

	Example usage:
		Edwards25519.MulGBytes(Scalar32, OutPoint, false)
		Edwards25519.EncodeInto(OutPoint, Encoded32)
--]=]

--!strict
--!optimize 2

local FieldPrime = require("./FieldPrime")

local POINT_SIZE = 416
local COORD_SIZE = 104
local AFFINE_NIELS_SIZE = 312
local COMB_TABLE_SIZE = 128
local TWO_POW_32 = 4294967296
local INV_2_32 = 2 ^ -32
local C19 = 19 / 2 ^ 255
local M00, M01, M02, M03 = 3 * 2 ^ 73, 3 * 2 ^ 94, 3 * 2 ^ 115, 3 * 2 ^ 136
local M04, M05, M06, M07 = 3 * 2 ^ 158, 3 * 2 ^ 179, 3 * 2 ^ 200, 3 * 2 ^ 221
local M08, M09, M10, M11 = 3 * 2 ^ 243, 3 * 2 ^ 264, 3 * 2 ^ 285, 3 * 2 ^ 306

local CURVE_D: buffer = buffer.fromstring("\000\000\000\000\182\120\057\065\000\000\000\000\102\175\129\194\z
	\000\000\000\000\212\122\221\067\000\000\000\000\176\138\253\068\z
	\000\000\000\000\010\106\130\070\000\000\000\000\000\002\092\071\z
	\000\000\000\000\160\093\024\201\000\000\000\000\224\093\094\074\z
	\000\000\000\000\048\206\220\203\000\000\000\000\232\252\047\077\z
	\000\000\000\000\108\197\109\078\000\000\000\000\074\254\198\207\z
	\000\000\000\000\000\000\000\000")
local CURVE_K: buffer = buffer.fromstring("\000\000\000\000\078\029\042\193\000\000\000\000\054\161\140\066\z
	\000\000\000\000\104\041\180\195\000\000\000\000\184\138\013\069\z
	\000\000\000\000\236\043\139\198\000\000\000\000\000\003\108\071\z
	\000\000\000\000\160\093\040\201\000\000\000\000\224\093\110\074\z
	\000\000\000\000\128\142\185\075\000\000\000\000\000\200\136\204\z
	\000\000\000\000\110\197\125\078\000\000\000\000\108\003\194\079\z
	\000\000\000\000\000\000\000\000")
local BASEPOINT_G: buffer = buffer.fromstring("\000\000\000\000\230\042\058\193\000\000\000\000\134\251\132\194\z
	\000\000\000\000\232\084\203\195\000\000\000\000\204\158\022\069\z
	\000\000\000\000\092\237\099\198\000\000\000\000\050\075\218\071\z
	\000\000\000\000\072\071\034\201\000\000\000\000\034\224\124\202\z
	\000\000\000\000\142\173\207\203\000\000\000\000\254\167\044\077\z
	\000\000\000\000\042\195\114\206\000\000\000\000\156\180\192\079\z
	\000\000\000\000\000\000\000\000\000\000\000\000\149\153\057\193\z
	\000\000\000\000\152\153\121\194\000\000\000\000\154\153\217\067\z
	\000\000\000\000\152\153\025\069\000\000\000\000\154\153\121\198\z
	\000\000\000\000\154\153\217\071\000\000\000\000\152\153\025\073\z
	\000\000\000\000\154\153\121\202\000\000\000\000\154\153\217\075\z
	\000\000\000\000\152\153\025\077\000\000\000\000\154\153\121\206\z
	\000\000\000\000\152\153\185\207\000\000\000\000\000\000\000\000\z
	\000\000\000\000\000\000\240\063\000\000\000\000\000\000\000\000\z
	\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\z
	\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\z
	\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\z
	\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\z
	\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\z
	\000\000\000\000\000\000\000\000\000\000\000\000\148\068\032\193\z
	\000\000\000\000\046\157\133\066\000\000\000\000\162\119\219\067\z
	\000\000\000\000\022\090\045\197\000\000\000\000\040\226\095\198\z
	\000\000\000\000\080\120\192\071\000\000\000\000\250\198\039\073\z
	\000\000\000\000\182\025\119\202\000\000\000\000\148\186\217\075\z
	\000\000\000\000\202\236\038\077\000\000\000\000\016\005\110\206\z
	\000\000\000\000\160\120\184\207\000\000\000\000\000\000\000\000")

local IDENTITY_O: buffer = buffer.create(POINT_SIZE)
buffer.writef64(IDENTITY_O, COORD_SIZE, 1)
buffer.writef64(IDENTITY_O, 2 * COORD_SIZE, 1)

local ONE: buffer = buffer.create(COORD_SIZE)
buffer.writef64(ONE, 0, 1)

local NAF_WORK: buffer = buffer.create(POINT_SIZE)
local NAF_STEP: buffer = buffer.create(POINT_SIZE)
local JOINT_DIGITS_P: buffer = buffer.create(136)
local JOINT_DIGITS_Q: buffer = buffer.create(136)
local JOINT_DIGITS_B0: buffer = buffer.create(136)
local JOINT_DIGITS_B1: buffer = buffer.create(136)

local SCRATCH_A: buffer = buffer.create(COORD_SIZE)
local SCRATCH_B: buffer = buffer.create(COORD_SIZE)
local SCRATCH_C: buffer = buffer.create(COORD_SIZE)
local SCRATCH_D: buffer = buffer.create(COORD_SIZE)
local SCRATCH_E: buffer = buffer.create(COORD_SIZE)
local DECODE_WORK: buffer = buffer.create(32)

local AFFINE_BASEPOINT_TABLE: buffer? = nil
local VERIFY_BASE_TABLE: buffer? = nil

local Edwards25519 = {}

@native
local function FieldMul(
	A00: number, A01: number, A02: number, A03: number, A04: number, A05: number,
	A06: number, A07: number, A08: number, A09: number, A10: number, A11: number,
	B00: number, B01: number, B02: number, B03: number, B04: number, B05: number,
	B06: number, B07: number, B08: number, B09: number, B10: number, B11: number
): (number, number, number, number, number, number, number, number, number, number, number, number)
	local C00 = (A01 * B11 + A02 * B10 + A03 * B09 + A04 * B08 + A05 * B07 + A06 * B06 + A07 * B05 + A08 * B04 + A09 * B03 + A10 * B02 + A11 * B01) * C19 + A00 * B00
	local C01 = (A02 * B11 + A03 * B10 + A04 * B09 + A05 * B08 + A06 * B07 + A07 * B06 + A08 * B05 + A09 * B04 + A10 * B03 + A11 * B02) * C19 + (A00 * B01 + A01 * B00)
	local C02 = (A03 * B11 + A04 * B10 + A05 * B09 + A06 * B08 + A07 * B07 + A08 * B06 + A09 * B05 + A10 * B04 + A11 * B03) * C19 + (A00 * B02 + A01 * B01 + A02 * B00)
	local C03 = (A04 * B11 + A05 * B10 + A06 * B09 + A07 * B08 + A08 * B07 + A09 * B06 + A10 * B05 + A11 * B04) * C19 + (A00 * B03 + A01 * B02 + A02 * B01 + A03 * B00)
	local C04 = (A05 * B11 + A06 * B10 + A07 * B09 + A08 * B08 + A09 * B07 + A10 * B06 + A11 * B05) * C19 + (A00 * B04 + A01 * B03 + A02 * B02 + A03 * B01 + A04 * B00)
	local C05 = (A06 * B11 + A07 * B10 + A08 * B09 + A09 * B08 + A10 * B07 + A11 * B06) * C19 + (A00 * B05 + A01 * B04 + A02 * B03 + A03 * B02 + A04 * B01 + A05 * B00)
	local C06 = (A07 * B11 + A08 * B10 + A09 * B09 + A10 * B08 + A11 * B07) * C19 + (A00 * B06 + A01 * B05 + A02 * B04 + A03 * B03 + A04 * B02 + A05 * B01 + A06 * B00)
	local C07 = (A08 * B11 + A09 * B10 + A10 * B09 + A11 * B08) * C19 + (A00 * B07 + A01 * B06 + A02 * B05 + A03 * B04 + A04 * B03 + A05 * B02 + A06 * B01 + A07 * B00)
	local C08 = (A09 * B11 + A10 * B10 + A11 * B09) * C19 + (A00 * B08 + A01 * B07 + A02 * B06 + A03 * B05 + A04 * B04 + A05 * B03 + A06 * B02 + A07 * B01 + A08 * B00)
	local C09 = (A10 * B11 + A11 * B10) * C19 + (A00 * B09 + A01 * B08 + A02 * B07 + A03 * B06 + A04 * B05 + A05 * B04 + A06 * B03 + A07 * B02 + A08 * B01 + A09 * B00)
	local C10 = (A11 * B11) * C19 + (A00 * B10 + A01 * B09 + A02 * B08 + A03 * B07 + A04 * B06 + A05 * B05 + A06 * B04 + A07 * B03 + A08 * B02 + A09 * B01 + A10 * B00)
	local C11 = A00 * B11 + A01 * B10 + A02 * B09 + A03 * B08 + A04 * B07 + A05 * B06 + A06 * B05 + A07 * B04 + A08 * B03 + A09 * B02 + A10 * B01 + A11 * B00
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
	return C00, C01, C02, C03, C04, C05, C06, C07, C08, C09, C10, C11
end

@native
function Edwards25519.DoubleInPlace(Point: buffer, WithT: boolean): ()
	local X00, X01, X02, X03, X04, X05 = buffer.readf64(Point, 0), buffer.readf64(Point, 8), buffer.readf64(Point, 16), buffer.readf64(Point, 24), buffer.readf64(Point, 32), buffer.readf64(Point, 40)
	local X06, X07, X08, X09, X10, X11 = buffer.readf64(Point, 48), buffer.readf64(Point, 56), buffer.readf64(Point, 64), buffer.readf64(Point, 72), buffer.readf64(Point, 80), buffer.readf64(Point, 88)
	local Y00, Y01, Y02, Y03, Y04, Y05 = buffer.readf64(Point, 104), buffer.readf64(Point, 112), buffer.readf64(Point, 120), buffer.readf64(Point, 128), buffer.readf64(Point, 136), buffer.readf64(Point, 144)
	local Y06, Y07, Y08, Y09, Y10, Y11 = buffer.readf64(Point, 152), buffer.readf64(Point, 160), buffer.readf64(Point, 168), buffer.readf64(Point, 176), buffer.readf64(Point, 184), buffer.readf64(Point, 192)
	local Z00, Z01, Z02, Z03, Z04, Z05 = buffer.readf64(Point, 208), buffer.readf64(Point, 216), buffer.readf64(Point, 224), buffer.readf64(Point, 232), buffer.readf64(Point, 240), buffer.readf64(Point, 248)
	local Z06, Z07, Z08, Z09, Z10, Z11 = buffer.readf64(Point, 256), buffer.readf64(Point, 264), buffer.readf64(Point, 272), buffer.readf64(Point, 280), buffer.readf64(Point, 288), buffer.readf64(Point, 296)

	local A00, A01, A02, A03, A04, A05, A06, A07, A08, A09, A10, A11
	do
		local D00, D01, D02, D03, D04, D05 = X00 * 2, X01 * 2, X02 * 2, X03 * 2, X04 * 2, X05 * 2
		local D06, D07, D08, D09, D10 = X06 * 2, X07 * 2, X08 * 2, X09 * 2, X10 * 2
		local C00 = (X11 * D01 + X10 * D02 + X09 * D03 + X08 * D04 + X07 * D05 + X06 * X06) * C19 + X00 * X00
		local C01 = (X11 * D02 + X10 * D03 + X09 * D04 + X08 * D05 + X07 * D06) * C19 + X01 * D00
		local C02 = (X11 * D03 + X10 * D04 + X09 * D05 + X08 * D06 + X07 * X07) * C19 + (X02 * D00 + X01 * X01)
		local C03 = (X11 * D04 + X10 * D05 + X09 * D06 + X08 * D07) * C19 + (X03 * D00 + X02 * D01)
		local C04 = (X11 * D05 + X10 * D06 + X09 * D07 + X08 * X08) * C19 + (X04 * D00 + X03 * D01 + X02 * X02)
		local C05 = (X11 * D06 + X10 * D07 + X09 * D08) * C19 + (X05 * D00 + X04 * D01 + X03 * D02)
		local C06 = (X11 * D07 + X10 * D08 + X09 * X09) * C19 + (X06 * D00 + X05 * D01 + X04 * D02 + X03 * X03)
		local C07 = (X11 * D08 + X10 * D09) * C19 + (X07 * D00 + X06 * D01 + X05 * D02 + X04 * D03)
		local C08 = (X11 * D09 + X10 * X10) * C19 + (X08 * D00 + X07 * D01 + X06 * D02 + X05 * D03 + X04 * X04)
		local C09 = (X11 * D10) * C19 + (X09 * D00 + X08 * D01 + X07 * D02 + X06 * D03 + X05 * D04)
		local C10 = (X11 * X11) * C19 + (X10 * D00 + X09 * D01 + X08 * D02 + X07 * D03 + X06 * D04 + X05 * X05)
		local C11 = X11 * D00 + X10 * D01 + X09 * D02 + X08 * D03 + X07 * D04 + X06 * D05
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
		A00, A01, A02, A03, A04, A05, A06, A07, A08, A09, A10, A11 = C00, C01, C02, C03, C04, C05, C06, C07, C08, C09, C10, C11
	end
	if not Point then return end
	local B00, B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11
	do
		local D00, D01, D02, D03, D04, D05 = Y00 * 2, Y01 * 2, Y02 * 2, Y03 * 2, Y04 * 2, Y05 * 2
		local D06, D07, D08, D09, D10 = Y06 * 2, Y07 * 2, Y08 * 2, Y09 * 2, Y10 * 2
		local C00 = (Y11 * D01 + Y10 * D02 + Y09 * D03 + Y08 * D04 + Y07 * D05 + Y06 * Y06) * C19 + Y00 * Y00
		local C01 = (Y11 * D02 + Y10 * D03 + Y09 * D04 + Y08 * D05 + Y07 * D06) * C19 + Y01 * D00
		local C02 = (Y11 * D03 + Y10 * D04 + Y09 * D05 + Y08 * D06 + Y07 * Y07) * C19 + (Y02 * D00 + Y01 * Y01)
		local C03 = (Y11 * D04 + Y10 * D05 + Y09 * D06 + Y08 * D07) * C19 + (Y03 * D00 + Y02 * D01)
		local C04 = (Y11 * D05 + Y10 * D06 + Y09 * D07 + Y08 * Y08) * C19 + (Y04 * D00 + Y03 * D01 + Y02 * Y02)
		local C05 = (Y11 * D06 + Y10 * D07 + Y09 * D08) * C19 + (Y05 * D00 + Y04 * D01 + Y03 * D02)
		local C06 = (Y11 * D07 + Y10 * D08 + Y09 * Y09) * C19 + (Y06 * D00 + Y05 * D01 + Y04 * D02 + Y03 * Y03)
		local C07 = (Y11 * D08 + Y10 * D09) * C19 + (Y07 * D00 + Y06 * D01 + Y05 * D02 + Y04 * D03)
		local C08 = (Y11 * D09 + Y10 * Y10) * C19 + (Y08 * D00 + Y07 * D01 + Y06 * D02 + Y05 * D03 + Y04 * Y04)
		local C09 = (Y11 * D10) * C19 + (Y09 * D00 + Y08 * D01 + Y07 * D02 + Y06 * D03 + Y05 * D04)
		local C10 = (Y11 * Y11) * C19 + (Y10 * D00 + Y09 * D01 + Y08 * D02 + Y07 * D03 + Y06 * D04 + Y05 * Y05)
		local C11 = Y11 * D00 + Y10 * D01 + Y09 * D02 + Y08 * D03 + Y07 * D04 + Y06 * D05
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
		B00, B01, B02, B03, B04, B05, B06, B07, B08, B09, B10, B11 = C00, C01, C02, C03, C04, C05, C06, C07, C08, C09, C10, C11
	end
	if not Point then return end
	do
		local D00, D01, D02, D03, D04, D05 = Z00 * 2, Z01 * 2, Z02 * 2, Z03 * 2, Z04 * 2, Z05 * 2
		local D06, D07, D08, D09, D10 = Z06 * 2, Z07 * 2, Z08 * 2, Z09 * 2, Z10 * 2
		local C00 = (Z11 * D01 + Z10 * D02 + Z09 * D03 + Z08 * D04 + Z07 * D05 + Z06 * Z06) * C19 + Z00 * Z00
		local C01 = (Z11 * D02 + Z10 * D03 + Z09 * D04 + Z08 * D05 + Z07 * D06) * C19 + Z01 * D00
		local C02 = (Z11 * D03 + Z10 * D04 + Z09 * D05 + Z08 * D06 + Z07 * Z07) * C19 + (Z02 * D00 + Z01 * Z01)
		local C03 = (Z11 * D04 + Z10 * D05 + Z09 * D06 + Z08 * D07) * C19 + (Z03 * D00 + Z02 * D01)
		local C04 = (Z11 * D05 + Z10 * D06 + Z09 * D07 + Z08 * Z08) * C19 + (Z04 * D00 + Z03 * D01 + Z02 * Z02)
		local C05 = (Z11 * D06 + Z10 * D07 + Z09 * D08) * C19 + (Z05 * D00 + Z04 * D01 + Z03 * D02)
		local C06 = (Z11 * D07 + Z10 * D08 + Z09 * Z09) * C19 + (Z06 * D00 + Z05 * D01 + Z04 * D02 + Z03 * Z03)
		local C07 = (Z11 * D08 + Z10 * D09) * C19 + (Z07 * D00 + Z06 * D01 + Z05 * D02 + Z04 * D03)
		local C08 = (Z11 * D09 + Z10 * Z10) * C19 + (Z08 * D00 + Z07 * D01 + Z06 * D02 + Z05 * D03 + Z04 * Z04)
		local C09 = (Z11 * D10) * C19 + (Z09 * D00 + Z08 * D01 + Z07 * D02 + Z06 * D03 + Z05 * D04)
		local C10 = (Z11 * Z11) * C19 + (Z10 * D00 + Z09 * D01 + Z08 * D02 + Z07 * D03 + Z06 * D04 + Z05 * Z05)
		local C11 = Z11 * D00 + Z10 * D01 + Z09 * D02 + Z08 * D03 + Z07 * D04 + Z06 * D05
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
		Z00, Z01, Z02, Z03, Z04, Z05, Z06, Z07, Z08, Z09, Z10, Z11 = C00, C01, C02, C03, C04, C05, C06, C07, C08, C09, C10, C11
	end
	if not Point then return end

	X00 += Y00; X01 += Y01; X02 += Y02; X03 += Y03; X04 += Y04; X05 += Y05
	X06 += Y06; X07 += Y07; X08 += Y08; X09 += Y09; X10 += Y10; X11 += Y11
	Y00 = A00 + B00; Y01 = A01 + B01; Y02 = A02 + B02; Y03 = A03 + B03; Y04 = A04 + B04; Y05 = A05 + B05
	Y06 = A06 + B06; Y07 = A07 + B07; Y08 = A08 + B08; Y09 = A09 + B09; Y10 = A10 + B10; Y11 = A11 + B11

	do
		local D00, D01, D02, D03, D04, D05 = X00 * 2, X01 * 2, X02 * 2, X03 * 2, X04 * 2, X05 * 2
		local D06, D07, D08, D09, D10 = X06 * 2, X07 * 2, X08 * 2, X09 * 2, X10 * 2
		local C00 = (X11 * D01 + X10 * D02 + X09 * D03 + X08 * D04 + X07 * D05 + X06 * X06) * C19 + X00 * X00
		local C01 = (X11 * D02 + X10 * D03 + X09 * D04 + X08 * D05 + X07 * D06) * C19 + X01 * D00
		local C02 = (X11 * D03 + X10 * D04 + X09 * D05 + X08 * D06 + X07 * X07) * C19 + (X02 * D00 + X01 * X01)
		local C03 = (X11 * D04 + X10 * D05 + X09 * D06 + X08 * D07) * C19 + (X03 * D00 + X02 * D01)
		local C04 = (X11 * D05 + X10 * D06 + X09 * D07 + X08 * X08) * C19 + (X04 * D00 + X03 * D01 + X02 * X02)
		local C05 = (X11 * D06 + X10 * D07 + X09 * D08) * C19 + (X05 * D00 + X04 * D01 + X03 * D02)
		local C06 = (X11 * D07 + X10 * D08 + X09 * X09) * C19 + (X06 * D00 + X05 * D01 + X04 * D02 + X03 * X03)
		local C07 = (X11 * D08 + X10 * D09) * C19 + (X07 * D00 + X06 * D01 + X05 * D02 + X04 * D03)
		local C08 = (X11 * D09 + X10 * X10) * C19 + (X08 * D00 + X07 * D01 + X06 * D02 + X05 * D03 + X04 * X04)
		local C09 = (X11 * D10) * C19 + (X09 * D00 + X08 * D01 + X07 * D02 + X06 * D03 + X05 * D04)
		local C10 = (X11 * X11) * C19 + (X10 * D00 + X09 * D01 + X08 * D02 + X07 * D03 + X06 * D04 + X05 * X05)
		local C11 = X11 * D00 + X10 * D01 + X09 * D02 + X08 * D03 + X07 * D04 + X06 * D05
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
		X00, X01, X02, X03, X04, X05, X06, X07, X08, X09, X10, X11 = C00, C01, C02, C03, C04, C05, C06, C07, C08, C09, C10, C11
	end
	if not Point then return end

	X00 -= Y00; X01 -= Y01; X02 -= Y02; X03 -= Y03; X04 -= Y04; X05 -= Y05
	X06 -= Y06; X07 -= Y07; X08 -= Y08; X09 -= Y09; X10 -= Y10; X11 -= Y11
	B00 -= A00; B01 -= A01; B02 -= A02; B03 -= A03; B04 -= A04; B05 -= A05
	B06 -= A06; B07 -= A07; B08 -= A08; B09 -= A09; B10 -= A10; B11 -= A11
	Z00 = Z00 * 2 - B00; Z01 = Z01 * 2 - B01; Z02 = Z02 * 2 - B02; Z03 = Z03 * 2 - B03; Z04 = Z04 * 2 - B04; Z05 = Z05 * 2 - B05
	Z06 = Z06 * 2 - B06; Z07 = Z07 * 2 - B07; Z08 = Z08 * 2 - B08; Z09 = Z09 * 2 - B09; Z10 = Z10 * 2 - B10; Z11 = Z11 * 2 - B11

	do
		local O00, O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11
		do
			local C00 = (X01 * Z11 + X02 * Z10 + X03 * Z09 + X04 * Z08 + X05 * Z07 + X06 * Z06 + X07 * Z05 + X08 * Z04 + X09 * Z03 + X10 * Z02 + X11 * Z01) * C19 + X00 * Z00
			local C01 = (X02 * Z11 + X03 * Z10 + X04 * Z09 + X05 * Z08 + X06 * Z07 + X07 * Z06 + X08 * Z05 + X09 * Z04 + X10 * Z03 + X11 * Z02) * C19 + (X00 * Z01 + X01 * Z00)
			local C02 = (X03 * Z11 + X04 * Z10 + X05 * Z09 + X06 * Z08 + X07 * Z07 + X08 * Z06 + X09 * Z05 + X10 * Z04 + X11 * Z03) * C19 + (X00 * Z02 + X01 * Z01 + X02 * Z00)
			local C03 = (X04 * Z11 + X05 * Z10 + X06 * Z09 + X07 * Z08 + X08 * Z07 + X09 * Z06 + X10 * Z05 + X11 * Z04) * C19 + (X00 * Z03 + X01 * Z02 + X02 * Z01 + X03 * Z00)
			local C04 = (X05 * Z11 + X06 * Z10 + X07 * Z09 + X08 * Z08 + X09 * Z07 + X10 * Z06 + X11 * Z05) * C19 + (X00 * Z04 + X01 * Z03 + X02 * Z02 + X03 * Z01 + X04 * Z00)
			local C05 = (X06 * Z11 + X07 * Z10 + X08 * Z09 + X09 * Z08 + X10 * Z07 + X11 * Z06) * C19 + (X00 * Z05 + X01 * Z04 + X02 * Z03 + X03 * Z02 + X04 * Z01 + X05 * Z00)
			local C06 = (X07 * Z11 + X08 * Z10 + X09 * Z09 + X10 * Z08 + X11 * Z07) * C19 + (X00 * Z06 + X01 * Z05 + X02 * Z04 + X03 * Z03 + X04 * Z02 + X05 * Z01 + X06 * Z00)
			local C07 = (X08 * Z11 + X09 * Z10 + X10 * Z09 + X11 * Z08) * C19 + (X00 * Z07 + X01 * Z06 + X02 * Z05 + X03 * Z04 + X04 * Z03 + X05 * Z02 + X06 * Z01 + X07 * Z00)
			local C08 = (X09 * Z11 + X10 * Z10 + X11 * Z09) * C19 + (X00 * Z08 + X01 * Z07 + X02 * Z06 + X03 * Z05 + X04 * Z04 + X05 * Z03 + X06 * Z02 + X07 * Z01 + X08 * Z00)
			local C09 = (X10 * Z11 + X11 * Z10) * C19 + (X00 * Z09 + X01 * Z08 + X02 * Z07 + X03 * Z06 + X04 * Z05 + X05 * Z04 + X06 * Z03 + X07 * Z02 + X08 * Z01 + X09 * Z00)
			local C10 = (X11 * Z11) * C19 + (X00 * Z10 + X01 * Z09 + X02 * Z08 + X03 * Z07 + X04 * Z06 + X05 * Z05 + X06 * Z04 + X07 * Z03 + X08 * Z02 + X09 * Z01 + X10 * Z00)
			local C11 = X00 * Z11 + X01 * Z10 + X02 * Z09 + X03 * Z08 + X04 * Z07 + X05 * Z06 + X06 * Z05 + X07 * Z04 + X08 * Z03 + X09 * Z02 + X10 * Z01 + X11 * Z00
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
			O00, O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11 = C00, C01, C02, C03, C04, C05, C06, C07, C08, C09, C10, C11
		end
		buffer.writef64(Point, 0, O00); buffer.writef64(Point, 8, O01); buffer.writef64(Point, 16, O02); buffer.writef64(Point, 24, O03)
		buffer.writef64(Point, 32, O04); buffer.writef64(Point, 40, O05); buffer.writef64(Point, 48, O06); buffer.writef64(Point, 56, O07)
		buffer.writef64(Point, 64, O08); buffer.writef64(Point, 72, O09); buffer.writef64(Point, 80, O10); buffer.writef64(Point, 88, O11)
	end
	if not Point then return end
	do
		local O00, O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11
		do
			local C00 = (B01 * Y11 + B02 * Y10 + B03 * Y09 + B04 * Y08 + B05 * Y07 + B06 * Y06 + B07 * Y05 + B08 * Y04 + B09 * Y03 + B10 * Y02 + B11 * Y01) * C19 + B00 * Y00
			local C01 = (B02 * Y11 + B03 * Y10 + B04 * Y09 + B05 * Y08 + B06 * Y07 + B07 * Y06 + B08 * Y05 + B09 * Y04 + B10 * Y03 + B11 * Y02) * C19 + (B00 * Y01 + B01 * Y00)
			local C02 = (B03 * Y11 + B04 * Y10 + B05 * Y09 + B06 * Y08 + B07 * Y07 + B08 * Y06 + B09 * Y05 + B10 * Y04 + B11 * Y03) * C19 + (B00 * Y02 + B01 * Y01 + B02 * Y00)
			local C03 = (B04 * Y11 + B05 * Y10 + B06 * Y09 + B07 * Y08 + B08 * Y07 + B09 * Y06 + B10 * Y05 + B11 * Y04) * C19 + (B00 * Y03 + B01 * Y02 + B02 * Y01 + B03 * Y00)
			local C04 = (B05 * Y11 + B06 * Y10 + B07 * Y09 + B08 * Y08 + B09 * Y07 + B10 * Y06 + B11 * Y05) * C19 + (B00 * Y04 + B01 * Y03 + B02 * Y02 + B03 * Y01 + B04 * Y00)
			local C05 = (B06 * Y11 + B07 * Y10 + B08 * Y09 + B09 * Y08 + B10 * Y07 + B11 * Y06) * C19 + (B00 * Y05 + B01 * Y04 + B02 * Y03 + B03 * Y02 + B04 * Y01 + B05 * Y00)
			local C06 = (B07 * Y11 + B08 * Y10 + B09 * Y09 + B10 * Y08 + B11 * Y07) * C19 + (B00 * Y06 + B01 * Y05 + B02 * Y04 + B03 * Y03 + B04 * Y02 + B05 * Y01 + B06 * Y00)
			local C07 = (B08 * Y11 + B09 * Y10 + B10 * Y09 + B11 * Y08) * C19 + (B00 * Y07 + B01 * Y06 + B02 * Y05 + B03 * Y04 + B04 * Y03 + B05 * Y02 + B06 * Y01 + B07 * Y00)
			local C08 = (B09 * Y11 + B10 * Y10 + B11 * Y09) * C19 + (B00 * Y08 + B01 * Y07 + B02 * Y06 + B03 * Y05 + B04 * Y04 + B05 * Y03 + B06 * Y02 + B07 * Y01 + B08 * Y00)
			local C09 = (B10 * Y11 + B11 * Y10) * C19 + (B00 * Y09 + B01 * Y08 + B02 * Y07 + B03 * Y06 + B04 * Y05 + B05 * Y04 + B06 * Y03 + B07 * Y02 + B08 * Y01 + B09 * Y00)
			local C10 = (B11 * Y11) * C19 + (B00 * Y10 + B01 * Y09 + B02 * Y08 + B03 * Y07 + B04 * Y06 + B05 * Y05 + B06 * Y04 + B07 * Y03 + B08 * Y02 + B09 * Y01 + B10 * Y00)
			local C11 = B00 * Y11 + B01 * Y10 + B02 * Y09 + B03 * Y08 + B04 * Y07 + B05 * Y06 + B06 * Y05 + B07 * Y04 + B08 * Y03 + B09 * Y02 + B10 * Y01 + B11 * Y00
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
			O00, O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11 = C00, C01, C02, C03, C04, C05, C06, C07, C08, C09, C10, C11
		end
		buffer.writef64(Point, 104, O00); buffer.writef64(Point, 112, O01); buffer.writef64(Point, 120, O02); buffer.writef64(Point, 128, O03)
		buffer.writef64(Point, 136, O04); buffer.writef64(Point, 144, O05); buffer.writef64(Point, 152, O06); buffer.writef64(Point, 160, O07)
		buffer.writef64(Point, 168, O08); buffer.writef64(Point, 176, O09); buffer.writef64(Point, 184, O10); buffer.writef64(Point, 192, O11)
	end
	if not Point then return end
	do
		local O00, O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11
		do
			local C00 = (Z01 * B11 + Z02 * B10 + Z03 * B09 + Z04 * B08 + Z05 * B07 + Z06 * B06 + Z07 * B05 + Z08 * B04 + Z09 * B03 + Z10 * B02 + Z11 * B01) * C19 + Z00 * B00
			local C01 = (Z02 * B11 + Z03 * B10 + Z04 * B09 + Z05 * B08 + Z06 * B07 + Z07 * B06 + Z08 * B05 + Z09 * B04 + Z10 * B03 + Z11 * B02) * C19 + (Z00 * B01 + Z01 * B00)
			local C02 = (Z03 * B11 + Z04 * B10 + Z05 * B09 + Z06 * B08 + Z07 * B07 + Z08 * B06 + Z09 * B05 + Z10 * B04 + Z11 * B03) * C19 + (Z00 * B02 + Z01 * B01 + Z02 * B00)
			local C03 = (Z04 * B11 + Z05 * B10 + Z06 * B09 + Z07 * B08 + Z08 * B07 + Z09 * B06 + Z10 * B05 + Z11 * B04) * C19 + (Z00 * B03 + Z01 * B02 + Z02 * B01 + Z03 * B00)
			local C04 = (Z05 * B11 + Z06 * B10 + Z07 * B09 + Z08 * B08 + Z09 * B07 + Z10 * B06 + Z11 * B05) * C19 + (Z00 * B04 + Z01 * B03 + Z02 * B02 + Z03 * B01 + Z04 * B00)
			local C05 = (Z06 * B11 + Z07 * B10 + Z08 * B09 + Z09 * B08 + Z10 * B07 + Z11 * B06) * C19 + (Z00 * B05 + Z01 * B04 + Z02 * B03 + Z03 * B02 + Z04 * B01 + Z05 * B00)
			local C06 = (Z07 * B11 + Z08 * B10 + Z09 * B09 + Z10 * B08 + Z11 * B07) * C19 + (Z00 * B06 + Z01 * B05 + Z02 * B04 + Z03 * B03 + Z04 * B02 + Z05 * B01 + Z06 * B00)
			local C07 = (Z08 * B11 + Z09 * B10 + Z10 * B09 + Z11 * B08) * C19 + (Z00 * B07 + Z01 * B06 + Z02 * B05 + Z03 * B04 + Z04 * B03 + Z05 * B02 + Z06 * B01 + Z07 * B00)
			local C08 = (Z09 * B11 + Z10 * B10 + Z11 * B09) * C19 + (Z00 * B08 + Z01 * B07 + Z02 * B06 + Z03 * B05 + Z04 * B04 + Z05 * B03 + Z06 * B02 + Z07 * B01 + Z08 * B00)
			local C09 = (Z10 * B11 + Z11 * B10) * C19 + (Z00 * B09 + Z01 * B08 + Z02 * B07 + Z03 * B06 + Z04 * B05 + Z05 * B04 + Z06 * B03 + Z07 * B02 + Z08 * B01 + Z09 * B00)
			local C10 = (Z11 * B11) * C19 + (Z00 * B10 + Z01 * B09 + Z02 * B08 + Z03 * B07 + Z04 * B06 + Z05 * B05 + Z06 * B04 + Z07 * B03 + Z08 * B02 + Z09 * B01 + Z10 * B00)
			local C11 = Z00 * B11 + Z01 * B10 + Z02 * B09 + Z03 * B08 + Z04 * B07 + Z05 * B06 + Z06 * B05 + Z07 * B04 + Z08 * B03 + Z09 * B02 + Z10 * B01 + Z11 * B00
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
			O00, O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11 = C00, C01, C02, C03, C04, C05, C06, C07, C08, C09, C10, C11
		end
		buffer.writef64(Point, 208, O00); buffer.writef64(Point, 216, O01); buffer.writef64(Point, 224, O02); buffer.writef64(Point, 232, O03)
		buffer.writef64(Point, 240, O04); buffer.writef64(Point, 248, O05); buffer.writef64(Point, 256, O06); buffer.writef64(Point, 264, O07)
		buffer.writef64(Point, 272, O08); buffer.writef64(Point, 280, O09); buffer.writef64(Point, 288, O10); buffer.writef64(Point, 296, O11)
	end
	if not Point then return end
	if WithT then
		local O00, O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11
		do
			local C00 = (X01 * Y11 + X02 * Y10 + X03 * Y09 + X04 * Y08 + X05 * Y07 + X06 * Y06 + X07 * Y05 + X08 * Y04 + X09 * Y03 + X10 * Y02 + X11 * Y01) * C19 + X00 * Y00
			local C01 = (X02 * Y11 + X03 * Y10 + X04 * Y09 + X05 * Y08 + X06 * Y07 + X07 * Y06 + X08 * Y05 + X09 * Y04 + X10 * Y03 + X11 * Y02) * C19 + (X00 * Y01 + X01 * Y00)
			local C02 = (X03 * Y11 + X04 * Y10 + X05 * Y09 + X06 * Y08 + X07 * Y07 + X08 * Y06 + X09 * Y05 + X10 * Y04 + X11 * Y03) * C19 + (X00 * Y02 + X01 * Y01 + X02 * Y00)
			local C03 = (X04 * Y11 + X05 * Y10 + X06 * Y09 + X07 * Y08 + X08 * Y07 + X09 * Y06 + X10 * Y05 + X11 * Y04) * C19 + (X00 * Y03 + X01 * Y02 + X02 * Y01 + X03 * Y00)
			local C04 = (X05 * Y11 + X06 * Y10 + X07 * Y09 + X08 * Y08 + X09 * Y07 + X10 * Y06 + X11 * Y05) * C19 + (X00 * Y04 + X01 * Y03 + X02 * Y02 + X03 * Y01 + X04 * Y00)
			local C05 = (X06 * Y11 + X07 * Y10 + X08 * Y09 + X09 * Y08 + X10 * Y07 + X11 * Y06) * C19 + (X00 * Y05 + X01 * Y04 + X02 * Y03 + X03 * Y02 + X04 * Y01 + X05 * Y00)
			local C06 = (X07 * Y11 + X08 * Y10 + X09 * Y09 + X10 * Y08 + X11 * Y07) * C19 + (X00 * Y06 + X01 * Y05 + X02 * Y04 + X03 * Y03 + X04 * Y02 + X05 * Y01 + X06 * Y00)
			local C07 = (X08 * Y11 + X09 * Y10 + X10 * Y09 + X11 * Y08) * C19 + (X00 * Y07 + X01 * Y06 + X02 * Y05 + X03 * Y04 + X04 * Y03 + X05 * Y02 + X06 * Y01 + X07 * Y00)
			local C08 = (X09 * Y11 + X10 * Y10 + X11 * Y09) * C19 + (X00 * Y08 + X01 * Y07 + X02 * Y06 + X03 * Y05 + X04 * Y04 + X05 * Y03 + X06 * Y02 + X07 * Y01 + X08 * Y00)
			local C09 = (X10 * Y11 + X11 * Y10) * C19 + (X00 * Y09 + X01 * Y08 + X02 * Y07 + X03 * Y06 + X04 * Y05 + X05 * Y04 + X06 * Y03 + X07 * Y02 + X08 * Y01 + X09 * Y00)
			local C10 = (X11 * Y11) * C19 + (X00 * Y10 + X01 * Y09 + X02 * Y08 + X03 * Y07 + X04 * Y06 + X05 * Y05 + X06 * Y04 + X07 * Y03 + X08 * Y02 + X09 * Y01 + X10 * Y00)
			local C11 = X00 * Y11 + X01 * Y10 + X02 * Y09 + X03 * Y08 + X04 * Y07 + X05 * Y06 + X06 * Y05 + X07 * Y04 + X08 * Y03 + X09 * Y02 + X10 * Y01 + X11 * Y00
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
			O00, O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11 = C00, C01, C02, C03, C04, C05, C06, C07, C08, C09, C10, C11
		end
		buffer.writef64(Point, 312, O00); buffer.writef64(Point, 320, O01); buffer.writef64(Point, 328, O02); buffer.writef64(Point, 336, O03)
		buffer.writef64(Point, 344, O04); buffer.writef64(Point, 352, O05); buffer.writef64(Point, 360, O06); buffer.writef64(Point, 368, O07)
		buffer.writef64(Point, 376, O08); buffer.writef64(Point, 384, O09); buffer.writef64(Point, 392, O10); buffer.writef64(Point, 400, O11)
	end
end

@native
local function AddInPlace(Point: buffer, Table: buffer, PlusOffset: number, MinusOffset: number, TOffset: number, ZOffset: number, Sign: number, WithT: boolean): ()
	local X00, X01, X02, X03, X04, X05 = buffer.readf64(Point, 0), buffer.readf64(Point, 8), buffer.readf64(Point, 16), buffer.readf64(Point, 24), buffer.readf64(Point, 32), buffer.readf64(Point, 40)
	local X06, X07, X08, X09, X10, X11 = buffer.readf64(Point, 48), buffer.readf64(Point, 56), buffer.readf64(Point, 64), buffer.readf64(Point, 72), buffer.readf64(Point, 80), buffer.readf64(Point, 88)
	local Y00, Y01, Y02, Y03, Y04, Y05 = buffer.readf64(Point, 104), buffer.readf64(Point, 112), buffer.readf64(Point, 120), buffer.readf64(Point, 128), buffer.readf64(Point, 136), buffer.readf64(Point, 144)
	local Y06, Y07, Y08, Y09, Y10, Y11 = buffer.readf64(Point, 152), buffer.readf64(Point, 160), buffer.readf64(Point, 168), buffer.readf64(Point, 176), buffer.readf64(Point, 184), buffer.readf64(Point, 192)
	local Z00, Z01, Z02, Z03, Z04, Z05 = buffer.readf64(Point, 208), buffer.readf64(Point, 216), buffer.readf64(Point, 224), buffer.readf64(Point, 232), buffer.readf64(Point, 240), buffer.readf64(Point, 248)
	local Z06, Z07, Z08, Z09, Z10, Z11 = buffer.readf64(Point, 256), buffer.readf64(Point, 264), buffer.readf64(Point, 272), buffer.readf64(Point, 280), buffer.readf64(Point, 288), buffer.readf64(Point, 296)
	local T00, T01, T02, T03, T04, T05 = buffer.readf64(Point, 312), buffer.readf64(Point, 320), buffer.readf64(Point, 328), buffer.readf64(Point, 336), buffer.readf64(Point, 344), buffer.readf64(Point, 352)
	local T06, T07, T08, T09, T10, T11 = buffer.readf64(Point, 360), buffer.readf64(Point, 368), buffer.readf64(Point, 376), buffer.readf64(Point, 384), buffer.readf64(Point, 392), buffer.readf64(Point, 400)

	local A00, A01, A02, A03, A04, A05 = Y00 - X00, Y01 - X01, Y02 - X02, Y03 - X03, Y04 - X04, Y05 - X05
	local A06, A07, A08, A09, A10, A11 = Y06 - X06, Y07 - X07, Y08 - X08, Y09 - X09, Y10 - X10, Y11 - X11
	local N00, N01, N02, N03, N04, N05 = buffer.readf64(Table, MinusOffset), buffer.readf64(Table, MinusOffset + 8), buffer.readf64(Table, MinusOffset + 16), buffer.readf64(Table, MinusOffset + 24), buffer.readf64(Table, MinusOffset + 32), buffer.readf64(Table, MinusOffset + 40)
	local N06, N07, N08, N09, N10, N11 = buffer.readf64(Table, MinusOffset + 48), buffer.readf64(Table, MinusOffset + 56), buffer.readf64(Table, MinusOffset + 64), buffer.readf64(Table, MinusOffset + 72), buffer.readf64(Table, MinusOffset + 80), buffer.readf64(Table, MinusOffset + 88)
	A00, A01, A02, A03, A04, A05, A06, A07, A08, A09, A10, A11 = FieldMul(A00, A01, A02, A03, A04, A05, A06, A07, A08, A09, A10, A11, N00, N01, N02, N03, N04, N05, N06, N07, N08, N09, N10, N11)
	if PlusOffset < 0 then return end

	Y00 += X00; Y01 += X01; Y02 += X02; Y03 += X03; Y04 += X04; Y05 += X05
	Y06 += X06; Y07 += X07; Y08 += X08; Y09 += X09; Y10 += X10; Y11 += X11
	N00 = buffer.readf64(Table, PlusOffset); N01 = buffer.readf64(Table, PlusOffset + 8); N02 = buffer.readf64(Table, PlusOffset + 16)
	N03 = buffer.readf64(Table, PlusOffset + 24); N04 = buffer.readf64(Table, PlusOffset + 32); N05 = buffer.readf64(Table, PlusOffset + 40)
	N06 = buffer.readf64(Table, PlusOffset + 48); N07 = buffer.readf64(Table, PlusOffset + 56); N08 = buffer.readf64(Table, PlusOffset + 64)
	N09 = buffer.readf64(Table, PlusOffset + 72); N10 = buffer.readf64(Table, PlusOffset + 80); N11 = buffer.readf64(Table, PlusOffset + 88)
	Y00, Y01, Y02, Y03, Y04, Y05, Y06, Y07, Y08, Y09, Y10, Y11 = FieldMul(Y00, Y01, Y02, Y03, Y04, Y05, Y06, Y07, Y08, Y09, Y10, Y11, N00, N01, N02, N03, N04, N05, N06, N07, N08, N09, N10, N11)
	if PlusOffset < 0 then return end

	N00 = buffer.readf64(Table, TOffset); N01 = buffer.readf64(Table, TOffset + 8); N02 = buffer.readf64(Table, TOffset + 16)
	N03 = buffer.readf64(Table, TOffset + 24); N04 = buffer.readf64(Table, TOffset + 32); N05 = buffer.readf64(Table, TOffset + 40)
	N06 = buffer.readf64(Table, TOffset + 48); N07 = buffer.readf64(Table, TOffset + 56); N08 = buffer.readf64(Table, TOffset + 64)
	N09 = buffer.readf64(Table, TOffset + 72); N10 = buffer.readf64(Table, TOffset + 80); N11 = buffer.readf64(Table, TOffset + 88)
	T00, T01, T02, T03, T04, T05, T06, T07, T08, T09, T10, T11 = FieldMul(T00, T01, T02, T03, T04, T05, T06, T07, T08, T09, T10, T11, N00, N01, N02, N03, N04, N05, N06, N07, N08, N09, N10, N11)
	if PlusOffset < 0 then return end

	if ZOffset < 0 then
		Z00 += Z00; Z01 += Z01; Z02 += Z02; Z03 += Z03; Z04 += Z04; Z05 += Z05
		Z06 += Z06; Z07 += Z07; Z08 += Z08; Z09 += Z09; Z10 += Z10; Z11 += Z11
	else
		N00 = buffer.readf64(Table, ZOffset); N01 = buffer.readf64(Table, ZOffset + 8); N02 = buffer.readf64(Table, ZOffset + 16)
		N03 = buffer.readf64(Table, ZOffset + 24); N04 = buffer.readf64(Table, ZOffset + 32); N05 = buffer.readf64(Table, ZOffset + 40)
		N06 = buffer.readf64(Table, ZOffset + 48); N07 = buffer.readf64(Table, ZOffset + 56); N08 = buffer.readf64(Table, ZOffset + 64)
		N09 = buffer.readf64(Table, ZOffset + 72); N10 = buffer.readf64(Table, ZOffset + 80); N11 = buffer.readf64(Table, ZOffset + 88)
		Z00, Z01, Z02, Z03, Z04, Z05, Z06, Z07, Z08, Z09, Z10, Z11 = FieldMul(Z00, Z01, Z02, Z03, Z04, Z05, Z06, Z07, Z08, Z09, Z10, Z11, N00, N01, N02, N03, N04, N05, N06, N07, N08, N09, N10, N11)
		if PlusOffset < 0 then return end
	end

	X00, X01, X02, X03, X04, X05 = Y00 - A00, Y01 - A01, Y02 - A02, Y03 - A03, Y04 - A04, Y05 - A05
	X06, X07, X08, X09, X10, X11 = Y06 - A06, Y07 - A07, Y08 - A08, Y09 - A09, Y10 - A10, Y11 - A11
	T00 *= Sign; T01 *= Sign; T02 *= Sign; T03 *= Sign; T04 *= Sign; T05 *= Sign
	T06 *= Sign; T07 *= Sign; T08 *= Sign; T09 *= Sign; T10 *= Sign; T11 *= Sign
	N00, N01, N02, N03, N04, N05 = Z00 - T00, Z01 - T01, Z02 - T02, Z03 - T03, Z04 - T04, Z05 - T05
	N06, N07, N08, N09, N10, N11 = Z06 - T06, Z07 - T07, Z08 - T08, Z09 - T09, Z10 - T10, Z11 - T11
	Z00 += T00; Z01 += T01; Z02 += T02; Z03 += T03; Z04 += T04; Z05 += T05
	Z06 += T06; Z07 += T07; Z08 += T08; Z09 += T09; Z10 += T10; Z11 += T11
	Y00 += A00; Y01 += A01; Y02 += A02; Y03 += A03; Y04 += A04; Y05 += A05
	Y06 += A06; Y07 += A07; Y08 += A08; Y09 += A09; Y10 += A10; Y11 += A11

	do
		local O00, O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11 = FieldMul(X00, X01, X02, X03, X04, X05, X06, X07, X08, X09, X10, X11, N00, N01, N02, N03, N04, N05, N06, N07, N08, N09, N10, N11)
		buffer.writef64(Point, 0, O00); buffer.writef64(Point, 8, O01); buffer.writef64(Point, 16, O02); buffer.writef64(Point, 24, O03)
		buffer.writef64(Point, 32, O04); buffer.writef64(Point, 40, O05); buffer.writef64(Point, 48, O06); buffer.writef64(Point, 56, O07)
		buffer.writef64(Point, 64, O08); buffer.writef64(Point, 72, O09); buffer.writef64(Point, 80, O10); buffer.writef64(Point, 88, O11)
	end
	if PlusOffset < 0 then return end
	do
		local O00, O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11 = FieldMul(Z00, Z01, Z02, Z03, Z04, Z05, Z06, Z07, Z08, Z09, Z10, Z11, Y00, Y01, Y02, Y03, Y04, Y05, Y06, Y07, Y08, Y09, Y10, Y11)
		buffer.writef64(Point, 104, O00); buffer.writef64(Point, 112, O01); buffer.writef64(Point, 120, O02); buffer.writef64(Point, 128, O03)
		buffer.writef64(Point, 136, O04); buffer.writef64(Point, 144, O05); buffer.writef64(Point, 152, O06); buffer.writef64(Point, 160, O07)
		buffer.writef64(Point, 168, O08); buffer.writef64(Point, 176, O09); buffer.writef64(Point, 184, O10); buffer.writef64(Point, 192, O11)
	end
	if PlusOffset < 0 then return end
	do
		local O00, O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11 = FieldMul(N00, N01, N02, N03, N04, N05, N06, N07, N08, N09, N10, N11, Z00, Z01, Z02, Z03, Z04, Z05, Z06, Z07, Z08, Z09, Z10, Z11)
		buffer.writef64(Point, 208, O00); buffer.writef64(Point, 216, O01); buffer.writef64(Point, 224, O02); buffer.writef64(Point, 232, O03)
		buffer.writef64(Point, 240, O04); buffer.writef64(Point, 248, O05); buffer.writef64(Point, 256, O06); buffer.writef64(Point, 264, O07)
		buffer.writef64(Point, 272, O08); buffer.writef64(Point, 280, O09); buffer.writef64(Point, 288, O10); buffer.writef64(Point, 296, O11)
	end
	if PlusOffset < 0 then return end
	if WithT then
		local O00, O01, O02, O03, O04, O05, O06, O07, O08, O09, O10, O11 = FieldMul(X00, X01, X02, X03, X04, X05, X06, X07, X08, X09, X10, X11, Y00, Y01, Y02, Y03, Y04, Y05, Y06, Y07, Y08, Y09, Y10, Y11)
		buffer.writef64(Point, 312, O00); buffer.writef64(Point, 320, O01); buffer.writef64(Point, 328, O02); buffer.writef64(Point, 336, O03)
		buffer.writef64(Point, 344, O04); buffer.writef64(Point, 352, O05); buffer.writef64(Point, 360, O06); buffer.writef64(Point, 368, O07)
		buffer.writef64(Point, 376, O08); buffer.writef64(Point, 384, O09); buffer.writef64(Point, 392, O10); buffer.writef64(Point, 400, O11)
	end
end

function Edwards25519.NielsInto(Point: buffer, Out: buffer, OutOffset: number): ()
	buffer.copy(SCRATCH_A, 0, Point, 0, COORD_SIZE)
	buffer.copy(SCRATCH_B, 0, Point, COORD_SIZE, COORD_SIZE)
	buffer.copy(SCRATCH_C, 0, Point, 2 * COORD_SIZE, COORD_SIZE)
	buffer.copy(SCRATCH_D, 0, Point, 3 * COORD_SIZE, COORD_SIZE)

	FieldPrime.Add(SCRATCH_B, SCRATCH_A, SCRATCH_E)
	buffer.copy(Out, OutOffset, SCRATCH_E, 0, COORD_SIZE)
	FieldPrime.Sub(SCRATCH_B, SCRATCH_A, SCRATCH_E)
	buffer.copy(Out, OutOffset + COORD_SIZE, SCRATCH_E, 0, COORD_SIZE)
	FieldPrime.Add(SCRATCH_C, SCRATCH_C, SCRATCH_C)
	buffer.copy(Out, OutOffset + 2 * COORD_SIZE, SCRATCH_C, 0, COORD_SIZE)
	FieldPrime.Mul(SCRATCH_D, CURVE_K, SCRATCH_D)
	buffer.copy(Out, OutOffset + 3 * COORD_SIZE, SCRATCH_D, 0, COORD_SIZE)
end

function Edwards25519.SubNielsInPlace(Point: buffer, NielsPoint: buffer): ()
	AddInPlace(Point, NielsPoint, 104, 0, 312, 208, -1, false)
end

function Edwards25519.EncodeInto(Point: buffer, Out32: buffer): ()
	buffer.copy(SCRATCH_A, 0, Point, 0, COORD_SIZE)
	buffer.copy(SCRATCH_B, 0, Point, COORD_SIZE, COORD_SIZE)
	buffer.copy(SCRATCH_C, 0, Point, 2 * COORD_SIZE, COORD_SIZE)

	FieldPrime.Invert(SCRATCH_C, SCRATCH_C)
	FieldPrime.Mul(SCRATCH_A, SCRATCH_C, SCRATCH_A)
	FieldPrime.Mul(SCRATCH_B, SCRATCH_C, SCRATCH_B)

	FieldPrime.EncodeInto(SCRATCH_B, Out32)
	FieldPrime.Canonicalize(SCRATCH_A, SCRATCH_A)
	local XSignBit = buffer.readf64(SCRATCH_A, 0) % 2
	buffer.writeu8(Out32, 31, buffer.readu8(Out32, 31) + XSignBit * 128)
end

function Edwards25519.DecodeInto(EncodedBuffer: buffer, OutPoint: buffer): boolean
	buffer.copy(DECODE_WORK, 0, EncodedBuffer, 0, 32)
	local LastByte = buffer.readu8(DECODE_WORK, 31)
	local SignBit = bit32.rshift(LastByte, 7)
	buffer.writeu8(DECODE_WORK, 31, bit32.band(LastByte, 0x7F))

	if buffer.readu32(DECODE_WORK, 28) == 0x7FFFFFFF
		and buffer.readu32(DECODE_WORK, 0) >= 0xFFFFFFED
		and bit32.band(
			buffer.readu32(DECODE_WORK, 4), buffer.readu32(DECODE_WORK, 8),
			buffer.readu32(DECODE_WORK, 12), buffer.readu32(DECODE_WORK, 16),
			buffer.readu32(DECODE_WORK, 20), buffer.readu32(DECODE_WORK, 24)
		) == 0xFFFFFFFF
	then
		return false
	end

	FieldPrime.DecodeInto(DECODE_WORK, SCRATCH_B)
	FieldPrime.Square(SCRATCH_B, SCRATCH_C)
	FieldPrime.Sub(SCRATCH_C, ONE, SCRATCH_D)
	FieldPrime.Mul(SCRATCH_C, CURVE_D, SCRATCH_E)
	FieldPrime.Add(SCRATCH_E, ONE, SCRATCH_E)

	if not FieldPrime.SqrtDiv(SCRATCH_D, SCRATCH_E, SCRATCH_A) then
		return false
	end

	FieldPrime.Canonicalize(SCRATCH_A, SCRATCH_C)
	local XSignBit = buffer.readf64(SCRATCH_C, 0) % 2
	if XSignBit ~= SignBit then
		if FieldPrime.Eqz(SCRATCH_C) then
			return false
		end
		FieldPrime.Neg(SCRATCH_A, SCRATCH_A)
		FieldPrime.Carry(SCRATCH_A, SCRATCH_A)
	end

	FieldPrime.Mul(SCRATCH_A, SCRATCH_B, SCRATCH_D)
	buffer.copy(OutPoint, 0, SCRATCH_A, 0, COORD_SIZE)
	buffer.copy(OutPoint, COORD_SIZE, SCRATCH_B, 0, COORD_SIZE)
	buffer.copy(OutPoint, 2 * COORD_SIZE, ONE, 0, COORD_SIZE)
	buffer.copy(OutPoint, 3 * COORD_SIZE, SCRATCH_D, 0, COORD_SIZE)
	return true
end

local function BatchAffineNiels(Points: buffer, Count: number, TableData: buffer): ()
	local Mul = FieldPrime.Mul
	local Prefix = buffer.create(Count * COORD_SIZE)
	buffer.copy(Prefix, 0, Points, 2 * COORD_SIZE, COORD_SIZE)
	for Index = 1, Count - 1 do
		buffer.copy(SCRATCH_A, 0, Prefix, (Index - 1) * COORD_SIZE, COORD_SIZE)
		buffer.copy(SCRATCH_B, 0, Points, Index * POINT_SIZE + 2 * COORD_SIZE, COORD_SIZE)
		Mul(SCRATCH_A, SCRATCH_B, SCRATCH_C)
		buffer.copy(Prefix, Index * COORD_SIZE, SCRATCH_C, 0, COORD_SIZE)
	end

	buffer.copy(SCRATCH_A, 0, Prefix, (Count - 1) * COORD_SIZE, COORD_SIZE)
	local Inverse = FieldPrime.Invert(SCRATCH_A)

	for Index = Count - 1, 0, -1 do
		local PointOffset = Index * POINT_SIZE
		if Index > 0 then
			buffer.copy(SCRATCH_A, 0, Prefix, (Index - 1) * COORD_SIZE, COORD_SIZE)
			Mul(Inverse, SCRATCH_A, SCRATCH_C)
			buffer.copy(SCRATCH_B, 0, Points, PointOffset + 2 * COORD_SIZE, COORD_SIZE)
			Mul(Inverse, SCRATCH_B, Inverse)
		else
			buffer.copy(SCRATCH_C, 0, Inverse, 0, COORD_SIZE)
		end

		buffer.copy(SCRATCH_A, 0, Points, PointOffset, COORD_SIZE)
		buffer.copy(SCRATCH_B, 0, Points, PointOffset + COORD_SIZE, COORD_SIZE)
		Mul(SCRATCH_A, SCRATCH_C, SCRATCH_A)
		Mul(SCRATCH_B, SCRATCH_C, SCRATCH_B)
		Mul(SCRATCH_A, SCRATCH_B, SCRATCH_D)
		Mul(SCRATCH_D, CURVE_K, SCRATCH_D)

		local Offset = Index * AFFINE_NIELS_SIZE
		FieldPrime.Add(SCRATCH_B, SCRATCH_A, SCRATCH_E)
		buffer.copy(TableData, Offset, SCRATCH_E, 0, COORD_SIZE)
		FieldPrime.Sub(SCRATCH_B, SCRATCH_A, SCRATCH_E)
		buffer.copy(TableData, Offset + COORD_SIZE, SCRATCH_E, 0, COORD_SIZE)
		buffer.copy(TableData, Offset + 2 * COORD_SIZE, SCRATCH_D, 0, COORD_SIZE)
	end
end

local function GetBaseTable(): buffer
	local Cached = AFFINE_BASEPOINT_TABLE
	if Cached then
		return Cached
	end

	local Count = 8 * COMB_TABLE_SIZE
	local Points = buffer.create(Count * POINT_SIZE)
	local Teeth = buffer.create(8 * POINT_SIZE)
	local Step = buffer.create(POINT_SIZE)
	local Working = buffer.create(POINT_SIZE)

	buffer.copy(Working, 0, BASEPOINT_G, 0, POINT_SIZE)
	buffer.copy(Teeth, 0, Working, 0, POINT_SIZE)
	for Tooth = 1, 7 do
		for _ = 1, 32 do
			Edwards25519.DoubleInPlace(Working, true)
		end
		buffer.copy(Teeth, Tooth * POINT_SIZE, Working, 0, POINT_SIZE)
	end

	for Comb = 0, 7 do
		local BaseSlot = Comb * COMB_TABLE_SIZE
		buffer.copy(Working, 0, Teeth, 7 * POINT_SIZE, POINT_SIZE)
		for Tooth = 0, 6 do
			buffer.copy(Step, 0, Teeth, Tooth * POINT_SIZE, POINT_SIZE)
			Edwards25519.NielsInto(Step, Step, 0)
			AddInPlace(Working, Step, 104, 0, 312, 208, -1, true)
		end
		buffer.copy(Points, BaseSlot * POINT_SIZE, Working, 0, POINT_SIZE)

		for Tooth = 0, 6 do
			local Span = bit32.lshift(1, Tooth)
			buffer.copy(Step, 0, Teeth, Tooth * POINT_SIZE, POINT_SIZE)
			Edwards25519.DoubleInPlace(Step, true)
			Edwards25519.NielsInto(Step, Step, 0)
			for U = 0, Span - 1 do
				buffer.copy(Working, 0, Points, (BaseSlot + U) * POINT_SIZE, POINT_SIZE)
				AddInPlace(Working, Step, 0, 104, 312, 208, 1, true)
				buffer.copy(Points, (BaseSlot + U + Span) * POINT_SIZE, Working, 0, POINT_SIZE)
			end
		end

		if Comb < 7 then
			for Tooth = 0, 7 do
				buffer.copy(Working, 0, Teeth, Tooth * POINT_SIZE, POINT_SIZE)
				for _ = 1, 4 do
					Edwards25519.DoubleInPlace(Working, true)
				end
				buffer.copy(Teeth, Tooth * POINT_SIZE, Working, 0, POINT_SIZE)
			end
		end
	end

	local TableData = buffer.create(Count * AFFINE_NIELS_SIZE)
	BatchAffineNiels(Points, Count, TableData)
	AFFINE_BASEPOINT_TABLE = TableData
	return TableData
end

local function GetVerifyBaseTable(): buffer
	local Cached = VERIFY_BASE_TABLE
	if Cached then
		return Cached
	end

	local Points = buffer.create(128 * POINT_SIZE)
	local Current = buffer.create(POINT_SIZE)
	local Working = buffer.create(POINT_SIZE)
	local Step = buffer.create(POINT_SIZE)

	buffer.copy(Current, 0, BASEPOINT_G, 0, POINT_SIZE)
	for Half = 0, 1 do
		local BaseIdx = Half * 64
		buffer.copy(Working, 0, Current, 0, POINT_SIZE)
		Edwards25519.DoubleInPlace(Working, true)
		Edwards25519.NielsInto(Working, Step, 0)

		buffer.copy(Working, 0, Current, 0, POINT_SIZE)
		buffer.copy(Points, BaseIdx * POINT_SIZE, Working, 0, POINT_SIZE)
		for Slot = 1, 63 do
			AddInPlace(Working, Step, 0, 104, 312, 208, 1, true)
			buffer.copy(Points, (BaseIdx + Slot) * POINT_SIZE, Working, 0, POINT_SIZE)
		end

		if Half == 0 then
			for _ = 1, 128 do
				Edwards25519.DoubleInPlace(Current, true)
			end
		end
	end

	local TableData = buffer.create(128 * AFFINE_NIELS_SIZE)
	BatchAffineNiels(Points, 128, TableData)
	VERIFY_BASE_TABLE = TableData
	return TableData
end

@native
function Edwards25519.MulGBytes(Scalar32: buffer, OutPoint: buffer, Public: boolean): ()
	local CombTable = GetBaseTable()

	local W0 = buffer.readu32(Scalar32, 0)
	local W1 = buffer.readu32(Scalar32, 4)
	local W2 = buffer.readu32(Scalar32, 8)
	local W3 = buffer.readu32(Scalar32, 12)
	local W4 = buffer.readu32(Scalar32, 16)
	local W5 = buffer.readu32(Scalar32, 20)
	local W6 = buffer.readu32(Scalar32, 24)
	local W7 = buffer.readu32(Scalar32, 28)

	local K = (1 - bit32.band(W0, 1)) * (1 - 2 * bit32.rshift(W7, 31))
	local S = W0 + K * 0x5CF5D3ED; local C = math.floor(S * INV_2_32); W0 = S - C * TWO_POW_32
	S = W1 + K * 0x5812631A + C; C = math.floor(S * INV_2_32); W1 = S - C * TWO_POW_32
	S = W2 + K * 0xA2F79CD6 + C; C = math.floor(S * INV_2_32); W2 = S - C * TWO_POW_32
	S = W3 + K * 0x14DEF9DE + C; C = math.floor(S * INV_2_32); W3 = S - C * TWO_POW_32
	S = W4 + C; C = math.floor(S * INV_2_32); W4 = S - C * TWO_POW_32
	S = W5 + C; C = math.floor(S * INV_2_32); W5 = S - C * TWO_POW_32
	S = W6 + C; C = math.floor(S * INV_2_32); W6 = S - C * TWO_POW_32
	W7 = W7 + K * 0x10000000 + C

	local M0 = bit32.bor(bit32.rshift(W0, 1), bit32.lshift(W1, 31))
	local M1 = bit32.bor(bit32.rshift(W1, 1), bit32.lshift(W2, 31))
	local M2 = bit32.bor(bit32.rshift(W2, 1), bit32.lshift(W3, 31))
	local M3 = bit32.bor(bit32.rshift(W3, 1), bit32.lshift(W4, 31))
	local M4 = bit32.bor(bit32.rshift(W4, 1), bit32.lshift(W5, 31))
	local M5 = bit32.bor(bit32.rshift(W5, 1), bit32.lshift(W6, 31))
	local M6 = bit32.bor(bit32.rshift(W6, 1), bit32.lshift(W7, 31))
	local M7 = bit32.bor(bit32.rshift(W7, 1), 0x80000000)

	buffer.copy(OutPoint, 0, IDENTITY_O, 0, POINT_SIZE)

	for Round = 3, 0, -1 do
		if Round < 3 then
			Edwards25519.DoubleInPlace(OutPoint, true)
		end
		for Comb = 0, 7 do
			local Pos = Round + Comb * 4
			local SignBit = bit32.band(bit32.rshift(M7, Pos), 1)
			local Idx = bit32.bxor(
				bit32.band(bit32.rshift(M0, Pos), 1)
					+ bit32.lshift(bit32.band(bit32.rshift(M1, Pos), 1), 1)
					+ bit32.lshift(bit32.band(bit32.rshift(M2, Pos), 1), 2)
					+ bit32.lshift(bit32.band(bit32.rshift(M3, Pos), 1), 3)
					+ bit32.lshift(bit32.band(bit32.rshift(M4, Pos), 1), 4)
					+ bit32.lshift(bit32.band(bit32.rshift(M5, Pos), 1), 5)
					+ bit32.lshift(bit32.band(bit32.rshift(M6, Pos), 1), 6),
				(1 - SignBit) * 127
			)
			local Off = (Comb * COMB_TABLE_SIZE + Idx) * AFFINE_NIELS_SIZE
			local Swap = (1 - SignBit) * 104
			local NeedT = Round > 0 or Comb < 7 or Public
			AddInPlace(OutPoint, CombTable, Off + Swap, Off + 104 - Swap, Off + 208, -1, 2 * SignBit - 1, NeedT)
		end
	end
end

function Edwards25519.WindowedNAFTable(BasePoint: buffer, WindowWidth: number, Storage: buffer?): buffer
	local MaxOddMultiples = bit32.lshift(1, WindowWidth - 1)
	local TableData = Storage or buffer.create(MaxOddMultiples * POINT_SIZE)

	buffer.copy(NAF_WORK, 0, BasePoint, 0, POINT_SIZE)
	Edwards25519.DoubleInPlace(NAF_WORK, true)
	Edwards25519.NielsInto(NAF_WORK, NAF_STEP, 0)

	buffer.copy(NAF_WORK, 0, BasePoint, 0, POINT_SIZE)
	Edwards25519.NielsInto(NAF_WORK, TableData, 0)

	for OddMultiple = 3, MaxOddMultiples, 2 do
		AddInPlace(NAF_WORK, NAF_STEP, 0, 104, 312, 208, 1, true)
		Edwards25519.NielsInto(NAF_WORK, TableData, (OddMultiple - 1) * POINT_SIZE)
	end

	return TableData
end

function Edwards25519.WindowedNAFAffineTable(BasePoint: buffer, WindowWidth: number, Storage: buffer?): buffer
	local OddCount = bit32.lshift(1, WindowWidth - 2)
	local Points = buffer.create(OddCount * POINT_SIZE)

	buffer.copy(NAF_WORK, 0, BasePoint, 0, POINT_SIZE)
	Edwards25519.DoubleInPlace(NAF_WORK, true)
	Edwards25519.NielsInto(NAF_WORK, NAF_STEP, 0)

	buffer.copy(NAF_WORK, 0, BasePoint, 0, POINT_SIZE)
	buffer.copy(Points, 0, NAF_WORK, 0, POINT_SIZE)
	for Slot = 1, OddCount - 1 do
		AddInPlace(NAF_WORK, NAF_STEP, 0, 104, 312, 208, 1, true)
		buffer.copy(Points, Slot * POINT_SIZE, NAF_WORK, 0, POINT_SIZE)
	end

	local TableData = Storage or buffer.create(OddCount * AFFINE_NIELS_SIZE)
	BatchAffineNiels(Points, OddCount, TableData)
	return TableData
end

@native
local function PackedNaf(Packed: buffer, Base: number, WindowWidth: number, BitCount: number, Digits: buffer): number
	buffer.fill(Digits, 0, 0)
	local Mask = bit32.lshift(1, WindowWidth) - 1
	local WindowVal = bit32.lshift(1, WindowWidth)
	local Carry = 0
	local Position = 0
	local Top = 0

	while Position < BitCount do
		local Window = bit32.rshift(buffer.readu32(Packed, Base + bit32.rshift(Position, 3)), bit32.band(Position, 7))
		if bit32.band(Window, 1) == Carry then
			Position += 1
		else
			local Word = bit32.band(Window, Mask) + Carry
			Carry = bit32.rshift(Word, WindowWidth - 1)
			buffer.writei8(Digits, Position, Word - Carry * WindowVal)
			Top = Position + 1
			Position += WindowWidth
		end
	end

	if Carry ~= 0 then
		buffer.writei8(Digits, Position, 1)
		Top = Position + 1
	end

	return Top
end

@native
function Edwards25519.MulVerifyWithTables(
	TableR: buffer,
	WidthR: number,
	BaseR: number,
	TableA: buffer,
	WidthA: number,
	BaseA: number,
	AffineA: boolean,
	PackedRA: buffer,
	NegateA: boolean,
	PackedB: buffer,
	OutPoint: buffer
): ()
	local BaseTable = GetVerifyBaseTable()
	local DigitsR = JOINT_DIGITS_P
	local DigitsA = JOINT_DIGITS_Q
	local DigitsB0 = JOINT_DIGITS_B0
	local DigitsB1 = JOINT_DIGITS_B1
	local Top = math.max(
		PackedNaf(PackedRA, BaseR, WidthR, 128, DigitsR),
		PackedNaf(PackedRA, BaseA, WidthA, 128, DigitsA),
		PackedNaf(PackedB, 0, 8, 128, DigitsB0),
		PackedNaf(PackedB, 20, 8, 128, DigitsB1)
	)
	local SignA = if NegateA then -1 else 1

	buffer.copy(OutPoint, 0, IDENTITY_O, 0, POINT_SIZE)

	for Position = Top - 1, 0, -1 do
		local DigitR = buffer.readi8(DigitsR, Position)
		local DigitA = buffer.readi8(DigitsA, Position) * SignA
		local DigitB0 = buffer.readi8(DigitsB0, Position)
		local DigitB1 = buffer.readi8(DigitsB1, Position)

		if Position < Top - 1 then
			Edwards25519.DoubleInPlace(OutPoint, DigitR ~= 0 or DigitA ~= 0 or DigitB0 ~= 0 or DigitB1 ~= 0)
		end

		if DigitR ~= 0 then
			local NeedT = DigitA ~= 0 or DigitB0 ~= 0 or DigitB1 ~= 0
			if DigitR > 0 then
				local Off = (DigitR - 1) * POINT_SIZE
				AddInPlace(OutPoint, TableR, Off, Off + 104, Off + 312, Off + 208, 1, NeedT)
			else
				local Off = (-DigitR - 1) * POINT_SIZE
				AddInPlace(OutPoint, TableR, Off + 104, Off, Off + 312, Off + 208, -1, NeedT)
			end
		end

		if DigitA ~= 0 then
			local NeedT = DigitB0 ~= 0 or DigitB1 ~= 0
			if AffineA then
				if DigitA > 0 then
					local Off = bit32.rshift(DigitA, 1) * AFFINE_NIELS_SIZE
					AddInPlace(OutPoint, TableA, Off, Off + 104, Off + 208, -1, 1, NeedT)
				else
					local Off = bit32.rshift(-DigitA, 1) * AFFINE_NIELS_SIZE
					AddInPlace(OutPoint, TableA, Off + 104, Off, Off + 208, -1, -1, NeedT)
				end
			else
				if DigitA > 0 then
					local Off = (DigitA - 1) * POINT_SIZE
					AddInPlace(OutPoint, TableA, Off, Off + 104, Off + 312, Off + 208, 1, NeedT)
				else
					local Off = (-DigitA - 1) * POINT_SIZE
					AddInPlace(OutPoint, TableA, Off + 104, Off, Off + 312, Off + 208, -1, NeedT)
				end
			end
		end

		if DigitB0 ~= 0 then
			local NeedT = DigitB1 ~= 0
			if DigitB0 > 0 then
				local Off = bit32.rshift(DigitB0, 1) * AFFINE_NIELS_SIZE
				AddInPlace(OutPoint, BaseTable, Off + 104, Off, Off + 208, -1, -1, NeedT)
			else
				local Off = bit32.rshift(-DigitB0, 1) * AFFINE_NIELS_SIZE
				AddInPlace(OutPoint, BaseTable, Off, Off + 104, Off + 208, -1, 1, NeedT)
			end
		end

		if DigitB1 ~= 0 then
			if DigitB1 > 0 then
				local Off = (64 + bit32.rshift(DigitB1, 1)) * AFFINE_NIELS_SIZE
				AddInPlace(OutPoint, BaseTable, Off + 104, Off, Off + 208, -1, -1, false)
			else
				local Off = (64 + bit32.rshift(-DigitB1, 1)) * AFFINE_NIELS_SIZE
				AddInPlace(OutPoint, BaseTable, Off, Off + 104, Off + 208, -1, 1, false)
			end
		end
	end
end

function Edwards25519.ClearCaches(): ()
	buffer.fill(NAF_WORK, 0, 0)
	buffer.fill(NAF_STEP, 0, 0)
	buffer.fill(JOINT_DIGITS_P, 0, 0)
	buffer.fill(JOINT_DIGITS_Q, 0, 0)
	buffer.fill(JOINT_DIGITS_B0, 0, 0)
	buffer.fill(JOINT_DIGITS_B1, 0, 0)
	buffer.fill(SCRATCH_A, 0, 0)
	buffer.fill(SCRATCH_B, 0, 0)
	buffer.fill(SCRATCH_C, 0, 0)
	buffer.fill(SCRATCH_D, 0, 0)
	buffer.fill(SCRATCH_E, 0, 0)
	buffer.fill(DECODE_WORK, 0, 0)
end

return Edwards25519
