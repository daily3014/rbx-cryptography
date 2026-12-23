--[=[
	Cryptography library: Edwards25519

	Extended twisted Edwards curve operations with split-carry 12-limb
	field arithmetic, lazy 8-comb basepoint table, compact 36 KB 6x4
	signed combs for cached verification and X25519 peers, and joint
	windowed NAF scalar multiplication.

	Example usage:
		Edwards25519.MulGBytesEncodeInto(Scalar32, Encoded32)
--]=]

--!strict
--!optimize 2

local FieldPrime = require("./FieldPrime")

local COORD_SIZE = 96
local POINT_SIZE = 384
local AFFINE_NIELS_SIZE = 288
local COMB_TABLE_SIZE = 128
local COMB6X4_HALF_ENTRIES = 32
local COMB6X4_TOTAL_ENTRIES = 128
local TWO_POW_32 = 4294967296
local INV_2_32 = 2 ^ -32
local C19 = 19 / 2 ^ 255
local C38 = 38 / 2 ^ 255
local M00, M01, M02, M03 = 3 * 2 ^ 73, 3 * 2 ^ 94, 3 * 2 ^ 115, 3 * 2 ^ 136
local M04, M05, M06, M07 = 3 * 2 ^ 158, 3 * 2 ^ 179, 3 * 2 ^ 200, 3 * 2 ^ 221
local M08, M09, M10, M11 = 3 * 2 ^ 243, 3 * 2 ^ 264, 3 * 2 ^ 285, 3 * 2 ^ 306

-- stylua: ignore start
local CURVE_D: buffer = buffer.fromstring("\000\000\000\000\182\120\057\065\000\000\000\000\102\175\129\194\000\000\000\000\212\122\221\067\000\000\000\000\176\138\253\068\000\000\000\000\010\106\130\070\000\000\000\000\000\002\092\071\000\000\000\000\160\093\024\201\000\000\000\000\224\093\094\074\000\000\000\000\048\206\220\203\000\000\000\000\232\252\047\077\000\000\000\000\108\197\109\078\000\000\000\000\074\254\198\207")
local CURVE_K: buffer = buffer.fromstring("\000\000\000\000\078\029\042\193\000\000\000\000\054\161\140\066\000\000\000\000\104\041\180\195\000\000\000\000\184\138\013\069\000\000\000\000\236\043\139\198\000\000\000\000\000\003\108\071\000\000\000\000\160\093\040\201\000\000\000\000\224\093\110\074\000\000\000\000\128\142\185\075\000\000\000\000\000\200\136\204\000\000\000\000\110\197\125\078\000\000\000\000\108\003\194\079")
local BASEPOINT_G: buffer = buffer.fromstring("\000\000\000\000\230\042\058\193\000\000\000\000\134\251\132\194\000\000\000\000\232\084\203\195\000\000\000\000\204\158\022\069\000\000\000\000\092\237\099\198\000\000\000\000\050\075\218\071\000\000\000\000\072\071\034\201\000\000\000\000\034\224\124\202\000\000\000\000\142\173\207\203\000\000\000\000\254\167\044\077\000\000\000\000\042\195\114\206\000\000\000\000\156\180\192\079\000\000\000\000\149\153\057\193\000\000\000\000\152\153\121\194\000\000\000\000\154\153\217\067\000\000\000\000\152\153\025\069\000\000\000\000\154\153\121\198\000\000\000\000\154\153\217\071\000\000\000\000\152\153\025\073\000\000\000\000\154\153\121\202\000\000\000\000\154\153\217\075\000\000\000\000\152\153\025\077\000\000\000\000\154\153\121\206\000\000\000\000\152\153\185\207\000\000\000\000\000\000\240\063\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\148\068\032\193\000\000\000\000\046\157\133\066\000\000\000\000\162\119\219\067\000\000\000\000\022\090\045\197\000\000\000\000\040\226\095\198\000\000\000\000\080\120\192\071\000\000\000\000\250\198\039\073\000\000\000\000\182\025\119\202\000\000\000\000\148\186\217\075\000\000\000\000\202\236\038\077\000\000\000\000\016\005\110\206\000\000\000\000\160\120\184\207")

local CURVE_4D: buffer = buffer.fromstring("\000\000\000\000\059\029\058\193\000\000\000\000\080\246\106\194\000\000\000\000\100\041\196\195\000\000\000\000\184\138\029\069\000\000\000\000\080\080\115\070\000\000\000\000\128\002\124\071\000\000\000\000\128\137\030\073\000\000\000\000\222\093\126\074\000\000\000\000\128\142\201\075\000\000\000\000\000\200\152\204\000\000\000\000\144\212\081\206\000\000\000\000\038\249\203\207")
-- stylua: ignore end

local ONE: buffer = buffer.create(COORD_SIZE)
buffer.writef64(ONE, 0, 1)
local INV2: buffer = buffer.create(COORD_SIZE)
buffer.writef64(INV2, 0, 10)
buffer.writef64(INV2, 88, -2 ^ 254)

local ACC_X: buffer = buffer.create(COORD_SIZE)
local ACC_Y: buffer = buffer.create(COORD_SIZE)
local ACC_Z: buffer = buffer.create(COORD_SIZE)
local ACC_T: buffer = buffer.create(COORD_SIZE)
local TMP_A: buffer = buffer.create(COORD_SIZE)
local TMP_B: buffer = buffer.create(COORD_SIZE)
local TMP_C: buffer = buffer.create(COORD_SIZE)
local TMP_D: buffer = buffer.create(COORD_SIZE)
local TMP_E: buffer = buffer.create(COORD_SIZE)
local TMP_F: buffer = buffer.create(COORD_SIZE)
local TMP_G: buffer = buffer.create(COORD_SIZE)

local NAF_STEP: buffer = buffer.create(POINT_SIZE)
local JOINT_DIGITS_P: buffer = buffer.create(136)
local JOINT_DIGITS_Q: buffer = buffer.create(136)
local JOINT_DIGITS_B0: buffer = buffer.create(136)
local JOINT_DIGITS_B1: buffer = buffer.create(136)
local COMB_DIGITS: buffer = buffer.create(44)

type MsmScratch = {
	Capacity: number,
	Buckets: buffer,
	BucketSet: buffer,
	Running: buffer,
	Outer: buffer,
	Step: buffer,
	Niels: buffer,
	Digits: buffer,
}

local MSM_BUCKET_COUNT = 16
local MSM_DIGITS_STRIDE = 52
local MSM_SCRATCH: MsmScratch? = nil

local AFFINE_BASEPOINT_TABLE: buffer? = nil
local VERIFY_BASE_TABLE: buffer? = nil

local Edwards25519 = {}

-- stylua: ignore start
@native
local function FieldMul(A: buffer, B: buffer, Out: buffer): ()
	local _ = buffer.readf64(Out, 88); local A11, A10, A09, A08, A07, A06 = buffer.readf64(A, 88), buffer.readf64(A, 80), buffer.readf64(A, 72), buffer.readf64(A, 64), buffer.readf64(A, 56), buffer.readf64(A, 48); local A05, A04, A03, A02, A01, A00 = buffer.readf64(A, 40), buffer.readf64(A, 32), buffer.readf64(A, 24), buffer.readf64(A, 16), buffer.readf64(A, 8), buffer.readf64(A, 0); local B11, B10, B09, B08, B07, B06 = buffer.readf64(B, 88), buffer.readf64(B, 80), buffer.readf64(B, 72), buffer.readf64(B, 64), buffer.readf64(B, 56), buffer.readf64(B, 48)
	local B05, B04, B03, B02, B01, B00 = buffer.readf64(B, 40), buffer.readf64(B, 32), buffer.readf64(B, 24), buffer.readf64(B, 16), buffer.readf64(B, 8), buffer.readf64(B, 0)
	local C00 = A01 * B11; C00 += A02 * B10; local C01 = A02 * B11; C00 += A03 * B09; C01 += A03 * B10; local C02 = A03 * B11; C00 += A04 * B08; C01 += A04 * B09; C02 += A04 * B10; local C03 = A04 * B11; C00 += A05 * B07; C01 += A05 * B08; C02 += A05 * B09; C03 += A05 * B10; C00 += A06 * B06; C01 += A06 * B07; C02 += A06 * B08; C03 += A06 * B09; C00 += A07 * B05; C01 += A07 * B06; C02 += A07 * B07; C03 += A07 * B08
	C00 += A08 * B04; C01 += A08 * B05; C02 += A08 * B06; C03 += A08 * B07; C00 += A09 * B03; C01 += A09 * B04; C02 += A09 * B05; C03 += A09 * B06; C00 += A10 * B02; C01 += A10 * B03; C02 += A10 * B04; C03 += A10 * B05; C00 += A11 * B01; C01 += A11 * B02; C02 += A11 * B03; C03 += A11 * B04; C00 = C00 * C19 + A00 * B00; C01 = C01 * C19 + A00 * B01; C02 = C02 * C19 + A00 * B02; C03 = C03 * C19 + A00 * B03; C01 += A01 * B00; C02 += A01 * B01; C03 += A01 * B02; C02 += A02 * B00; C03 += A02 * B01; C03 += A03 * B00
	local C04 = A05 * B11; C04 += A06 * B10; local C05 = A06 * B11; C04 += A07 * B09; C05 += A07 * B10; local C06 = A07 * B11; C04 += A08 * B08; C05 += A08 * B09; C06 += A08 * B10; local C07 = A08 * B11; C04 += A09 * B07; C05 += A09 * B08; C06 += A09 * B09; C07 += A09 * B10; C04 += A10 * B06; C05 += A10 * B07; C06 += A10 * B08; C07 += A10 * B09; C04 += A11 * B05; C05 += A11 * B06; C06 += A11 * B07; C07 += A11 * B08
	C04 = C04 * C19 + A00 * B04; C05 = C05 * C19 + A00 * B05; C06 = C06 * C19 + A00 * B06; C07 = C07 * C19 + A00 * B07; C04 += A01 * B03; C05 += A01 * B04; C06 += A01 * B05; C07 += A01 * B06; C04 += A02 * B02; C05 += A02 * B03; C06 += A02 * B04; C07 += A02 * B05; C04 += A03 * B01; C05 += A03 * B02; C06 += A03 * B03; C07 += A03 * B04; C04 += A04 * B00; C05 += A04 * B01; C06 += A04 * B02; C07 += A04 * B03; C05 += A05 * B00; C06 += A05 * B01; C07 += A05 * B02; C06 += A06 * B00; C07 += A06 * B01; C07 += A07 * B00
	local C08 = A09 * B11; C08 += A10 * B10; local C09 = A10 * B11; C08 += A11 * B09; C09 += A11 * B10; local C10 = A11 * B11; C08 = C08 * C19 + A00 * B08; C09 = C09 * C19 + A00 * B09; C10 = C10 * C19 + A00 * B10; local C11 = A00 * B11; C08 += A01 * B07; C09 += A01 * B08; C10 += A01 * B09; C11 += A01 * B10; C08 += A02 * B06; C09 += A02 * B07; C10 += A02 * B08; C11 += A02 * B09
	C08 += A03 * B05; C09 += A03 * B06; C10 += A03 * B07; C11 += A03 * B08; C08 += A04 * B04; C09 += A04 * B05; C10 += A04 * B06; C11 += A04 * B07; C08 += A05 * B03; C09 += A05 * B04; C10 += A05 * B05; C11 += A05 * B06; C08 += A06 * B02; C09 += A06 * B03; C10 += A06 * B04; C11 += A06 * B05; C08 += A07 * B01; C09 += A07 * B02; C10 += A07 * B03; C11 += A07 * B04; C08 += A08 * B00; C09 += A08 * B01; C10 += A08 * B02; C11 += A08 * B03; C09 += A09 * B00; C10 += A09 * B01; C11 += A09 * B02; C10 += A10 * B00; C11 += A10 * B01; C11 += A11 * B00
	local K: number; K = C00 + M00 - M00; C00 -= K; C01 += K; K = C06 + M06 - M06; C06 -= K; C07 += K; K = C01 + M01 - M01; C01 -= K; C02 += K; K = C07 + M07 - M07; C07 -= K; C08 += K; K = C02 + M02 - M02; C02 -= K; C03 += K; K = C08 + M08 - M08; C08 -= K; C09 += K; K = C03 + M03 - M03; C03 -= K; C04 += K; K = C09 + M09 - M09; C09 -= K; C10 += K; K = C04 + M04 - M04; C04 -= K; C05 += K; K = C10 + M10 - M10; C10 -= K; C11 += K; K = C05 + M05 - M05; C05 -= K; C06 += K; K = C11 + M11 - M11; C11 -= K; C00 += K * C19; K = C06 + M06 - M06; C06 -= K; C07 += K; K = C00 + M00 - M00; C00 -= K; C01 += K
	buffer.writef64(Out, 0, C00); buffer.writef64(Out, 8, C01); buffer.writef64(Out, 16, C02); buffer.writef64(Out, 24, C03); buffer.writef64(Out, 32, C04); buffer.writef64(Out, 40, C05); buffer.writef64(Out, 48, C06); buffer.writef64(Out, 56, C07); buffer.writef64(Out, 64, C08); buffer.writef64(Out, 72, C09); buffer.writef64(Out, 80, C10); buffer.writef64(Out, 88, C11)
end

@native
local function FieldMulAt(A: buffer, B: buffer, OB: number, Out: buffer): ()
	local _ = buffer.readf64(Out, 88); local A11, A10, A09, A08, A07, A06 = buffer.readf64(A, 88), buffer.readf64(A, 80), buffer.readf64(A, 72), buffer.readf64(A, 64), buffer.readf64(A, 56), buffer.readf64(A, 48); local A05, A04, A03, A02, A01, A00 = buffer.readf64(A, 40), buffer.readf64(A, 32), buffer.readf64(A, 24), buffer.readf64(A, 16), buffer.readf64(A, 8), buffer.readf64(A, 0); local B00, B01, B02, B03, B04, B05 = buffer.readf64(B, OB), buffer.readf64(B, OB + 8), buffer.readf64(B, OB + 16), buffer.readf64(B, OB + 24), buffer.readf64(B, OB + 32), buffer.readf64(B, OB + 40)
	local B06, B07, B08, B09, B10, B11 = buffer.readf64(B, OB + 48), buffer.readf64(B, OB + 56), buffer.readf64(B, OB + 64), buffer.readf64(B, OB + 72), buffer.readf64(B, OB + 80), buffer.readf64(B, OB + 88)
	local C00 = A01 * B11; C00 += A02 * B10; local C01 = A02 * B11; C00 += A03 * B09; C01 += A03 * B10; local C02 = A03 * B11; C00 += A04 * B08; C01 += A04 * B09; C02 += A04 * B10; local C03 = A04 * B11; C00 += A05 * B07; C01 += A05 * B08; C02 += A05 * B09; C03 += A05 * B10; C00 += A06 * B06; C01 += A06 * B07; C02 += A06 * B08; C03 += A06 * B09; C00 += A07 * B05; C01 += A07 * B06; C02 += A07 * B07; C03 += A07 * B08
	C00 += A08 * B04; C01 += A08 * B05; C02 += A08 * B06; C03 += A08 * B07; C00 += A09 * B03; C01 += A09 * B04; C02 += A09 * B05; C03 += A09 * B06; C00 += A10 * B02; C01 += A10 * B03; C02 += A10 * B04; C03 += A10 * B05; C00 += A11 * B01; C01 += A11 * B02; C02 += A11 * B03; C03 += A11 * B04; C00 = C00 * C19 + A00 * B00; C01 = C01 * C19 + A00 * B01; C02 = C02 * C19 + A00 * B02; C03 = C03 * C19 + A00 * B03; C01 += A01 * B00; C02 += A01 * B01; C03 += A01 * B02; C02 += A02 * B00; C03 += A02 * B01; C03 += A03 * B00
	local C04 = A05 * B11; C04 += A06 * B10; local C05 = A06 * B11; C04 += A07 * B09; C05 += A07 * B10; local C06 = A07 * B11; C04 += A08 * B08; C05 += A08 * B09; C06 += A08 * B10; local C07 = A08 * B11; C04 += A09 * B07; C05 += A09 * B08; C06 += A09 * B09; C07 += A09 * B10; C04 += A10 * B06; C05 += A10 * B07; C06 += A10 * B08; C07 += A10 * B09; C04 += A11 * B05; C05 += A11 * B06; C06 += A11 * B07; C07 += A11 * B08
	C04 = C04 * C19 + A00 * B04; C05 = C05 * C19 + A00 * B05; C06 = C06 * C19 + A00 * B06; C07 = C07 * C19 + A00 * B07; C04 += A01 * B03; C05 += A01 * B04; C06 += A01 * B05; C07 += A01 * B06; C04 += A02 * B02; C05 += A02 * B03; C06 += A02 * B04; C07 += A02 * B05; C04 += A03 * B01; C05 += A03 * B02; C06 += A03 * B03; C07 += A03 * B04; C04 += A04 * B00; C05 += A04 * B01; C06 += A04 * B02; C07 += A04 * B03; C05 += A05 * B00; C06 += A05 * B01; C07 += A05 * B02; C06 += A06 * B00; C07 += A06 * B01; C07 += A07 * B00
	local C08 = A09 * B11; C08 += A10 * B10; local C09 = A10 * B11; C08 += A11 * B09; C09 += A11 * B10; local C10 = A11 * B11; C08 = C08 * C19 + A00 * B08; C09 = C09 * C19 + A00 * B09; C10 = C10 * C19 + A00 * B10; local C11 = A00 * B11; C08 += A01 * B07; C09 += A01 * B08; C10 += A01 * B09; C11 += A01 * B10; C08 += A02 * B06; C09 += A02 * B07; C10 += A02 * B08; C11 += A02 * B09
	C08 += A03 * B05; C09 += A03 * B06; C10 += A03 * B07; C11 += A03 * B08; C08 += A04 * B04; C09 += A04 * B05; C10 += A04 * B06; C11 += A04 * B07; C08 += A05 * B03; C09 += A05 * B04; C10 += A05 * B05; C11 += A05 * B06; C08 += A06 * B02; C09 += A06 * B03; C10 += A06 * B04; C11 += A06 * B05; C08 += A07 * B01; C09 += A07 * B02; C10 += A07 * B03; C11 += A07 * B04; C08 += A08 * B00; C09 += A08 * B01; C10 += A08 * B02; C11 += A08 * B03; C09 += A09 * B00; C10 += A09 * B01; C11 += A09 * B02; C10 += A10 * B00; C11 += A10 * B01; C11 += A11 * B00
	local K: number; K = C00 + M00 - M00; C00 -= K; C01 += K; K = C06 + M06 - M06; C06 -= K; C07 += K; K = C01 + M01 - M01; C01 -= K; C02 += K; K = C07 + M07 - M07; C07 -= K; C08 += K; K = C02 + M02 - M02; C02 -= K; C03 += K; K = C08 + M08 - M08; C08 -= K; C09 += K; K = C03 + M03 - M03; C03 -= K; C04 += K; K = C09 + M09 - M09; C09 -= K; C10 += K; K = C04 + M04 - M04; C04 -= K; C05 += K; K = C10 + M10 - M10; C10 -= K; C11 += K; K = C05 + M05 - M05; C05 -= K; C06 += K; K = C11 + M11 - M11; C11 -= K; C00 += K * C19; K = C06 + M06 - M06; C06 -= K; C07 += K; K = C00 + M00 - M00; C00 -= K; C01 += K
	buffer.writef64(Out, 0, C00); buffer.writef64(Out, 8, C01); buffer.writef64(Out, 16, C02); buffer.writef64(Out, 24, C03); buffer.writef64(Out, 32, C04); buffer.writef64(Out, 40, C05); buffer.writef64(Out, 48, C06); buffer.writef64(Out, 56, C07); buffer.writef64(Out, 64, C08); buffer.writef64(Out, 72, C09); buffer.writef64(Out, 80, C10); buffer.writef64(Out, 88, C11)
end

@native
local function FieldSquare(A: buffer, Out: buffer): ()
	local _ = buffer.readf64(Out, 88); local A11, A10, A09, A08, A07, A06 = buffer.readf64(A, 88), buffer.readf64(A, 80), buffer.readf64(A, 72), buffer.readf64(A, 64), buffer.readf64(A, 56), buffer.readf64(A, 48); local A05, A04, A03, A02, A01, A00 = buffer.readf64(A, 40), buffer.readf64(A, 32), buffer.readf64(A, 24), buffer.readf64(A, 16), buffer.readf64(A, 8), buffer.readf64(A, 0); local S07, S08, S09, S10, S11 = A07 * C38, A08 * C38, A09 * C38, A10 * C38, A11 * C38; local D00 = A00 * 2
	local C00 = A00 * A00 + A06 * (A06 * C19); local C01 = A01 * D00; local C02 = A02 * D00 + A01 * A01 + A07 * (A07 * C19); local C03 = A03 * D00 + A02 * (A01 * 2); C00 += A01 * S11; C01 += A02 * S11; C02 += A03 * S11; C03 += A04 * S11; C00 += A02 * S10; C01 += A03 * S10; C02 += A04 * S10; C03 += A05 * S10; C00 += A03 * S09; C01 += A04 * S09; C02 += A05 * S09; C03 += A06 * S09; C00 += A04 * S08; C01 += A05 * S08; C02 += A06 * S08; C03 += A07 * S08; C00 += A05 * S07; C01 += A06 * S07
	local D01, D02, D03 = A01 * 2, A02 * 2, A03 * 2; local C04 = A04 * D00 + A02 * A02 + A08 * (A08 * C19) + A03 * D01; local C05 = A05 * D00 + A04 * D01 + A03 * D02; local C06 = A06 * D00 + A05 * D01 + A04 * D02 + A03 * A03 + A09 * (A09 * C19); local C07 = A07 * D00 + A06 * D01 + A05 * D02 + A04 * D03; C04 += A05 * S11; C05 += A06 * S11; C06 += A07 * S11; C07 += A08 * S11; C04 += A06 * S10; C05 += A07 * S10; C06 += A08 * S10; C07 += A09 * S10; C04 += A07 * S09; C05 += A08 * S09
	local D04, D05 = A04 * 2, A05 * 2; local C08 = A08 * D00 + A07 * D01 + A06 * D02 + A05 * D03 + A04 * A04 + A10 * (A10 * C19) + A09 * S11; local C09 = A09 * D00 + A08 * D01 + A07 * D02 + A06 * D03 + A05 * D04 + A10 * S11; local C10 = A10 * D00 + A09 * D01 + A08 * D02 + A07 * D03 + A06 * D04 + A05 * A05 + A11 * (A11 * C19); local C11 = A11 * D00 + A10 * D01 + A09 * D02 + A08 * D03 + A07 * D04 + A06 * D05
	local K: number; K = C00 + M00 - M00; C00 -= K; C01 += K; K = C06 + M06 - M06; C06 -= K; C07 += K; K = C01 + M01 - M01; C01 -= K; C02 += K; K = C07 + M07 - M07; C07 -= K; C08 += K; K = C02 + M02 - M02; C02 -= K; C03 += K; K = C08 + M08 - M08; C08 -= K; C09 += K; K = C03 + M03 - M03; C03 -= K; C04 += K; K = C09 + M09 - M09; C09 -= K; C10 += K; K = C04 + M04 - M04; C04 -= K; C05 += K; K = C10 + M10 - M10; C10 -= K; C11 += K; K = C05 + M05 - M05; C05 -= K; C06 += K; K = C11 + M11 - M11; C11 -= K; C00 += K * C19; K = C06 + M06 - M06; C06 -= K; C07 += K; K = C00 + M00 - M00; C00 -= K; C01 += K
	buffer.writef64(Out, 0, C00); buffer.writef64(Out, 8, C01); buffer.writef64(Out, 16, C02); buffer.writef64(Out, 24, C03); buffer.writef64(Out, 32, C04); buffer.writef64(Out, 40, C05); buffer.writef64(Out, 48, C06); buffer.writef64(Out, 56, C07); buffer.writef64(Out, 64, C08); buffer.writef64(Out, 72, C09); buffer.writef64(Out, 80, C10); buffer.writef64(Out, 88, C11)
end
-- stylua: ignore end

@native
local function LoadAcc(Point: buffer, PointOff: number): ()
	local X, Y, Z, T = ACC_X, ACC_Y, ACC_Z, ACC_T
	for Off = 0, 88, 8 do
		buffer.writef64(X, Off, buffer.readf64(Point, PointOff + Off))
		buffer.writef64(Y, Off, buffer.readf64(Point, PointOff + 96 + Off))
		buffer.writef64(Z, Off, buffer.readf64(Point, PointOff + 192 + Off))
		buffer.writef64(T, Off, buffer.readf64(Point, PointOff + 288 + Off))
	end
end

@native
local function StoreAcc(Point: buffer, PointOff: number, WithT: boolean): ()
	local X, Y, Z = ACC_X, ACC_Y, ACC_Z
	for Off = 0, 88, 8 do
		buffer.writef64(Point, PointOff + Off, buffer.readf64(X, Off))
		buffer.writef64(Point, PointOff + 96 + Off, buffer.readf64(Y, Off))
		buffer.writef64(Point, PointOff + 192 + Off, buffer.readf64(Z, Off))
	end
	if WithT then
		local T = ACC_T
		for Off = 0, 88, 8 do
			buffer.writef64(Point, PointOff + 288 + Off, buffer.readf64(T, Off))
		end
	end
end

@native
local function SetAccIdentity(): ()
	local X, Y, Z, T = ACC_X, ACC_Y, ACC_Z, ACC_T
	buffer.writef64(X, 0, 0)
	buffer.writef64(Y, 0, 1)
	buffer.writef64(Z, 0, 1)
	buffer.writef64(T, 0, 0)
	for Off = 8, 88, 8 do
		buffer.writef64(X, Off, 0)
		buffer.writef64(Y, Off, 0)
		buffer.writef64(Z, Off, 0)
		buffer.writef64(T, Off, 0)
	end
end

-- stylua: ignore start
@native
local function DoubleAcc(WithT: boolean): ()
	local X, Y, Z, T = ACC_X, ACC_Y, ACC_Z, ACC_T; local A, B, C = TMP_A, TMP_B, TMP_C; FieldSquare(X, A); FieldSquare(Y, B); FieldSquare(Z, C)
	buffer.writef64(X, 0, buffer.readf64(X, 0) + buffer.readf64(Y, 0)); buffer.writef64(X, 8, buffer.readf64(X, 8) + buffer.readf64(Y, 8)); buffer.writef64(X, 16, buffer.readf64(X, 16) + buffer.readf64(Y, 16)); buffer.writef64(X, 24, buffer.readf64(X, 24) + buffer.readf64(Y, 24)); buffer.writef64(X, 32, buffer.readf64(X, 32) + buffer.readf64(Y, 32)); buffer.writef64(X, 40, buffer.readf64(X, 40) + buffer.readf64(Y, 40)); buffer.writef64(X, 48, buffer.readf64(X, 48) + buffer.readf64(Y, 48)); buffer.writef64(X, 56, buffer.readf64(X, 56) + buffer.readf64(Y, 56))
	buffer.writef64(X, 64, buffer.readf64(X, 64) + buffer.readf64(Y, 64)); buffer.writef64(X, 72, buffer.readf64(X, 72) + buffer.readf64(Y, 72)); buffer.writef64(X, 80, buffer.readf64(X, 80) + buffer.readf64(Y, 80)); buffer.writef64(X, 88, buffer.readf64(X, 88) + buffer.readf64(Y, 88))
	FieldSquare(X, X)
	do local Av = buffer.readf64(A, 0); local Bv = buffer.readf64(B, 0); local G = Av + Bv; local F = Bv - Av; buffer.writef64(A, 0, G); buffer.writef64(B, 0, F); buffer.writef64(X, 0, buffer.readf64(X, 0) - G); buffer.writef64(C, 0, buffer.readf64(C, 0) * 2 - F) end; do local Av = buffer.readf64(A, 8); local Bv = buffer.readf64(B, 8); local G = Av + Bv; local F = Bv - Av; buffer.writef64(A, 8, G); buffer.writef64(B, 8, F); buffer.writef64(X, 8, buffer.readf64(X, 8) - G); buffer.writef64(C, 8, buffer.readf64(C, 8) * 2 - F) end; do local Av = buffer.readf64(A, 16); local Bv = buffer.readf64(B, 16); local G = Av + Bv; local F = Bv - Av; buffer.writef64(A, 16, G); buffer.writef64(B, 16, F); buffer.writef64(X, 16, buffer.readf64(X, 16) - G); buffer.writef64(C, 16, buffer.readf64(C, 16) * 2 - F) end; do local Av = buffer.readf64(A, 24); local Bv = buffer.readf64(B, 24); local G = Av + Bv; local F = Bv - Av; buffer.writef64(A, 24, G); buffer.writef64(B, 24, F); buffer.writef64(X, 24, buffer.readf64(X, 24) - G); buffer.writef64(C, 24, buffer.readf64(C, 24) * 2 - F) end
	do local Av = buffer.readf64(A, 32); local Bv = buffer.readf64(B, 32); local G = Av + Bv; local F = Bv - Av; buffer.writef64(A, 32, G); buffer.writef64(B, 32, F); buffer.writef64(X, 32, buffer.readf64(X, 32) - G); buffer.writef64(C, 32, buffer.readf64(C, 32) * 2 - F) end; do local Av = buffer.readf64(A, 40); local Bv = buffer.readf64(B, 40); local G = Av + Bv; local F = Bv - Av; buffer.writef64(A, 40, G); buffer.writef64(B, 40, F); buffer.writef64(X, 40, buffer.readf64(X, 40) - G); buffer.writef64(C, 40, buffer.readf64(C, 40) * 2 - F) end; do local Av = buffer.readf64(A, 48); local Bv = buffer.readf64(B, 48); local G = Av + Bv; local F = Bv - Av; buffer.writef64(A, 48, G); buffer.writef64(B, 48, F); buffer.writef64(X, 48, buffer.readf64(X, 48) - G); buffer.writef64(C, 48, buffer.readf64(C, 48) * 2 - F) end; do local Av = buffer.readf64(A, 56); local Bv = buffer.readf64(B, 56); local G = Av + Bv; local F = Bv - Av; buffer.writef64(A, 56, G); buffer.writef64(B, 56, F); buffer.writef64(X, 56, buffer.readf64(X, 56) - G); buffer.writef64(C, 56, buffer.readf64(C, 56) * 2 - F) end
	do local Av = buffer.readf64(A, 64); local Bv = buffer.readf64(B, 64); local G = Av + Bv; local F = Bv - Av; buffer.writef64(A, 64, G); buffer.writef64(B, 64, F); buffer.writef64(X, 64, buffer.readf64(X, 64) - G); buffer.writef64(C, 64, buffer.readf64(C, 64) * 2 - F) end; do local Av = buffer.readf64(A, 72); local Bv = buffer.readf64(B, 72); local G = Av + Bv; local F = Bv - Av; buffer.writef64(A, 72, G); buffer.writef64(B, 72, F); buffer.writef64(X, 72, buffer.readf64(X, 72) - G); buffer.writef64(C, 72, buffer.readf64(C, 72) * 2 - F) end; do local Av = buffer.readf64(A, 80); local Bv = buffer.readf64(B, 80); local G = Av + Bv; local F = Bv - Av; buffer.writef64(A, 80, G); buffer.writef64(B, 80, F); buffer.writef64(X, 80, buffer.readf64(X, 80) - G); buffer.writef64(C, 80, buffer.readf64(C, 80) * 2 - F) end; do local Av = buffer.readf64(A, 88); local Bv = buffer.readf64(B, 88); local G = Av + Bv; local F = Bv - Av; buffer.writef64(A, 88, G); buffer.writef64(B, 88, F); buffer.writef64(X, 88, buffer.readf64(X, 88) - G); buffer.writef64(C, 88, buffer.readf64(C, 88) * 2 - F) end
	if WithT then
		FieldMul(X, A, T)
	end
	FieldMul(X, C, X); FieldMul(B, A, Y); FieldMul(C, B, Z)
end

@native
local function AddAcc(Table: buffer, PlusOff: number, MinusOff: number, TOff: number, ZOff: number, Sign: number, WithT: boolean): ()
	local X, Y, Z, T = ACC_X, ACC_Y, ACC_Z, ACC_T; local A, B, C = TMP_A, TMP_B, TMP_C
	do local Xv = buffer.readf64(X, 0); local Yv = buffer.readf64(Y, 0); buffer.writef64(A, 0, Yv - Xv); buffer.writef64(B, 0, Yv + Xv) end; do local Xv = buffer.readf64(X, 8); local Yv = buffer.readf64(Y, 8); buffer.writef64(A, 8, Yv - Xv); buffer.writef64(B, 8, Yv + Xv) end; do local Xv = buffer.readf64(X, 16); local Yv = buffer.readf64(Y, 16); buffer.writef64(A, 16, Yv - Xv); buffer.writef64(B, 16, Yv + Xv) end; do local Xv = buffer.readf64(X, 24); local Yv = buffer.readf64(Y, 24); buffer.writef64(A, 24, Yv - Xv); buffer.writef64(B, 24, Yv + Xv) end
	do local Xv = buffer.readf64(X, 32); local Yv = buffer.readf64(Y, 32); buffer.writef64(A, 32, Yv - Xv); buffer.writef64(B, 32, Yv + Xv) end; do local Xv = buffer.readf64(X, 40); local Yv = buffer.readf64(Y, 40); buffer.writef64(A, 40, Yv - Xv); buffer.writef64(B, 40, Yv + Xv) end; do local Xv = buffer.readf64(X, 48); local Yv = buffer.readf64(Y, 48); buffer.writef64(A, 48, Yv - Xv); buffer.writef64(B, 48, Yv + Xv) end; do local Xv = buffer.readf64(X, 56); local Yv = buffer.readf64(Y, 56); buffer.writef64(A, 56, Yv - Xv); buffer.writef64(B, 56, Yv + Xv) end
	do local Xv = buffer.readf64(X, 64); local Yv = buffer.readf64(Y, 64); buffer.writef64(A, 64, Yv - Xv); buffer.writef64(B, 64, Yv + Xv) end; do local Xv = buffer.readf64(X, 72); local Yv = buffer.readf64(Y, 72); buffer.writef64(A, 72, Yv - Xv); buffer.writef64(B, 72, Yv + Xv) end; do local Xv = buffer.readf64(X, 80); local Yv = buffer.readf64(Y, 80); buffer.writef64(A, 80, Yv - Xv); buffer.writef64(B, 80, Yv + Xv) end; do local Xv = buffer.readf64(X, 88); local Yv = buffer.readf64(Y, 88); buffer.writef64(A, 88, Yv - Xv); buffer.writef64(B, 88, Yv + Xv) end
	FieldMulAt(A, Table, MinusOff, A); FieldMulAt(B, Table, PlusOff, B); FieldMulAt(T, Table, TOff, C)
	if ZOff >= 0 then
		FieldMulAt(Z, Table, ZOff, Z)
	end
	do local Av = buffer.readf64(A, 0); local Bv = buffer.readf64(B, 0); local Cv = buffer.readf64(C, 0) * Sign; local Dv = buffer.readf64(Z, 0); buffer.writef64(A, 0, Bv - Av); buffer.writef64(B, 0, Bv + Av); buffer.writef64(C, 0, Dv - Cv); buffer.writef64(Z, 0, Dv + Cv) end; do local Av = buffer.readf64(A, 8); local Bv = buffer.readf64(B, 8); local Cv = buffer.readf64(C, 8) * Sign; local Dv = buffer.readf64(Z, 8); buffer.writef64(A, 8, Bv - Av); buffer.writef64(B, 8, Bv + Av); buffer.writef64(C, 8, Dv - Cv); buffer.writef64(Z, 8, Dv + Cv) end; do local Av = buffer.readf64(A, 16); local Bv = buffer.readf64(B, 16); local Cv = buffer.readf64(C, 16) * Sign; local Dv = buffer.readf64(Z, 16); buffer.writef64(A, 16, Bv - Av); buffer.writef64(B, 16, Bv + Av); buffer.writef64(C, 16, Dv - Cv); buffer.writef64(Z, 16, Dv + Cv) end; do local Av = buffer.readf64(A, 24); local Bv = buffer.readf64(B, 24); local Cv = buffer.readf64(C, 24) * Sign; local Dv = buffer.readf64(Z, 24); buffer.writef64(A, 24, Bv - Av); buffer.writef64(B, 24, Bv + Av); buffer.writef64(C, 24, Dv - Cv); buffer.writef64(Z, 24, Dv + Cv) end
	do local Av = buffer.readf64(A, 32); local Bv = buffer.readf64(B, 32); local Cv = buffer.readf64(C, 32) * Sign; local Dv = buffer.readf64(Z, 32); buffer.writef64(A, 32, Bv - Av); buffer.writef64(B, 32, Bv + Av); buffer.writef64(C, 32, Dv - Cv); buffer.writef64(Z, 32, Dv + Cv) end; do local Av = buffer.readf64(A, 40); local Bv = buffer.readf64(B, 40); local Cv = buffer.readf64(C, 40) * Sign; local Dv = buffer.readf64(Z, 40); buffer.writef64(A, 40, Bv - Av); buffer.writef64(B, 40, Bv + Av); buffer.writef64(C, 40, Dv - Cv); buffer.writef64(Z, 40, Dv + Cv) end; do local Av = buffer.readf64(A, 48); local Bv = buffer.readf64(B, 48); local Cv = buffer.readf64(C, 48) * Sign; local Dv = buffer.readf64(Z, 48); buffer.writef64(A, 48, Bv - Av); buffer.writef64(B, 48, Bv + Av); buffer.writef64(C, 48, Dv - Cv); buffer.writef64(Z, 48, Dv + Cv) end; do local Av = buffer.readf64(A, 56); local Bv = buffer.readf64(B, 56); local Cv = buffer.readf64(C, 56) * Sign; local Dv = buffer.readf64(Z, 56); buffer.writef64(A, 56, Bv - Av); buffer.writef64(B, 56, Bv + Av); buffer.writef64(C, 56, Dv - Cv); buffer.writef64(Z, 56, Dv + Cv) end
	do local Av = buffer.readf64(A, 64); local Bv = buffer.readf64(B, 64); local Cv = buffer.readf64(C, 64) * Sign; local Dv = buffer.readf64(Z, 64); buffer.writef64(A, 64, Bv - Av); buffer.writef64(B, 64, Bv + Av); buffer.writef64(C, 64, Dv - Cv); buffer.writef64(Z, 64, Dv + Cv) end; do local Av = buffer.readf64(A, 72); local Bv = buffer.readf64(B, 72); local Cv = buffer.readf64(C, 72) * Sign; local Dv = buffer.readf64(Z, 72); buffer.writef64(A, 72, Bv - Av); buffer.writef64(B, 72, Bv + Av); buffer.writef64(C, 72, Dv - Cv); buffer.writef64(Z, 72, Dv + Cv) end; do local Av = buffer.readf64(A, 80); local Bv = buffer.readf64(B, 80); local Cv = buffer.readf64(C, 80) * Sign; local Dv = buffer.readf64(Z, 80); buffer.writef64(A, 80, Bv - Av); buffer.writef64(B, 80, Bv + Av); buffer.writef64(C, 80, Dv - Cv); buffer.writef64(Z, 80, Dv + Cv) end; do local Av = buffer.readf64(A, 88); local Bv = buffer.readf64(B, 88); local Cv = buffer.readf64(C, 88) * Sign; local Dv = buffer.readf64(Z, 88); buffer.writef64(A, 88, Bv - Av); buffer.writef64(B, 88, Bv + Av); buffer.writef64(C, 88, Dv - Cv); buffer.writef64(Z, 88, Dv + Cv) end
	FieldMul(A, C, X); FieldMul(Z, B, Y); FieldMul(C, Z, Z)
	if WithT then
		FieldMul(A, B, T)
	end
end

@native
local function AddAccAffine(Table: buffer, PlusOff: number, MinusOff: number, TOff: number, Sign: number, WithT: boolean): ()
	local X, Y, Z, T = ACC_X, ACC_Y, ACC_Z, ACC_T; local A, B, C = TMP_A, TMP_B, TMP_C
	do local Xv = buffer.readf64(X, 0); local Yv = buffer.readf64(Y, 0); buffer.writef64(A, 0, Yv - Xv); buffer.writef64(B, 0, Yv + Xv) end; do local Xv = buffer.readf64(X, 8); local Yv = buffer.readf64(Y, 8); buffer.writef64(A, 8, Yv - Xv); buffer.writef64(B, 8, Yv + Xv) end; do local Xv = buffer.readf64(X, 16); local Yv = buffer.readf64(Y, 16); buffer.writef64(A, 16, Yv - Xv); buffer.writef64(B, 16, Yv + Xv) end; do local Xv = buffer.readf64(X, 24); local Yv = buffer.readf64(Y, 24); buffer.writef64(A, 24, Yv - Xv); buffer.writef64(B, 24, Yv + Xv) end
	do local Xv = buffer.readf64(X, 32); local Yv = buffer.readf64(Y, 32); buffer.writef64(A, 32, Yv - Xv); buffer.writef64(B, 32, Yv + Xv) end; do local Xv = buffer.readf64(X, 40); local Yv = buffer.readf64(Y, 40); buffer.writef64(A, 40, Yv - Xv); buffer.writef64(B, 40, Yv + Xv) end; do local Xv = buffer.readf64(X, 48); local Yv = buffer.readf64(Y, 48); buffer.writef64(A, 48, Yv - Xv); buffer.writef64(B, 48, Yv + Xv) end; do local Xv = buffer.readf64(X, 56); local Yv = buffer.readf64(Y, 56); buffer.writef64(A, 56, Yv - Xv); buffer.writef64(B, 56, Yv + Xv) end
	do local Xv = buffer.readf64(X, 64); local Yv = buffer.readf64(Y, 64); buffer.writef64(A, 64, Yv - Xv); buffer.writef64(B, 64, Yv + Xv) end; do local Xv = buffer.readf64(X, 72); local Yv = buffer.readf64(Y, 72); buffer.writef64(A, 72, Yv - Xv); buffer.writef64(B, 72, Yv + Xv) end; do local Xv = buffer.readf64(X, 80); local Yv = buffer.readf64(Y, 80); buffer.writef64(A, 80, Yv - Xv); buffer.writef64(B, 80, Yv + Xv) end; do local Xv = buffer.readf64(X, 88); local Yv = buffer.readf64(Y, 88); buffer.writef64(A, 88, Yv - Xv); buffer.writef64(B, 88, Yv + Xv) end
	FieldMulAt(A, Table, MinusOff, A); FieldMulAt(B, Table, PlusOff, B); FieldMulAt(T, Table, TOff, C)
	do local Av = buffer.readf64(A, 0); local Bv = buffer.readf64(B, 0); local Cv = buffer.readf64(C, 0) * Sign; local Dv = buffer.readf64(Z, 0); buffer.writef64(A, 0, Bv - Av); buffer.writef64(B, 0, Bv + Av); buffer.writef64(C, 0, Dv - Cv); buffer.writef64(Z, 0, Dv + Cv) end; do local Av = buffer.readf64(A, 8); local Bv = buffer.readf64(B, 8); local Cv = buffer.readf64(C, 8) * Sign; local Dv = buffer.readf64(Z, 8); buffer.writef64(A, 8, Bv - Av); buffer.writef64(B, 8, Bv + Av); buffer.writef64(C, 8, Dv - Cv); buffer.writef64(Z, 8, Dv + Cv) end; do local Av = buffer.readf64(A, 16); local Bv = buffer.readf64(B, 16); local Cv = buffer.readf64(C, 16) * Sign; local Dv = buffer.readf64(Z, 16); buffer.writef64(A, 16, Bv - Av); buffer.writef64(B, 16, Bv + Av); buffer.writef64(C, 16, Dv - Cv); buffer.writef64(Z, 16, Dv + Cv) end; do local Av = buffer.readf64(A, 24); local Bv = buffer.readf64(B, 24); local Cv = buffer.readf64(C, 24) * Sign; local Dv = buffer.readf64(Z, 24); buffer.writef64(A, 24, Bv - Av); buffer.writef64(B, 24, Bv + Av); buffer.writef64(C, 24, Dv - Cv); buffer.writef64(Z, 24, Dv + Cv) end
	do local Av = buffer.readf64(A, 32); local Bv = buffer.readf64(B, 32); local Cv = buffer.readf64(C, 32) * Sign; local Dv = buffer.readf64(Z, 32); buffer.writef64(A, 32, Bv - Av); buffer.writef64(B, 32, Bv + Av); buffer.writef64(C, 32, Dv - Cv); buffer.writef64(Z, 32, Dv + Cv) end; do local Av = buffer.readf64(A, 40); local Bv = buffer.readf64(B, 40); local Cv = buffer.readf64(C, 40) * Sign; local Dv = buffer.readf64(Z, 40); buffer.writef64(A, 40, Bv - Av); buffer.writef64(B, 40, Bv + Av); buffer.writef64(C, 40, Dv - Cv); buffer.writef64(Z, 40, Dv + Cv) end; do local Av = buffer.readf64(A, 48); local Bv = buffer.readf64(B, 48); local Cv = buffer.readf64(C, 48) * Sign; local Dv = buffer.readf64(Z, 48); buffer.writef64(A, 48, Bv - Av); buffer.writef64(B, 48, Bv + Av); buffer.writef64(C, 48, Dv - Cv); buffer.writef64(Z, 48, Dv + Cv) end; do local Av = buffer.readf64(A, 56); local Bv = buffer.readf64(B, 56); local Cv = buffer.readf64(C, 56) * Sign; local Dv = buffer.readf64(Z, 56); buffer.writef64(A, 56, Bv - Av); buffer.writef64(B, 56, Bv + Av); buffer.writef64(C, 56, Dv - Cv); buffer.writef64(Z, 56, Dv + Cv) end
	do local Av = buffer.readf64(A, 64); local Bv = buffer.readf64(B, 64); local Cv = buffer.readf64(C, 64) * Sign; local Dv = buffer.readf64(Z, 64); buffer.writef64(A, 64, Bv - Av); buffer.writef64(B, 64, Bv + Av); buffer.writef64(C, 64, Dv - Cv); buffer.writef64(Z, 64, Dv + Cv) end; do local Av = buffer.readf64(A, 72); local Bv = buffer.readf64(B, 72); local Cv = buffer.readf64(C, 72) * Sign; local Dv = buffer.readf64(Z, 72); buffer.writef64(A, 72, Bv - Av); buffer.writef64(B, 72, Bv + Av); buffer.writef64(C, 72, Dv - Cv); buffer.writef64(Z, 72, Dv + Cv) end; do local Av = buffer.readf64(A, 80); local Bv = buffer.readf64(B, 80); local Cv = buffer.readf64(C, 80) * Sign; local Dv = buffer.readf64(Z, 80); buffer.writef64(A, 80, Bv - Av); buffer.writef64(B, 80, Bv + Av); buffer.writef64(C, 80, Dv - Cv); buffer.writef64(Z, 80, Dv + Cv) end; do local Av = buffer.readf64(A, 88); local Bv = buffer.readf64(B, 88); local Cv = buffer.readf64(C, 88) * Sign; local Dv = buffer.readf64(Z, 88); buffer.writef64(A, 88, Bv - Av); buffer.writef64(B, 88, Bv + Av); buffer.writef64(C, 88, Dv - Cv); buffer.writef64(Z, 88, Dv + Cv) end
	FieldMul(A, C, X); FieldMul(Z, B, Y); FieldMul(C, Z, Z)
	if WithT then
		FieldMul(A, B, T)
	end
end

@native
local function LoadAccFromAffineNiels(Table: buffer, PlusOff: number, MinusOff: number): ()
	local X, Y, Z, T = ACC_X, ACC_Y, ACC_Z, ACC_T
	for Off = 0, 88, 8 do
		local Pv = buffer.readf64(Table, PlusOff + Off)
		local Mv = buffer.readf64(Table, MinusOff + Off)
		buffer.writef64(X, Off, Pv - Mv)
		buffer.writef64(Y, Off, Pv + Mv)
		buffer.writef64(Z, Off, 0)
	end
	buffer.writef64(Z, 0, 1)
	FieldMul(X, Y, T)
end

@native
local function NielsFromAcc(Out: buffer, OutOffset: number): ()
	local X, Y, Z, T, S = ACC_X, ACC_Y, ACC_Z, ACC_T, TMP_E; FieldMul(T, CURVE_K, S)
	for Off = 0, 88, 8 do
		local Xv = buffer.readf64(X, Off); local Yv = buffer.readf64(Y, Off); buffer.writef64(Out, OutOffset + Off, Yv + Xv); buffer.writef64(Out, OutOffset + 96 + Off, Yv - Xv); buffer.writef64(Out, OutOffset + 192 + Off, buffer.readf64(Z, Off) * 2); buffer.writef64(Out, OutOffset + 288 + Off, buffer.readf64(S, Off))
	end
end

@native
local function NielsFromPoint(Point: buffer, PointOff: number, Out: buffer, OutOffset: number): ()
	local S = TMP_E; FieldMulAt(CURVE_K, Point, PointOff + 288, S)
	for Off = 0, 88, 8 do
		local Xv = buffer.readf64(Point, PointOff + Off); local Yv = buffer.readf64(Point, PointOff + 96 + Off); buffer.writef64(Out, OutOffset + Off, Yv + Xv); buffer.writef64(Out, OutOffset + 96 + Off, Yv - Xv); buffer.writef64(Out, OutOffset + 192 + Off, buffer.readf64(Point, PointOff + 192 + Off) * 2); buffer.writef64(Out, OutOffset + 288 + Off, buffer.readf64(S, Off))
	end
end
-- stylua: ignore end

@native
local function IsCanonicalY(Encoded: buffer): boolean
	if bit32.band(buffer.readu32(Encoded, 28), 0x7FFFFFFF) ~= 0x7FFFFFFF then
		return true
	end
	if buffer.readu32(Encoded, 0) < 0xFFFFFFED then
		return true
	end
	-- stylua: ignore
	return bit32.band(bit32.band(buffer.readu32(Encoded, 4), buffer.readu32(Encoded, 8), buffer.readu32(Encoded, 12)), bit32.band(buffer.readu32(Encoded, 16), buffer.readu32(Encoded, 20), buffer.readu32(Encoded, 24))) ~= 0xFFFFFFFF
end

Edwards25519.IsCanonicalY = IsCanonicalY

@native
function Edwards25519.DecodeInto(EncodedBuffer: buffer, OutPoint: buffer): boolean
	if not IsCanonicalY(EncodedBuffer) then
		return false
	end

	local SignBit = bit32.rshift(buffer.readu8(EncodedBuffer, 31), 7)
	local A, B, C, D, E = TMP_A, TMP_B, TMP_C, TMP_D, TMP_E
	FieldPrime.DecodeInto(EncodedBuffer, B)
	FieldSquare(B, C)
	for Off = 0, 88, 8 do
		buffer.writef64(D, Off, buffer.readf64(C, Off))
	end
	buffer.writef64(D, 0, buffer.readf64(D, 0) - 1)
	FieldMul(C, CURVE_D, E)
	buffer.writef64(E, 0, buffer.readf64(E, 0) + 1)

	if not FieldPrime.SqrtDiv(D, E, A) then
		return false
	end

	FieldPrime.Canonicalize(A, C)
	local XSignBit = bit32.band(bit32.bor(buffer.readf64(C, 0)), 1)
	if XSignBit ~= SignBit then
		local Sum = 0
		for Off = 0, 88, 8 do
			Sum += buffer.readf64(C, Off)
		end
		if Sum == 0 then
			return false
		end
		FieldPrime.Neg(A, A)
	end

	FieldMul(A, B, D)
	for Off = 0, 88, 8 do
		buffer.writef64(OutPoint, Off, buffer.readf64(A, Off))
		buffer.writef64(OutPoint, 96 + Off, buffer.readf64(B, Off))
		buffer.writef64(OutPoint, 192 + Off, 0)
		buffer.writef64(OutPoint, 288 + Off, buffer.readf64(D, Off))
	end
	buffer.writef64(OutPoint, 192, 1)
	return true
end

@native
local function BatchAffineNiels(Points: buffer, Count: number, TableData: buffer): ()
	local Prefix = buffer.create(Count * COORD_SIZE)
	local A, B, C, D, Inv = TMP_A, TMP_B, TMP_C, TMP_D, TMP_E

	for Off = 0, 88, 8 do
		local Z = buffer.readf64(Points, 192 + Off)
		buffer.writef64(Prefix, Off, Z)
		buffer.writef64(A, Off, Z)
	end
	for Index = 1, Count - 1 do
		FieldMulAt(A, Points, Index * POINT_SIZE + 192, A)
		local POff = Index * COORD_SIZE
		for Off = 0, 88, 8 do
			buffer.writef64(Prefix, POff + Off, buffer.readf64(A, Off))
		end
	end

	FieldPrime.Invert(A, Inv)
	FieldMul(Inv, INV2, Inv)

	for Index = Count - 1, 0, -1 do
		local PointOffset = Index * POINT_SIZE
		if Index > 0 then
			FieldMulAt(Inv, Prefix, (Index - 1) * COORD_SIZE, C)
			FieldMulAt(Inv, Points, PointOffset + 192, Inv)
		else
			for Off = 0, 88, 8 do
				buffer.writef64(C, Off, buffer.readf64(Inv, Off))
			end
		end

		FieldMulAt(C, Points, PointOffset, A)
		FieldMulAt(C, Points, PointOffset + 96, B)
		FieldMul(A, B, D)
		FieldMul(D, CURVE_4D, D)

		local Offset = Index * AFFINE_NIELS_SIZE
		for Off = 0, 88, 8 do
			local Xv = buffer.readf64(A, Off)
			local Yv = buffer.readf64(B, Off)
			buffer.writef64(TableData, Offset + Off, Yv + Xv)
			buffer.writef64(TableData, Offset + 96 + Off, Yv - Xv)
			buffer.writef64(TableData, Offset + 192 + Off, buffer.readf64(D, Off))
		end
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

	LoadAcc(BASEPOINT_G, 0)
	StoreAcc(Teeth, 0, true)
	for Tooth = 1, 7 do
		for _ = 1, 31 do
			DoubleAcc(false)
		end
		DoubleAcc(true)
		StoreAcc(Teeth, Tooth * POINT_SIZE, true)
	end

	for Comb = 0, 7 do
		local BaseSlot = Comb * COMB_TABLE_SIZE
		LoadAcc(Teeth, 7 * POINT_SIZE)
		for Tooth = 0, 6 do
			NielsFromPoint(Teeth, Tooth * POINT_SIZE, Step, 0)
			AddAcc(Step, 96, 0, 288, 192, -1, true)
		end
		StoreAcc(Points, BaseSlot * POINT_SIZE, true)

		for Tooth = 0, 6 do
			local Span = bit32.lshift(1, Tooth)
			local NeedT = Tooth < 6
			LoadAcc(Teeth, Tooth * POINT_SIZE)
			DoubleAcc(true)
			NielsFromAcc(Step, 0)
			for U = 0, Span - 1 do
				LoadAcc(Points, (BaseSlot + U) * POINT_SIZE)
				AddAcc(Step, 0, 96, 288, 192, 1, NeedT)
				StoreAcc(Points, (BaseSlot + U + Span) * POINT_SIZE, NeedT)
			end
		end

		if Comb < 7 then
			for Tooth = 0, 7 do
				LoadAcc(Teeth, Tooth * POINT_SIZE)
				DoubleAcc(false)
				DoubleAcc(false)
				DoubleAcc(false)
				DoubleAcc(true)
				StoreAcc(Teeth, Tooth * POINT_SIZE, true)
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
	local Step = buffer.create(POINT_SIZE)

	LoadAcc(BASEPOINT_G, 0)
	StoreAcc(Current, 0, true)
	for Half = 0, 1 do
		local BaseIdx = Half * 64
		LoadAcc(Current, 0)
		DoubleAcc(true)
		NielsFromAcc(Step, 0)

		LoadAcc(Current, 0)
		StoreAcc(Points, BaseIdx * POINT_SIZE, true)
		for Slot = 1, 63 do
			local NeedT = Slot < 63
			AddAcc(Step, 0, 96, 288, 192, 1, NeedT)
			StoreAcc(Points, (BaseIdx + Slot) * POINT_SIZE, false)
		end

		if Half == 0 then
			LoadAcc(Current, 0)
			for _ = 1, 127 do
				DoubleAcc(false)
			end
			DoubleAcc(true)
			StoreAcc(Current, 0, true)
		end
	end

	local TableData = buffer.create(128 * AFFINE_NIELS_SIZE)
	BatchAffineNiels(Points, 128, TableData)
	VERIFY_BASE_TABLE = TableData
	return TableData
end

-- stylua: ignore start
@native
local function MulGAccCore(Scalar32: buffer, CombTable: buffer): ()
	local W0 = buffer.readu32(Scalar32, 0); local W1 = buffer.readu32(Scalar32, 4); local W2 = buffer.readu32(Scalar32, 8); local W3 = buffer.readu32(Scalar32, 12); local W4 = buffer.readu32(Scalar32, 16); local W5 = buffer.readu32(Scalar32, 20); local W6 = buffer.readu32(Scalar32, 24); local W7 = buffer.readu32(Scalar32, 28)
	local K = (1 - bit32.band(W0, 1)) * (1 - 2 * bit32.rshift(W7, 31)); local S = W0 + K * 0x5CF5D3ED; local Cry = math.floor(S * INV_2_32); W0 = S - Cry * TWO_POW_32; S = W1 + K * 0x5812631A + Cry; Cry = math.floor(S * INV_2_32); W1 = S - Cry * TWO_POW_32; S = W2 + K * 0xA2F79CD6 + Cry; Cry = math.floor(S * INV_2_32); W2 = S - Cry * TWO_POW_32; S = W3 + K * 0x14DEF9DE + Cry; Cry = math.floor(S * INV_2_32); W3 = S - Cry * TWO_POW_32; S = W4 + Cry; Cry = math.floor(S * INV_2_32); W4 = S - Cry * TWO_POW_32; S = W5 + Cry; Cry = math.floor(S * INV_2_32); W5 = S - Cry * TWO_POW_32
	S = W6 + Cry; Cry = math.floor(S * INV_2_32); W6 = S - Cry * TWO_POW_32; W7 = W7 + K * 0x10000000 + Cry
	local M0 = bit32.bor(bit32.rshift(W0, 1), bit32.lshift(W1, 31)); local M1 = bit32.bor(bit32.rshift(W1, 1), bit32.lshift(W2, 31)); local M2 = bit32.bor(bit32.rshift(W2, 1), bit32.lshift(W3, 31)); local M3 = bit32.bor(bit32.rshift(W3, 1), bit32.lshift(W4, 31)); local M4 = bit32.bor(bit32.rshift(W4, 1), bit32.lshift(W5, 31)); local M5 = bit32.bor(bit32.rshift(W5, 1), bit32.lshift(W6, 31)); local M6 = bit32.bor(bit32.rshift(W6, 1), bit32.lshift(W7, 31)); local M7 = bit32.bor(bit32.rshift(W7, 1), 0x80000000)
	do
		local SignBit = bit32.band(bit32.rshift(M7, 3), 1); local Lo = bit32.bor(bit32.band(bit32.rshift(M0, 3), 1), bit32.lshift(bit32.band(bit32.rshift(M1, 3), 1), 1), bit32.lshift(bit32.band(bit32.rshift(M2, 3), 1), 2), bit32.lshift(bit32.band(bit32.rshift(M3, 3), 1), 3)); local Hi = bit32.bor(bit32.lshift(bit32.band(bit32.rshift(M4, 3), 1), 4), bit32.lshift(bit32.band(bit32.rshift(M5, 3), 1), 5), bit32.lshift(bit32.band(bit32.rshift(M6, 3), 1), 6)); local Idx = bit32.bxor(bit32.bor(Lo, Hi), bit32.band(bit32.bor(SignBit - 1), 127)); local Off = Idx * AFFINE_NIELS_SIZE; local Swap = (1 - SignBit) * 96
		LoadAccFromAffineNiels(CombTable, Off + Swap, Off + 96 - Swap)
		for Comb = 1, 7 do
			local Pos = 3 + Comb * 4; SignBit = bit32.band(bit32.rshift(M7, Pos), 1); Lo = bit32.bor(bit32.band(bit32.rshift(M0, Pos), 1), bit32.lshift(bit32.band(bit32.rshift(M1, Pos), 1), 1), bit32.lshift(bit32.band(bit32.rshift(M2, Pos), 1), 2), bit32.lshift(bit32.band(bit32.rshift(M3, Pos), 1), 3)); Hi = bit32.bor(bit32.lshift(bit32.band(bit32.rshift(M4, Pos), 1), 4), bit32.lshift(bit32.band(bit32.rshift(M5, Pos), 1), 5), bit32.lshift(bit32.band(bit32.rshift(M6, Pos), 1), 6)); Idx = bit32.bxor(bit32.bor(Lo, Hi), bit32.band(bit32.bor(SignBit - 1), 127)); Off = (Comb * COMB_TABLE_SIZE + Idx) * AFFINE_NIELS_SIZE; Swap = (1 - SignBit) * 96
			AddAccAffine(CombTable, Off + Swap, Off + 96 - Swap, Off + 192, 2 * SignBit - 1, Comb < 7)
		end
	end
	for Round = 2, 0, -1 do
		DoubleAcc(true)
		for Comb = 0, 7 do
			local Pos = Round + Comb * 4; local SignBit = bit32.band(bit32.rshift(M7, Pos), 1); local Lo = bit32.bor(bit32.band(bit32.rshift(M0, Pos), 1), bit32.lshift(bit32.band(bit32.rshift(M1, Pos), 1), 1), bit32.lshift(bit32.band(bit32.rshift(M2, Pos), 1), 2), bit32.lshift(bit32.band(bit32.rshift(M3, Pos), 1), 3)); local Hi = bit32.bor(bit32.lshift(bit32.band(bit32.rshift(M4, Pos), 1), 4), bit32.lshift(bit32.band(bit32.rshift(M5, Pos), 1), 5), bit32.lshift(bit32.band(bit32.rshift(M6, Pos), 1), 6)); local Idx = bit32.bxor(bit32.bor(Lo, Hi), bit32.band(bit32.bor(SignBit - 1), 127)); local Off = (Comb * COMB_TABLE_SIZE + Idx) * AFFINE_NIELS_SIZE; local Swap = (1 - SignBit) * 96
			AddAccAffine(CombTable, Off + Swap, Off + 96 - Swap, Off + 192, 2 * SignBit - 1, Comb < 7)
		end
	end
end
-- stylua: ignore end

@native
local function MulGBytesEncodeCore(Scalar32: buffer, CombTable: buffer, Out32: buffer): ()
	MulGAccCore(Scalar32, CombTable)
	local A, B, C = TMP_A, TMP_B, TMP_C
	FieldPrime.Invert(ACC_Z, C)
	FieldMul(ACC_X, C, A)
	FieldMul(ACC_Y, C, B)
	FieldPrime.EncodeInto(B, Out32)
	FieldPrime.Canonicalize(A, A)
	local XSignBit = bit32.band(bit32.bor(buffer.readf64(A, 0)), 1)
	buffer.writeu8(Out32, 31, bit32.bor(buffer.readu8(Out32, 31), bit32.lshift(XSignBit, 7)))
end

function Edwards25519.MulGBytesEncodeInto(Scalar32: buffer, Out32: buffer): ()
	MulGBytesEncodeCore(Scalar32, GetBaseTable(), Out32)
end

@native
local function MulGBytesMontgomeryCore(Scalar32: buffer, CombTable: buffer, Out32: buffer): ()
	MulGAccCore(Scalar32, CombTable)
	local Y, Z, Num, Den = ACC_Y, ACC_Z, TMP_A, TMP_B
	for Off = 0, 88, 8 do
		local Yv = buffer.readf64(Y, Off)
		local Zv = buffer.readf64(Z, Off)
		buffer.writef64(Num, Off, Zv + Yv)
		buffer.writef64(Den, Off, Zv - Yv)
	end
	FieldPrime.Invert(Den, Den)
	FieldMul(Num, Den, Num)
	FieldPrime.EncodeInto(Num, Out32)
end

function Edwards25519.MulGBytesMontgomeryInto(Scalar32: buffer, Out32: buffer): ()
	MulGBytesMontgomeryCore(Scalar32, GetBaseTable(), Out32)
end

function Edwards25519.WindowedNAFTable(BasePoint: buffer, WindowWidth: number, Storage: buffer?): buffer
	local OddCount = bit32.lshift(1, WindowWidth - 2)
	local TableData = Storage or buffer.create(OddCount * POINT_SIZE)
	local Step = NAF_STEP

	LoadAcc(BasePoint, 0)
	DoubleAcc(true)
	NielsFromAcc(Step, 0)

	LoadAcc(BasePoint, 0)
	NielsFromAcc(TableData, 0)

	for Slot = 1, OddCount - 1 do
		AddAcc(Step, 0, 96, 288, 192, 1, true)
		NielsFromAcc(TableData, Slot * POINT_SIZE)
	end

	return TableData
end

@native
local function PackedNaf(Packed: buffer, Base: number, WindowWidth: number, BitCount: number, Digits: buffer): number
	for Off = 0, 128, 8 do
		buffer.writef64(Digits, Off, 0)
	end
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

-- stylua: ignore
@native
local function MulVerifyCore(TableR: buffer, WidthR: number, BaseR: number, TableA: buffer, WidthA: number, BaseA: number, PackedRA: buffer, NegateA: boolean, PackedB: buffer, BaseTable: buffer): ()
	local DigitsR = JOINT_DIGITS_P
	local DigitsA = JOINT_DIGITS_Q
	local DigitsB0 = JOINT_DIGITS_B0
	local DigitsB1 = JOINT_DIGITS_B1
	-- stylua: ignore
	local Top = math.max(PackedNaf(PackedRA, BaseR, WidthR, 128, DigitsR), PackedNaf(PackedRA, BaseA, WidthA, 128, DigitsA), PackedNaf(PackedB, 0, 8, 128, DigitsB0), PackedNaf(PackedB, 20, 8, 128, DigitsB1))
	local SignA = if NegateA then -1 else 1

	SetAccIdentity()

	for Position = Top - 1, 0, -1 do
		local DigitR = buffer.readi8(DigitsR, Position)
		local DigitA = buffer.readi8(DigitsA, Position) * SignA
		local DigitB0 = buffer.readi8(DigitsB0, Position)
		local DigitB1 = buffer.readi8(DigitsB1, Position)

		if Position < Top - 1 then
			DoubleAcc(DigitR ~= 0 or DigitA ~= 0 or DigitB0 ~= 0 or DigitB1 ~= 0)
		end

		if DigitR ~= 0 then
			local NeedT = DigitA ~= 0 or DigitB0 ~= 0 or DigitB1 ~= 0
			local Off: number
			local Swap: number
			local Sgn: number
			if DigitR > 0 then
				Off = bit32.rshift(DigitR, 1) * POINT_SIZE
				Swap = 0
				Sgn = 1
			else
				Off = bit32.rshift(-DigitR, 1) * POINT_SIZE
				Swap = 96
				Sgn = -1
			end
			AddAcc(TableR, Off + Swap, Off + 96 - Swap, Off + 288, Off + 192, Sgn, NeedT)
		end

		if DigitA ~= 0 then
			local NeedT = DigitB0 ~= 0 or DigitB1 ~= 0
			local Off: number
			local Swap: number
			local Sgn: number
			if DigitA > 0 then
				Off = bit32.rshift(DigitA, 1) * POINT_SIZE
				Swap = 0
				Sgn = 1
			else
				Off = bit32.rshift(-DigitA, 1) * POINT_SIZE
				Swap = 96
				Sgn = -1
			end
			AddAcc(TableA, Off + Swap, Off + 96 - Swap, Off + 288, Off + 192, Sgn, NeedT)
		end

		if DigitB0 ~= 0 then
			local NeedT = DigitB1 ~= 0
			local Off: number
			local Swap: number
			local Sgn: number
			if DigitB0 > 0 then
				Off = bit32.rshift(DigitB0, 1) * AFFINE_NIELS_SIZE
				Swap = 96
				Sgn = -1
			else
				Off = bit32.rshift(-DigitB0, 1) * AFFINE_NIELS_SIZE
				Swap = 0
				Sgn = 1
			end
			AddAccAffine(BaseTable, Off + Swap, Off + 96 - Swap, Off + 192, Sgn, NeedT)
		end

		if DigitB1 ~= 0 then
			local Off: number
			local Swap: number
			local Sgn: number
			if DigitB1 > 0 then
				Off = (64 + bit32.rshift(DigitB1, 1)) * AFFINE_NIELS_SIZE
				Swap = 96
				Sgn = -1
			else
				Off = (64 + bit32.rshift(-DigitB1, 1)) * AFFINE_NIELS_SIZE
				Swap = 0
				Sgn = 1
			end
			AddAccAffine(BaseTable, Off + Swap, Off + 96 - Swap, Off + 192, Sgn, false)
		end
	end

	DoubleAcc(false)
	DoubleAcc(false)
	DoubleAcc(false)
end

-- stylua: ignore
function Edwards25519.VerifyCheckWithTables(TableR: buffer, WidthR: number, BaseR: number, TableA: buffer, WidthA: number, BaseA: number, PackedRA: buffer, NegateA: boolean, PackedB: buffer): boolean
	-- stylua: ignore
	MulVerifyCore(TableR, WidthR, BaseR, TableA, WidthA, BaseA, PackedRA, NegateA, PackedB, GetVerifyBaseTable())
	return FieldPrime.Eqz(ACC_X)
end

@native
function Edwards25519.Comb6x4Table(BasePoint: buffer, Storage: buffer?): buffer
	local Points = buffer.create(COMB6X4_TOTAL_ENTRIES * POINT_SIZE)
	local Teeth = buffer.create(6 * POINT_SIZE)
	local Step = NAF_STEP

	LoadAcc(BasePoint, 0)
	StoreAcc(Teeth, 0, true)
	for Tooth = 1, 5 do
		for _ = 1, 43 do
			DoubleAcc(false)
		end
		DoubleAcc(true)
		StoreAcc(Teeth, Tooth * POINT_SIZE, true)
	end

	for Comb = 0, 3 do
		local BaseSlot = Comb * COMB6X4_HALF_ENTRIES
		LoadAcc(Teeth, 5 * POINT_SIZE)
		for Tooth = 0, 4 do
			NielsFromPoint(Teeth, Tooth * POINT_SIZE, Step, 0)
			AddAcc(Step, 96, 0, 288, 192, -1, true)
		end
		StoreAcc(Points, BaseSlot * POINT_SIZE, true)

		for Tooth = 0, 4 do
			local Span = bit32.lshift(1, Tooth)
			local NeedT = Tooth < 4
			LoadAcc(Teeth, Tooth * POINT_SIZE)
			DoubleAcc(true)
			NielsFromAcc(Step, 0)
			for U = 0, Span - 1 do
				LoadAcc(Points, (BaseSlot + U) * POINT_SIZE)
				AddAcc(Step, 0, 96, 288, 192, 1, NeedT)
				StoreAcc(Points, (BaseSlot + U + Span) * POINT_SIZE, NeedT)
			end
		end

		if Comb < 3 then
			for Tooth = 0, 5 do
				LoadAcc(Teeth, Tooth * POINT_SIZE)
				for _ = 1, 10 do
					DoubleAcc(false)
				end
				DoubleAcc(true)
				StoreAcc(Teeth, Tooth * POINT_SIZE, true)
			end
		end
	end

	local TableData = Storage or buffer.create(COMB6X4_TOTAL_ENTRIES * AFFINE_NIELS_SIZE)
	BatchAffineNiels(Points, COMB6X4_TOTAL_ENTRIES, TableData)
	return TableData
end

-- stylua: ignore start
@native
local function FillOddCombDigits6x4(Scalar32: buffer, OutDigits: buffer): ()
	local _ = buffer.readu8(OutDigits, 43)
	local W0 = buffer.readu32(Scalar32, 0); local W1 = buffer.readu32(Scalar32, 4); local W2 = buffer.readu32(Scalar32, 8); local W3 = buffer.readu32(Scalar32, 12); local W4 = buffer.readu32(Scalar32, 16); local W5 = buffer.readu32(Scalar32, 20); local W6 = buffer.readu32(Scalar32, 24); local W7 = buffer.readu32(Scalar32, 28)
	local K = (1 - bit32.band(W0, 1)) * (1 - 2 * bit32.rshift(W7, 31)); local S = W0 + K * 0x5CF5D3ED; local Cry = math.floor(S * INV_2_32); W0 = S - Cry * TWO_POW_32; S = W1 + K * 0x5812631A + Cry; Cry = math.floor(S * INV_2_32); W1 = S - Cry * TWO_POW_32; S = W2 + K * 0xA2F79CD6 + Cry; Cry = math.floor(S * INV_2_32); W2 = S - Cry * TWO_POW_32; S = W3 + K * 0x14DEF9DE + Cry; Cry = math.floor(S * INV_2_32); W3 = S - Cry * TWO_POW_32; S = W4 + Cry; Cry = math.floor(S * INV_2_32); W4 = S - Cry * TWO_POW_32; S = W5 + Cry; Cry = math.floor(S * INV_2_32); W5 = S - Cry * TWO_POW_32
	S = W6 + Cry; Cry = math.floor(S * INV_2_32); W6 = S - Cry * TWO_POW_32; W7 = W7 + K * 0x10000000 + Cry
	local M0 = bit32.bor(bit32.rshift(W0, 1), bit32.lshift(W1, 31)); local M1 = bit32.bor(bit32.rshift(W1, 1), bit32.lshift(W2, 31)); local M2 = bit32.bor(bit32.rshift(W2, 1), bit32.lshift(W3, 31)); local M3 = bit32.bor(bit32.rshift(W3, 1), bit32.lshift(W4, 31)); local M4 = bit32.bor(bit32.rshift(W4, 1), bit32.lshift(W5, 31)); local M5 = bit32.bor(bit32.rshift(W5, 1), bit32.lshift(W6, 31)); local M6 = bit32.bor(bit32.rshift(W6, 1), bit32.lshift(W7, 31)); local M7 = bit32.rshift(W7, 1)
	do
		local T0, T1, T2 = M0, bit32.rshift(M1, 12), bit32.bor(bit32.rshift(M2, 24), bit32.lshift(M3, 8)); local T3, T4, T5 = bit32.rshift(M4, 4), bit32.rshift(M5, 16), bit32.bor(bit32.rshift(M6, 28), bit32.lshift(M7, 4))
		for Round = 0, 40, 4 do
			local Sn = bit32.band(T5, 1); local R = bit32.bor(bit32.band(T0, 1), bit32.lshift(bit32.band(T1, 1), 1), bit32.lshift(bit32.band(T2, 1), 2), bit32.lshift(bit32.band(T3, 1), 3), bit32.lshift(bit32.band(T4, 1), 4)); buffer.writeu8(OutDigits, Round, bit32.bor(bit32.bxor(R, bit32.band(bit32.bor(Sn - 1), 31)), bit32.lshift(Sn, 5)))
			T0 = bit32.rshift(T0, 1); T1 = bit32.rshift(T1, 1); T2 = bit32.rshift(T2, 1); T3 = bit32.rshift(T3, 1); T4 = bit32.rshift(T4, 1); T5 = bit32.rshift(T5, 1)
		end
	end
	do
		local T0, T1, T2 = bit32.rshift(M0, 11), bit32.bor(bit32.rshift(M1, 23), bit32.lshift(M2, 9)), bit32.rshift(M3, 3); local T3, T4, T5 = bit32.rshift(M4, 15), bit32.bor(bit32.rshift(M5, 27), bit32.lshift(M6, 5)), bit32.rshift(M7, 7)
		for Round = 1, 41, 4 do
			local Sn = bit32.band(T5, 1); local R = bit32.bor(bit32.band(T0, 1), bit32.lshift(bit32.band(T1, 1), 1), bit32.lshift(bit32.band(T2, 1), 2), bit32.lshift(bit32.band(T3, 1), 3), bit32.lshift(bit32.band(T4, 1), 4)); buffer.writeu8(OutDigits, Round, bit32.bor(bit32.bxor(R, bit32.band(bit32.bor(Sn - 1), 31)), bit32.lshift(Sn, 5)))
			T0 = bit32.rshift(T0, 1); T1 = bit32.rshift(T1, 1); T2 = bit32.rshift(T2, 1); T3 = bit32.rshift(T3, 1); T4 = bit32.rshift(T4, 1); T5 = bit32.rshift(T5, 1)
		end
	end
	do
		local T0, T1, T2 = bit32.bor(bit32.rshift(M0, 22), bit32.lshift(M1, 10)), bit32.rshift(M2, 2), bit32.rshift(M3, 14); local T3, T4, T5 = bit32.bor(bit32.rshift(M4, 26), bit32.lshift(M5, 6)), bit32.rshift(M6, 6), bit32.rshift(M7, 18)
		for Round = 2, 42, 4 do
			local Sn = bit32.band(T5, 1); local R = bit32.bor(bit32.band(T0, 1), bit32.lshift(bit32.band(T1, 1), 1), bit32.lshift(bit32.band(T2, 1), 2), bit32.lshift(bit32.band(T3, 1), 3), bit32.lshift(bit32.band(T4, 1), 4)); buffer.writeu8(OutDigits, Round, bit32.bor(bit32.bxor(R, bit32.band(bit32.bor(Sn - 1), 31)), bit32.lshift(Sn, 5)))
			T0 = bit32.rshift(T0, 1); T1 = bit32.rshift(T1, 1); T2 = bit32.rshift(T2, 1); T3 = bit32.rshift(T3, 1); T4 = bit32.rshift(T4, 1); T5 = bit32.rshift(T5, 1)
		end
	end
	do
		local T0, T1, T2 = bit32.rshift(M1, 1), bit32.rshift(M2, 13), bit32.bor(bit32.rshift(M3, 25), bit32.lshift(M4, 7)); local T3, T4, T5 = bit32.rshift(M5, 5), bit32.rshift(M6, 17), bit32.bor(bit32.rshift(M7, 29), 0x400)
		for Round = 3, 43, 4 do
			local Sn = bit32.band(T5, 1); local R = bit32.bor(bit32.band(T0, 1), bit32.lshift(bit32.band(T1, 1), 1), bit32.lshift(bit32.band(T2, 1), 2), bit32.lshift(bit32.band(T3, 1), 3), bit32.lshift(bit32.band(T4, 1), 4)); buffer.writeu8(OutDigits, Round, bit32.bor(bit32.bxor(R, bit32.band(bit32.bor(Sn - 1), 31)), bit32.lshift(Sn, 5)))
			T0 = bit32.rshift(T0, 1); T1 = bit32.rshift(T1, 1); T2 = bit32.rshift(T2, 1); T3 = bit32.rshift(T3, 1); T4 = bit32.rshift(T4, 1); T5 = bit32.rshift(T5, 1)
		end
	end
end

@native
local function VerifyCheckWithCombCore(S32: buffer, SOff: number, K32: buffer, CombG: buffer, CombA: buffer): ()
	local W0 = buffer.readu32(S32, SOff); local W1 = buffer.readu32(S32, SOff + 4); local W2 = buffer.readu32(S32, SOff + 8); local W3 = buffer.readu32(S32, SOff + 12); local W4 = buffer.readu32(S32, SOff + 16); local W5 = buffer.readu32(S32, SOff + 20); local W6 = buffer.readu32(S32, SOff + 24); local W7 = buffer.readu32(S32, SOff + 28)
	local K = (1 - bit32.band(W0, 1)) * (1 - 2 * bit32.rshift(W7, 31)); local S = W0 + K * 0x5CF5D3ED; local Cry = math.floor(S * INV_2_32); W0 = S - Cry * TWO_POW_32; S = W1 + K * 0x5812631A + Cry; Cry = math.floor(S * INV_2_32); W1 = S - Cry * TWO_POW_32; S = W2 + K * 0xA2F79CD6 + Cry; Cry = math.floor(S * INV_2_32); W2 = S - Cry * TWO_POW_32; S = W3 + K * 0x14DEF9DE + Cry; Cry = math.floor(S * INV_2_32); W3 = S - Cry * TWO_POW_32; S = W4 + Cry; Cry = math.floor(S * INV_2_32); W4 = S - Cry * TWO_POW_32; S = W5 + Cry; Cry = math.floor(S * INV_2_32); W5 = S - Cry * TWO_POW_32
	S = W6 + Cry; Cry = math.floor(S * INV_2_32); W6 = S - Cry * TWO_POW_32; W7 = W7 + K * 0x10000000 + Cry
	local G0 = bit32.bor(bit32.rshift(W0, 1), bit32.lshift(W1, 31)); local G1 = bit32.bor(bit32.rshift(W1, 1), bit32.lshift(W2, 31)); local G2 = bit32.bor(bit32.rshift(W2, 1), bit32.lshift(W3, 31)); local G3 = bit32.bor(bit32.rshift(W3, 1), bit32.lshift(W4, 31)); local G4 = bit32.bor(bit32.rshift(W4, 1), bit32.lshift(W5, 31)); local G5 = bit32.bor(bit32.rshift(W5, 1), bit32.lshift(W6, 31)); local G6 = bit32.bor(bit32.rshift(W6, 1), bit32.lshift(W7, 31)); local G7 = bit32.bor(bit32.rshift(W7, 1), 0x80000000)

	local Digits = COMB_DIGITS
	FillOddCombDigits6x4(K32, Digits)

	do
		local Code0 = buffer.readu8(Digits, 40); local SignBit0 = 1 - bit32.rshift(Code0, 5); local Off0 = bit32.band(Code0, 31) * AFFINE_NIELS_SIZE; local Swap0 = (1 - SignBit0) * 96
		LoadAccFromAffineNiels(CombA, Off0 + Swap0, Off0 + 96 - Swap0)
		for Comb = 1, 3 do
			local Code = buffer.readu8(Digits, 40 + Comb); local SignBit = 1 - bit32.rshift(Code, 5); local Off = (Comb * COMB6X4_HALF_ENTRIES + bit32.band(Code, 31)) * AFFINE_NIELS_SIZE; local Swap = (1 - SignBit) * 96
			AddAccAffine(CombA, Off + Swap, Off + 96 - Swap, Off + 192, 2 * SignBit - 1, Comb < 3)
		end
	end
	for Round = 9, 4, -1 do
		DoubleAcc(true)
		local Base = Round * 4
		for Comb = 0, 3 do
			local Code = buffer.readu8(Digits, Base + Comb); local SignBit = 1 - bit32.rshift(Code, 5); local Off = (Comb * COMB6X4_HALF_ENTRIES + bit32.band(Code, 31)) * AFFINE_NIELS_SIZE; local Swap = (1 - SignBit) * 96
			AddAccAffine(CombA, Off + Swap, Off + 96 - Swap, Off + 192, 2 * SignBit - 1, Comb < 3)
		end
	end
	for Round = 3, 0, -1 do
		DoubleAcc(true)
		local BaseA = Round * 4
		for Comb = 0, 3 do
			local Code = buffer.readu8(Digits, BaseA + Comb); local SignBit = 1 - bit32.rshift(Code, 5); local Off = (Comb * COMB6X4_HALF_ENTRIES + bit32.band(Code, 31)) * AFFINE_NIELS_SIZE; local Swap = (1 - SignBit) * 96
			AddAccAffine(CombA, Off + Swap, Off + 96 - Swap, Off + 192, 2 * SignBit - 1, true)
		end
		for Comb = 0, 7 do
			local Pos = Round + Comb * 4; local SignBit = bit32.band(bit32.rshift(G7, Pos), 1); local Lo = bit32.bor(bit32.band(bit32.rshift(G0, Pos), 1), bit32.lshift(bit32.band(bit32.rshift(G1, Pos), 1), 1), bit32.lshift(bit32.band(bit32.rshift(G2, Pos), 1), 2), bit32.lshift(bit32.band(bit32.rshift(G3, Pos), 1), 3)); local Hi = bit32.bor(bit32.lshift(bit32.band(bit32.rshift(G4, Pos), 1), 4), bit32.lshift(bit32.band(bit32.rshift(G5, Pos), 1), 5), bit32.lshift(bit32.band(bit32.rshift(G6, Pos), 1), 6)); local Idx = bit32.bxor(bit32.bor(Lo, Hi), bit32.band(bit32.bor(SignBit - 1), 127)); local Off = (Comb * COMB_TABLE_SIZE + Idx) * AFFINE_NIELS_SIZE; local Swap = (1 - SignBit) * 96
			AddAccAffine(CombG, Off + Swap, Off + 96 - Swap, Off + 192, 2 * SignBit - 1, Round == 0 or Comb < 7)
		end
	end
end

@native
local function AccMatchesEncoding(Encoded: buffer): boolean
	local A, B, C, Y = TMP_A, TMP_B, TMP_C, ACC_Y
	FieldPrime.DecodeInto(Encoded, B)
	FieldMul(ACC_Z, B, A)
	for Off = 0, 88, 8 do
		buffer.writef64(A, Off, buffer.readf64(A, Off) - buffer.readf64(Y, Off))
	end
	if not FieldPrime.Eqz(A) then
		return false
	end
	FieldPrime.Invert(ACC_Z, C)
	FieldMul(ACC_X, C, A)
	FieldPrime.Canonicalize(A, A)
	local XSignBit = bit32.band(bit32.bor(buffer.readf64(A, 0)), 1)
	return XSignBit == bit32.rshift(buffer.readu8(Encoded, 31), 7)
end

@native
local function SubtractAndClearCofactor(PointR: buffer): ()
	local StepR = NAF_STEP
	NielsFromPoint(PointR, 0, StepR, 0)
	AddAcc(StepR, 96, 0, 288, 192, -1, false)
	DoubleAcc(false); DoubleAcc(false); DoubleAcc(false)
end

@native
local function MulComb6x4MontgomeryCore(ScalarDiv8: buffer, CombTable: buffer, Out32: buffer): ()
	local Digits = COMB_DIGITS
	FillOddCombDigits6x4(ScalarDiv8, Digits)
	do
		local Code0 = buffer.readu8(Digits, 40); local SignBit0 = bit32.rshift(Code0, 5); local Off0 = bit32.band(Code0, 31) * AFFINE_NIELS_SIZE; local Swap0 = (1 - SignBit0) * 96
		LoadAccFromAffineNiels(CombTable, Off0 + Swap0, Off0 + 96 - Swap0)
		for Comb = 1, 3 do
			local Code = buffer.readu8(Digits, 40 + Comb); local SignBit = bit32.rshift(Code, 5); local Off = (Comb * COMB6X4_HALF_ENTRIES + bit32.band(Code, 31)) * AFFINE_NIELS_SIZE; local Swap = (1 - SignBit) * 96
			AddAccAffine(CombTable, Off + Swap, Off + 96 - Swap, Off + 192, 2 * SignBit - 1, Comb < 3)
		end
	end
	for Round = 9, 0, -1 do
		DoubleAcc(true)
		local Base = Round * 4
		for Comb = 0, 3 do
			local Code = buffer.readu8(Digits, Base + Comb); local SignBit = bit32.rshift(Code, 5); local Off = (Comb * COMB6X4_HALF_ENTRIES + bit32.band(Code, 31)) * AFFINE_NIELS_SIZE; local Swap = (1 - SignBit) * 96
			AddAccAffine(CombTable, Off + Swap, Off + 96 - Swap, Off + 192, 2 * SignBit - 1, Comb < 3)
		end
	end
	local Y, Z, Num, Den = ACC_Y, ACC_Z, TMP_A, TMP_B
	for Off = 0, 88, 8 do
		local Yv = buffer.readf64(Y, Off); local Zv = buffer.readf64(Z, Off); buffer.writef64(Num, Off, Zv + Yv); buffer.writef64(Den, Off, Zv - Yv)
	end
	FieldPrime.Invert(Den, Den); FieldMul(Num, Den, Num); FieldPrime.EncodeInto(Num, Out32)
end
-- stylua: ignore end

function Edwards25519.VerifyCheckWithComb(S32: buffer, K32: buffer, CombA: buffer, EncodedR: buffer, PointR: buffer, SOff: number?): boolean
	if not IsCanonicalY(EncodedR) then
		return false
	end
	VerifyCheckWithCombCore(S32, SOff or 0, K32, GetBaseTable(), CombA)
	if AccMatchesEncoding(EncodedR) then
		return true
	end
	if not Edwards25519.DecodeInto(EncodedR, PointR) then
		return false
	end
	SubtractAndClearCofactor(PointR)
	return FieldPrime.Eqz(ACC_X)
end

@native
function Edwards25519.MontgomeryToSubgroupPoint(MontgomeryU: buffer, OutPoint: buffer): boolean
	local Num, Den, Y, Y2, NumX, DenX, X = TMP_A, TMP_B, TMP_C, TMP_D, TMP_E, TMP_F, TMP_G
	for Off = 0, 88, 8 do
		local Uv = buffer.readf64(MontgomeryU, Off)
		buffer.writef64(Num, Off, Uv)
		buffer.writef64(Den, Off, Uv)
	end
	buffer.writef64(Num, 0, buffer.readf64(Num, 0) - 1)
	buffer.writef64(Den, 0, buffer.readf64(Den, 0) + 1)
	if FieldPrime.Eqz(Den) then
		return false
	end

	FieldPrime.Invert(Den, Den)
	FieldMul(Num, Den, Y)
	FieldSquare(Y, Y2)
	for Off = 0, 88, 8 do
		buffer.writef64(NumX, Off, buffer.readf64(Y2, Off))
	end
	buffer.writef64(NumX, 0, buffer.readf64(NumX, 0) - 1)
	FieldMul(Y2, CURVE_D, DenX)
	buffer.writef64(DenX, 0, buffer.readf64(DenX, 0) + 1)
	if not FieldPrime.SqrtDiv(NumX, DenX, X) then
		return false
	end

	local AX, AY, AZ = ACC_X, ACC_Y, ACC_Z
	for Off = 0, 88, 8 do
		buffer.writef64(AX, Off, buffer.readf64(X, Off))
		buffer.writef64(AY, Off, buffer.readf64(Y, Off))
		buffer.writef64(AZ, Off, 0)
	end
	buffer.writef64(AZ, 0, 1)
	FieldMul(X, Y, ACC_T)
	DoubleAcc(false)
	DoubleAcc(false)
	DoubleAcc(true)
	if FieldPrime.Eqz(ACC_X) then
		return false
	end

	StoreAcc(OutPoint, 0, true)
	return true
end

@native
local function MulGAccCoreWithT(Scalar32: buffer, CombTable: buffer): ()
	-- stylua: ignore start
	local W0 = buffer.readu32(Scalar32, 0); local W1 = buffer.readu32(Scalar32, 4); local W2 = buffer.readu32(Scalar32, 8); local W3 = buffer.readu32(Scalar32, 12); local W4 = buffer.readu32(Scalar32, 16); local W5 = buffer.readu32(Scalar32, 20); local W6 = buffer.readu32(Scalar32, 24); local W7 = buffer.readu32(Scalar32, 28)
	local K = (1 - bit32.band(W0, 1)) * (1 - 2 * bit32.rshift(W7, 31)); local S = W0 + K * 0x5CF5D3ED; local Cry = math.floor(S * INV_2_32); W0 = S - Cry * TWO_POW_32; S = W1 + K * 0x5812631A + Cry; Cry = math.floor(S * INV_2_32); W1 = S - Cry * TWO_POW_32; S = W2 + K * 0xA2F79CD6 + Cry; Cry = math.floor(S * INV_2_32); W2 = S - Cry * TWO_POW_32; S = W3 + K * 0x14DEF9DE + Cry; Cry = math.floor(S * INV_2_32); W3 = S - Cry * TWO_POW_32; S = W4 + Cry; Cry = math.floor(S * INV_2_32); W4 = S - Cry * TWO_POW_32; S = W5 + Cry; Cry = math.floor(S * INV_2_32); W5 = S - Cry * TWO_POW_32
	S = W6 + Cry; Cry = math.floor(S * INV_2_32); W6 = S - Cry * TWO_POW_32; W7 = W7 + K * 0x10000000 + Cry
	local M0 = bit32.bor(bit32.rshift(W0, 1), bit32.lshift(W1, 31)); local M1 = bit32.bor(bit32.rshift(W1, 1), bit32.lshift(W2, 31)); local M2 = bit32.bor(bit32.rshift(W2, 1), bit32.lshift(W3, 31)); local M3 = bit32.bor(bit32.rshift(W3, 1), bit32.lshift(W4, 31)); local M4 = bit32.bor(bit32.rshift(W4, 1), bit32.lshift(W5, 31)); local M5 = bit32.bor(bit32.rshift(W5, 1), bit32.lshift(W6, 31)); local M6 = bit32.bor(bit32.rshift(W6, 1), bit32.lshift(W7, 31)); local M7 = bit32.bor(bit32.rshift(W7, 1), 0x80000000)
	do
		local SignBit = bit32.band(bit32.rshift(M7, 3), 1); local Lo = bit32.bor(bit32.band(bit32.rshift(M0, 3), 1), bit32.lshift(bit32.band(bit32.rshift(M1, 3), 1), 1), bit32.lshift(bit32.band(bit32.rshift(M2, 3), 1), 2), bit32.lshift(bit32.band(bit32.rshift(M3, 3), 1), 3)); local Hi = bit32.bor(bit32.lshift(bit32.band(bit32.rshift(M4, 3), 1), 4), bit32.lshift(bit32.band(bit32.rshift(M5, 3), 1), 5), bit32.lshift(bit32.band(bit32.rshift(M6, 3), 1), 6)); local Idx = bit32.bxor(bit32.bor(Lo, Hi), bit32.band(bit32.bor(SignBit - 1), 127)); local Off = Idx * AFFINE_NIELS_SIZE; local Swap = (1 - SignBit) * 96
		LoadAccFromAffineNiels(CombTable, Off + Swap, Off + 96 - Swap)
		for Comb = 1, 7 do
			local Pos = 3 + Comb * 4; SignBit = bit32.band(bit32.rshift(M7, Pos), 1); Lo = bit32.bor(bit32.band(bit32.rshift(M0, Pos), 1), bit32.lshift(bit32.band(bit32.rshift(M1, Pos), 1), 1), bit32.lshift(bit32.band(bit32.rshift(M2, Pos), 1), 2), bit32.lshift(bit32.band(bit32.rshift(M3, Pos), 1), 3)); Hi = bit32.bor(bit32.lshift(bit32.band(bit32.rshift(M4, Pos), 1), 4), bit32.lshift(bit32.band(bit32.rshift(M5, Pos), 1), 5), bit32.lshift(bit32.band(bit32.rshift(M6, Pos), 1), 6)); Idx = bit32.bxor(bit32.bor(Lo, Hi), bit32.band(bit32.bor(SignBit - 1), 127)); Off = (Comb * COMB_TABLE_SIZE + Idx) * AFFINE_NIELS_SIZE; Swap = (1 - SignBit) * 96
			AddAccAffine(CombTable, Off + Swap, Off + 96 - Swap, Off + 192, 2 * SignBit - 1, Comb < 7)
		end
	end
	for Round = 2, 0, -1 do
		DoubleAcc(true)
		for Comb = 0, 7 do
			local Pos = Round + Comb * 4; local SignBit = bit32.band(bit32.rshift(M7, Pos), 1); local Lo = bit32.bor(bit32.band(bit32.rshift(M0, Pos), 1), bit32.lshift(bit32.band(bit32.rshift(M1, Pos), 1), 1), bit32.lshift(bit32.band(bit32.rshift(M2, Pos), 1), 2), bit32.lshift(bit32.band(bit32.rshift(M3, Pos), 1), 3)); local Hi = bit32.bor(bit32.lshift(bit32.band(bit32.rshift(M4, Pos), 1), 4), bit32.lshift(bit32.band(bit32.rshift(M5, Pos), 1), 5), bit32.lshift(bit32.band(bit32.rshift(M6, Pos), 1), 6)); local Idx = bit32.bxor(bit32.bor(Lo, Hi), bit32.band(bit32.bor(SignBit - 1), 127)); local Off = (Comb * COMB_TABLE_SIZE + Idx) * AFFINE_NIELS_SIZE; local Swap = (1 - SignBit) * 96
			AddAccAffine(CombTable, Off + Swap, Off + 96 - Swap, Off + 192, 2 * SignBit - 1, Round == 0 or Comb < 7)
		end
	end
	-- stylua: ignore end
end

local function AcquireMsmScratch(PointCount: number): MsmScratch
	local Scratch = MSM_SCRATCH
	if Scratch and Scratch.Capacity >= PointCount then
		return Scratch
	end
	if Scratch then
		buffer.fill(Scratch.Niels, 0, 0)
		buffer.fill(Scratch.Digits, 0, 0)
		Scratch.Niels = buffer.create(PointCount * POINT_SIZE)
		Scratch.Digits = buffer.create(PointCount * MSM_DIGITS_STRIDE)
		Scratch.Capacity = PointCount
		return Scratch
	end
	local Created: MsmScratch = {
		Capacity = PointCount,
		Buckets = buffer.create(MSM_BUCKET_COUNT * POINT_SIZE),
		BucketSet = buffer.create(MSM_BUCKET_COUNT),
		Running = buffer.create(POINT_SIZE),
		Outer = buffer.create(POINT_SIZE),
		Step = buffer.create(POINT_SIZE),
		Niels = buffer.create(PointCount * POINT_SIZE),
		Digits = buffer.create(PointCount * MSM_DIGITS_STRIDE),
	}
	MSM_SCRATCH = Created
	return Created
end

@native
local function LoadNegatedAcc(Point: buffer, PointOffset: number): ()
	local X, Y, Z, T = ACC_X, ACC_Y, ACC_Z, ACC_T
	for Offset = 0, 88, 8 do
		buffer.writef64(X, Offset, -buffer.readf64(Point, PointOffset + Offset))
		buffer.writef64(Y, Offset, buffer.readf64(Point, PointOffset + 96 + Offset))
		buffer.writef64(Z, Offset, buffer.readf64(Point, PointOffset + 192 + Offset))
		buffer.writef64(T, Offset, -buffer.readf64(Point, PointOffset + 288 + Offset))
	end
end

@native
local function FillSigned5Digits(Scalars32: buffer, TotalPoints: number, ShortScalarCount: number, OutDigits: buffer): ()
	for PointIndex = 0, TotalPoints - 1 do
		local ScalarOffset = PointIndex * 32
		local DigitOffset = PointIndex * MSM_DIGITS_STRIDE
		local GroupCount = if PointIndex < ShortScalarCount then 3 else 6
		local Carry = 0
		local Cursor = 0

		for Group = 0, GroupCount - 1 do
			local BaseOffset = ScalarOffset + Group * 5
			local Low = buffer.readu32(Scalars32, BaseOffset)
			local High = buffer.readu8(Scalars32, BaseOffset + 4)

			for Shift = 0, 25, 5 do
				local Digit = bit32.extract(Low, Shift, 5) + Carry
				if Digit >= 16 then
					Digit -= 32
					Carry = 1
				else
					Carry = 0
				end
				buffer.writei8(OutDigits, DigitOffset + Cursor, Digit)
				Cursor += 1
			end

			local Split = bit32.bor(bit32.rshift(Low, 30), bit32.lshift(bit32.band(High, 7), 2)) + Carry
			if Split >= 16 then
				Split -= 32
				Carry = 1
			else
				Carry = 0
			end
			buffer.writei8(OutDigits, DigitOffset + Cursor, Split)
			Cursor += 1

			local Top = bit32.rshift(High, 3) + Carry
			if Top >= 16 then
				Top -= 32
				Carry = 1
			else
				Carry = 0
			end
			buffer.writei8(OutDigits, DigitOffset + Cursor, Top)
			Cursor += 1
		end

		if PointIndex < ShortScalarCount then
			local LastByte = buffer.readu8(Scalars32, ScalarOffset + 15)
			local Digit24 = bit32.band(LastByte, 31) + Carry
			if Digit24 >= 16 then
				Digit24 -= 32
				Carry = 1
			else
				Carry = 0
			end
			buffer.writei8(OutDigits, DigitOffset + 24, Digit24)

			local Digit25 = bit32.rshift(LastByte, 5) + Carry
			if Digit25 >= 16 then
				Digit25 -= 32
				Carry = 1
			else
				Carry = 0
			end
			buffer.writei8(OutDigits, DigitOffset + 25, Digit25)
			buffer.writei8(OutDigits, DigitOffset + 26, Carry)
		else
			local TailWord = buffer.readu16(Scalars32, ScalarOffset + 30)
			for Shift = 0, 10, 5 do
				local Digit = bit32.extract(TailWord, Shift, 5) + Carry
				if Digit >= 16 then
					Digit -= 32
					Carry = 1
				else
					Carry = 0
				end
				buffer.writei8(OutDigits, DigitOffset + Cursor, Digit)
				Cursor += 1
			end
			buffer.writei8(OutDigits, DigitOffset + 51, bit32.rshift(TailWord, 15) + Carry)
		end
	end
end

@native
local function BatchVerifyCore(
	ScalarB32: buffer,
	Points: buffer,
	TotalPoints: number,
	ShortScalarCount: number,
	CombG: buffer,
	Buckets: buffer,
	BucketSet: buffer,
	Running: buffer,
	Outer: buffer,
	Step: buffer,
	Niels: buffer,
	Digits: buffer
): boolean
	for PointIndex = 0, TotalPoints - 1 do
		NielsFromPoint(Points, PointIndex * POINT_SIZE, Niels, PointIndex * POINT_SIZE)
	end

	local HasOuter = false
	local MaxWindow = if TotalPoints > ShortScalarCount then 51 else 26
	local LastPointIndex = TotalPoints - 1

	for Window = MaxWindow, 0, -1 do
		if HasOuter then
			LoadAcc(Outer, 0)
			DoubleAcc(false)
			DoubleAcc(false)
			DoubleAcc(false)
			DoubleAcc(false)
			DoubleAcc(true)
			StoreAcc(Outer, 0, true)
		end

		buffer.writef64(BucketSet, 0, 0)
		buffer.writef64(BucketSet, 8, 0)
		local StartPointIndex = if Window > 26 then ShortScalarCount else 0
		for PointIndex = StartPointIndex, LastPointIndex do
			local Digit = buffer.readi8(Digits, PointIndex * MSM_DIGITS_STRIDE + Window)
			if Digit == 0 then
				continue
			end
			local Sign = if Digit < 0 then -1 else 1
			local BucketIndex = (if Digit < 0 then -Digit else Digit) - 1
			local BucketOffset = BucketIndex * POINT_SIZE
			local PointOffset = PointIndex * POINT_SIZE
			if buffer.readu8(BucketSet, BucketIndex) == 0 then
				if Sign > 0 then
					LoadAcc(Points, PointOffset)
				else
					LoadNegatedAcc(Points, PointOffset)
				end
				StoreAcc(Buckets, BucketOffset, true)
				buffer.writeu8(BucketSet, BucketIndex, 1)
			else
				LoadAcc(Buckets, BucketOffset)
				if Sign > 0 then
					AddAcc(Niels, PointOffset, PointOffset + 96, PointOffset + 288, PointOffset + 192, 1, true)
				else
					AddAcc(Niels, PointOffset + 96, PointOffset, PointOffset + 288, PointOffset + 192, -1, true)
				end
				StoreAcc(Buckets, BucketOffset, true)
			end
		end

		local HasRunning = false
		for BucketIndex = MSM_BUCKET_COUNT - 1, 0, -1 do
			if buffer.readu8(BucketSet, BucketIndex) ~= 0 then
				local BucketOffset = BucketIndex * POINT_SIZE
				if not HasRunning then
					LoadAcc(Buckets, BucketOffset)
					StoreAcc(Running, 0, true)
					NielsFromAcc(Step, 0)
					HasRunning = true
				else
					NielsFromPoint(Buckets, BucketOffset, Step, 0)
					LoadAcc(Running, 0)
					AddAcc(Step, 0, 96, 288, 192, 1, true)
					StoreAcc(Running, 0, true)
					NielsFromAcc(Step, 0)
				end
			end

			if HasRunning then
				if not HasOuter then
					LoadAcc(Running, 0)
					StoreAcc(Outer, 0, true)
					HasOuter = true
				else
					LoadAcc(Outer, 0)
					AddAcc(Step, 0, 96, 288, 192, 1, true)
					StoreAcc(Outer, 0, true)
				end
			end
		end
	end

	if HasOuter then
		NielsFromPoint(Outer, 0, Step, 0)
		MulGAccCoreWithT(ScalarB32, CombG)
		AddAcc(Step, 96, 0, 288, 192, -1, false)
	else
		MulGAccCore(ScalarB32, CombG)
	end

	DoubleAcc(false)
	DoubleAcc(false)
	DoubleAcc(true)
	return FieldPrime.Eqz(ACC_X)
end

function Edwards25519.WarmBaseTable(): ()
	GetBaseTable()
end

function Edwards25519.BatchVerifyCheck(
	ScalarB32: buffer,
	Points: buffer,
	Scalars32: buffer,
	ShortScalarCount: number,
	FullScalarCount: number,
	OutErrorPoint: buffer?,
	OutErrorOffset: number?
): boolean
	local TotalPoints = ShortScalarCount + FullScalarCount
	local Scratch = AcquireMsmScratch(TotalPoints)
	FillSigned5Digits(Scalars32, TotalPoints, ShortScalarCount, Scratch.Digits)
	local Valid = BatchVerifyCore(
		ScalarB32,
		Points,
		TotalPoints,
		ShortScalarCount,
		GetBaseTable(),
		Scratch.Buckets,
		Scratch.BucketSet,
		Scratch.Running,
		Scratch.Outer,
		Scratch.Step,
		Scratch.Niels,
		Scratch.Digits
	)
	if not Valid and OutErrorPoint then
		StoreAcc(OutErrorPoint, OutErrorOffset or 0, true)
	end
	return Valid
end

@native
function Edwards25519.SubtractBatchError(
	ErrorStack: buffer,
	ParentOffset: number,
	LeftOffset: number,
	OutRightOffset: number
): boolean
	local Step = NAF_STEP
	NielsFromPoint(ErrorStack, LeftOffset, Step, 0)
	LoadAcc(ErrorStack, ParentOffset)
	AddAcc(Step, 96, 0, 288, 192, -1, true)
	if FieldPrime.Eqz(ACC_X) then
		return true
	end
	StoreAcc(ErrorStack, OutRightOffset, true)
	return false
end

function Edwards25519.MulComb6x4MontgomeryInto(ScalarDiv8: buffer, CombTable: buffer, Out32: buffer): ()
	MulComb6x4MontgomeryCore(ScalarDiv8, CombTable, Out32)
end

-- stylua: ignore start
function Edwards25519.ClearCaches(): ()
	buffer.fill(ACC_X, 0, 0); buffer.fill(ACC_Y, 0, 0); buffer.fill(ACC_Z, 0, 0); buffer.fill(ACC_T, 0, 0); buffer.fill(TMP_A, 0, 0); buffer.fill(TMP_B, 0, 0); buffer.fill(TMP_C, 0, 0); buffer.fill(TMP_D, 0, 0); buffer.fill(TMP_E, 0, 0); buffer.fill(TMP_F, 0, 0); buffer.fill(TMP_G, 0, 0); buffer.fill(NAF_STEP, 0, 0); buffer.fill(JOINT_DIGITS_P, 0, 0); buffer.fill(JOINT_DIGITS_Q, 0, 0); buffer.fill(JOINT_DIGITS_B0, 0, 0); buffer.fill(JOINT_DIGITS_B1, 0, 0); buffer.fill(COMB_DIGITS, 0, 0)
	local Scratch = MSM_SCRATCH
	if Scratch then
		buffer.fill(Scratch.Buckets, 0, 0); buffer.fill(Scratch.BucketSet, 0, 0); buffer.fill(Scratch.Running, 0, 0); buffer.fill(Scratch.Outer, 0, 0); buffer.fill(Scratch.Step, 0, 0); buffer.fill(Scratch.Niels, 0, 0); buffer.fill(Scratch.Digits, 0, 0)
		MSM_SCRATCH = nil
	end
	FieldPrime.ClearCaches()
end
-- stylua: ignore end

return table.freeze(Edwards25519)
