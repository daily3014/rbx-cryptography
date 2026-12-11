--[=[
	ML-KEM Number Theoretic Transform Module

	Fast in-place f64 NTT and inverse NTT transforms for polynomial multiplication
	in Z_q[X]/(X^256 + 1) where q = 3329, plus factored-zeta base-case multiplication
	for dot products and transposed [coeff][i][j] matrix-vector accumulate
	(A * G + H -> H, canonical [0, 3328]).
--]=]

--!strict
--!optimize 2

local Q = 3329
local INV_N = -26
local INV_Q = 1 / Q
local IZ01_SCALED = -1652
local INV_N_INVQ = INV_N / Q
local IZ01_SCALED_INVQ = IZ01_SCALED / Q
local IZ_SUM = -270
local IZ_DIFF = -770

local NZ01 = -1600
local NZ02 = -749
local NZ03 = -40
local NZ04 = -687
local NZ05 = 630
local NZ06 = -1432
local NZ07 = 848
local NZ08 = 1062
local NZ09 = -1410
local NZ10 = 193
local NZ11 = 797
local NZ12 = -543
local NZ13 = -69
local NZ14 = 569
local NZ15 = -1583

local IZ04 = 687
local IZ05 = -630
local IZ06 = 1432
local IZ07 = -848
local IZ08 = -1062
local IZ09 = 1410
local IZ10 = -193
local IZ11 = -797
local IZ12 = 543
local IZ13 = 69
local IZ14 = -569
local IZ15 = 1583

local NTT_ZETA_EXP: buffer = buffer.fromstring(
	"\001\000\192\249\019\253\216\255\081\253\118\002\104\250\080\003"
		.. "\038\004\126\250\193\000\029\003\225\253\187\255\057\002\209\249"
		.. "\040\001\142\252\059\005\196\005\229\254\056\000\191\251\053\005"
		.. "\146\005\045\251\023\002\065\254\088\252\062\254\181\250\053\003"
		.. "\033\001\075\001\180\255\219\249\173\004\255\251\228\251\006\251"
		.. "\138\002\184\250\208\252\120\002\048\254\033\000\040\005\122\250"
		.. "\014\252\155\005\039\003\196\001\158\005\051\254\254\005\097\252"
		.. "\086\253\056\253\201\005\136\002\169\252\037\255\203\004\142\003"
		.. "\017\000\200\253\071\002\088\253\101\006\211\002\239\251\076\004"
		.. "\129\005\101\253\208\255\233\000\244\002\107\251\198\254\233\254"
		.. "\166\249\115\006\228\253\252\249\054\250\184\003\181\005\126\253"
		.. "\171\003\003\252\132\252\083\252\221\002\032\252\012\001\129\002"
		.. "\048\006\249\251\244\250\147\255\119\001\244\252\041\251\109\006"
		.. "\039\004\063\001\212\253\245\002\050\251\049\002\161\252\033\253"
		.. "\243\253\068\004\147\001\002\004\119\004\101\251\214\253\118\003"
		.. "\185\249\188\004\081\250\005\004\061\251\118\254\117\003\105\251"
)

local ZETA_FWD: buffer = buffer.create(16 * 56)
local ZETA_INV: buffer = buffer.create(16 * 64)
local POLY_ZETA: buffer = buffer.create(128 * 8)
local NTT_TMP: buffer = buffer.create(256 * 8)

for Block = 0, 15 do
	local FBase = Block * 56
	buffer.writef64(ZETA_FWD, FBase + 0, buffer.readi16(NTT_ZETA_EXP, 32 + Block * 2))
	buffer.writef64(ZETA_FWD, FBase + 8, buffer.readi16(NTT_ZETA_EXP, 64 + Block * 4))
	buffer.writef64(ZETA_FWD, FBase + 16, buffer.readi16(NTT_ZETA_EXP, 66 + Block * 4))
	buffer.writef64(ZETA_FWD, FBase + 24, buffer.readi16(NTT_ZETA_EXP, 128 + Block * 8))
	buffer.writef64(ZETA_FWD, FBase + 32, buffer.readi16(NTT_ZETA_EXP, 130 + Block * 8))
	buffer.writef64(ZETA_FWD, FBase + 40, buffer.readi16(NTT_ZETA_EXP, 132 + Block * 8))
	buffer.writef64(ZETA_FWD, FBase + 48, buffer.readi16(NTT_ZETA_EXP, 134 + Block * 8))

	local IBase = Block * 64
	local Y0 = -buffer.readi16(NTT_ZETA_EXP, 62 - Block * 2)
	buffer.writef64(ZETA_INV, IBase + 0, -buffer.readi16(NTT_ZETA_EXP, 254 - Block * 8))
	buffer.writef64(ZETA_INV, IBase + 8, -buffer.readi16(NTT_ZETA_EXP, 252 - Block * 8))
	buffer.writef64(ZETA_INV, IBase + 16, -buffer.readi16(NTT_ZETA_EXP, 250 - Block * 8))
	buffer.writef64(ZETA_INV, IBase + 24, -buffer.readi16(NTT_ZETA_EXP, 248 - Block * 8))
	buffer.writef64(ZETA_INV, IBase + 32, -buffer.readi16(NTT_ZETA_EXP, 126 - Block * 4))
	buffer.writef64(ZETA_INV, IBase + 40, -buffer.readi16(NTT_ZETA_EXP, 124 - Block * 4))
	buffer.writef64(ZETA_INV, IBase + 48, Y0)
	buffer.writef64(ZETA_INV, IBase + 56, Y0 / Q)
end

for I = 0, 63 do
	local Z = buffer.readi16(NTT_ZETA_EXP, 128 + I * 2)
	buffer.writef64(POLY_ZETA, I * 16, Z)
	buffer.writef64(POLY_ZETA, I * 16 + 8, -Z)
end

-- stylua: ignore start
@native
local function NttVecCore(Poly: buffer, Count: number, ModQVal: number, InvQVal: number): ()
	local Zeta = ZETA_FWD
	local Tmp = NTT_TMP
	for PolyIdx = 0, Count - 1 do
		local PolyBase = PolyIdx * 2048
		for Group = 0, 15 do
			local Base = PolyBase + Group * 8
			local TBase = Group * 8
			local _ = buffer.readf64(Tmp, TBase)
			local _ = buffer.readf64(Tmp, TBase + 1920)
			local A0, T0 = buffer.readf64(Poly, Base + 0), buffer.readf64(Poly, Base + 1024) * NZ01
			local C00, C08 = A0 + T0, A0 - T0
			local A1, T1 = buffer.readf64(Poly, Base + 128), buffer.readf64(Poly, Base + 1152) * NZ01
			local C01, C09 = A1 + T1, A1 - T1
			local A2, T2 = buffer.readf64(Poly, Base + 256), buffer.readf64(Poly, Base + 1280) * NZ01
			local C02, C10 = A2 + T2, A2 - T2
			local A3, T3 = buffer.readf64(Poly, Base + 384), buffer.readf64(Poly, Base + 1408) * NZ01
			local C03, C11 = A3 + T3, A3 - T3
			local A4, T4 = buffer.readf64(Poly, Base + 512), buffer.readf64(Poly, Base + 1536) * NZ01
			local C04, C12 = A4 + T4, A4 - T4
			local A5, T5 = buffer.readf64(Poly, Base + 640), buffer.readf64(Poly, Base + 1664) * NZ01
			local C05, C13 = A5 + T5, A5 - T5
			local A6, T6 = buffer.readf64(Poly, Base + 768), buffer.readf64(Poly, Base + 1792) * NZ01
			local C06, C14 = A6 + T6, A6 - T6
			local A7, T7 = buffer.readf64(Poly, Base + 896), buffer.readf64(Poly, Base + 1920) * NZ01
			local C07, C15 = A7 + T7, A7 - T7
			do
				local T = C04 * NZ02; C04 = C00 - T; C00 += T
				T = C05 * NZ02; C05 = C01 - T; C01 += T
				T = C06 * NZ02; C06 = C02 - T; C02 += T
				T = C07 * NZ02; C07 = C03 - T; C03 += T
				do
					local U = C02 * NZ04
					local E0, E2 = C00 + U, C00 - U
					local V0 = C01 * NZ08 + C03 * NZ12
					local V1 = C01 * NZ09 - C03 * NZ13
					local R0, R1, R2, R3 = E0 + V0, E0 - V0, E2 + V1, E2 - V1
					buffer.writef64(Tmp, TBase + 0, R0 - math.floor(R0 * InvQVal) * ModQVal)
					buffer.writef64(Tmp, TBase + 128, R1 - math.floor(R1 * InvQVal) * ModQVal)
					buffer.writef64(Tmp, TBase + 256, R2 - math.floor(R2 * InvQVal) * ModQVal)
					buffer.writef64(Tmp, TBase + 384, R3 - math.floor(R3 * InvQVal) * ModQVal)
				end
				do
					local U = C06 * NZ05
					local E0, E2 = C04 + U, C04 - U
					local V0 = C05 * NZ10 + C07 * NZ15
					local V1 = C05 * NZ11 + C07 * NZ14
					local R0, R1, R2, R3 = E0 + V0, E0 - V0, E2 + V1, E2 - V1
					buffer.writef64(Tmp, TBase + 512, R0 - math.floor(R0 * InvQVal) * ModQVal)
					buffer.writef64(Tmp, TBase + 640, R1 - math.floor(R1 * InvQVal) * ModQVal)
					buffer.writef64(Tmp, TBase + 768, R2 - math.floor(R2 * InvQVal) * ModQVal)
					buffer.writef64(Tmp, TBase + 896, R3 - math.floor(R3 * InvQVal) * ModQVal)
				end
			end
			do
				local T = C12 * NZ03; C12 = C08 - T; C08 += T
				T = C13 * NZ03; C13 = C09 - T; C09 += T
				T = C14 * NZ03; C14 = C10 - T; C10 += T
				T = C15 * NZ03; C15 = C11 - T; C11 += T
				do
					local U = C10 * NZ06
					local E0, E2 = C08 + U, C08 - U
					local V0 = C09 * NZ12 + C11 * NZ09
					local V1 = C09 * NZ13 + C11 * NZ08
					local R0, R1, R2, R3 = E0 + V0, E0 - V0, E2 + V1, E2 - V1
					buffer.writef64(Tmp, TBase + 1024, R0 - math.floor(R0 * InvQVal) * ModQVal)
					buffer.writef64(Tmp, TBase + 1152, R1 - math.floor(R1 * InvQVal) * ModQVal)
					buffer.writef64(Tmp, TBase + 1280, R2 - math.floor(R2 * InvQVal) * ModQVal)
					buffer.writef64(Tmp, TBase + 1408, R3 - math.floor(R3 * InvQVal) * ModQVal)
				end
				do
					local U = C14 * NZ07
					local E0, E2 = C12 + U, C12 - U
					local V0 = C13 * NZ14 - C15 * NZ10
					local V1 = C13 * NZ15 + C15 * NZ11
					local R0, R1, R2, R3 = E0 + V0, E0 - V0, E2 + V1, E2 - V1
					buffer.writef64(Tmp, TBase + 1536, R0 - math.floor(R0 * InvQVal) * ModQVal)
					buffer.writef64(Tmp, TBase + 1664, R1 - math.floor(R1 * InvQVal) * ModQVal)
					buffer.writef64(Tmp, TBase + 1792, R2 - math.floor(R2 * InvQVal) * ModQVal)
					buffer.writef64(Tmp, TBase + 1920, R3 - math.floor(R3 * InvQVal) * ModQVal)
				end
			end
		end
		for Block = 0, 15 do
			local Base = PolyBase + Block * 128
			local TBase = Block * 128
			local ZBase = Block * 56
			local _ = buffer.readf64(Poly, Base)
			local _ = buffer.readf64(Poly, Base + 120)
			local _ = buffer.readf64(Tmp, TBase)
			local _ = buffer.readf64(Tmp, TBase + 120)
			local _ = buffer.readf64(Zeta, ZBase)
			local _ = buffer.readf64(Zeta, ZBase + 48)
			do
				local Y0 = buffer.readf64(Zeta, ZBase + 0)
				local C00, C08 = buffer.readf64(Tmp, TBase + 0), buffer.readf64(Tmp, TBase + 64) * Y0
				C08, C00 = C00 - C08, C00 + C08
				local C02, C10 = buffer.readf64(Tmp, TBase + 16), buffer.readf64(Tmp, TBase + 80) * Y0
				C10, C02 = C02 - C10, C02 + C10
				local C04, C12 = buffer.readf64(Tmp, TBase + 32), buffer.readf64(Tmp, TBase + 96) * Y0
				C12, C04 = C04 - C12, C04 + C12
				local C06, C14 = buffer.readf64(Tmp, TBase + 48), buffer.readf64(Tmp, TBase + 112) * Y0
				C14, C06 = C06 - C14, C06 + C14
				do
					local Y1 = buffer.readf64(Zeta, ZBase + 8)
					local T = C04 * Y1; C04 = C00 - T; C00 += T
					T = C06 * Y1; C06 = C02 - T; C02 += T
					T = C02 * buffer.readf64(Zeta, ZBase + 24)
					local P0, P1 = C00 + T, C00 - T
					buffer.writef64(Poly, Base + 0, P0 - math.floor(P0 * InvQVal) * ModQVal)
					buffer.writef64(Poly, Base + 16, P1 - math.floor(P1 * InvQVal) * ModQVal)
					T = C06 * buffer.readf64(Zeta, ZBase + 32)
					local P2, P3 = C04 + T, C04 - T
					buffer.writef64(Poly, Base + 32, P2 - math.floor(P2 * InvQVal) * ModQVal)
					buffer.writef64(Poly, Base + 48, P3 - math.floor(P3 * InvQVal) * ModQVal)
				end
				do
					local Y2 = buffer.readf64(Zeta, ZBase + 16)
					local T = C12 * Y2; C12 = C08 - T; C08 += T
					T = C14 * Y2; C14 = C10 - T; C10 += T
					T = C10 * buffer.readf64(Zeta, ZBase + 40)
					local P0, P1 = C08 + T, C08 - T
					buffer.writef64(Poly, Base + 64, P0 - math.floor(P0 * InvQVal) * ModQVal)
					buffer.writef64(Poly, Base + 80, P1 - math.floor(P1 * InvQVal) * ModQVal)
					T = C14 * buffer.readf64(Zeta, ZBase + 48)
					local P2, P3 = C12 + T, C12 - T
					buffer.writef64(Poly, Base + 96, P2 - math.floor(P2 * InvQVal) * ModQVal)
					buffer.writef64(Poly, Base + 112, P3 - math.floor(P3 * InvQVal) * ModQVal)
				end
			end
			do
				local Y0 = buffer.readf64(Zeta, ZBase + 0)
				local C01, C09 = buffer.readf64(Tmp, TBase + 8), buffer.readf64(Tmp, TBase + 72) * Y0
				C09, C01 = C01 - C09, C01 + C09
				local C03, C11 = buffer.readf64(Tmp, TBase + 24), buffer.readf64(Tmp, TBase + 88) * Y0
				C11, C03 = C03 - C11, C03 + C11
				local C05, C13 = buffer.readf64(Tmp, TBase + 40), buffer.readf64(Tmp, TBase + 104) * Y0
				C13, C05 = C05 - C13, C05 + C13
				local C07, C15 = buffer.readf64(Tmp, TBase + 56), buffer.readf64(Tmp, TBase + 120) * Y0
				C15, C07 = C07 - C15, C07 + C15
				do
					local Y1 = buffer.readf64(Zeta, ZBase + 8)
					local T = C05 * Y1; C05 = C01 - T; C01 += T
					T = C07 * Y1; C07 = C03 - T; C03 += T
					T = C03 * buffer.readf64(Zeta, ZBase + 24)
					local P0, P1 = C01 + T, C01 - T
					buffer.writef64(Poly, Base + 8, P0 - math.floor(P0 * InvQVal) * ModQVal)
					buffer.writef64(Poly, Base + 24, P1 - math.floor(P1 * InvQVal) * ModQVal)
					T = C07 * buffer.readf64(Zeta, ZBase + 32)
					local P2, P3 = C05 + T, C05 - T
					buffer.writef64(Poly, Base + 40, P2 - math.floor(P2 * InvQVal) * ModQVal)
					buffer.writef64(Poly, Base + 56, P3 - math.floor(P3 * InvQVal) * ModQVal)
				end
				do
					local Y2 = buffer.readf64(Zeta, ZBase + 16)
					local T = C13 * Y2; C13 = C09 - T; C09 += T
					T = C15 * Y2; C15 = C11 - T; C11 += T
					T = C11 * buffer.readf64(Zeta, ZBase + 40)
					local P0, P1 = C09 + T, C09 - T
					buffer.writef64(Poly, Base + 72, P0 - math.floor(P0 * InvQVal) * ModQVal)
					buffer.writef64(Poly, Base + 88, P1 - math.floor(P1 * InvQVal) * ModQVal)
					T = C15 * buffer.readf64(Zeta, ZBase + 48)
					local P2, P3 = C13 + T, C13 - T
					buffer.writef64(Poly, Base + 104, P2 - math.floor(P2 * InvQVal) * ModQVal)
					buffer.writef64(Poly, Base + 120, P3 - math.floor(P3 * InvQVal) * ModQVal)
				end
			end
		end
	end
end
-- stylua: ignore end

@native
local function InttVecCore(Poly: buffer, Count: number, ModQVal: number, InvQVal: number): ()
	local Zeta = ZETA_INV
	local Tmp = NTT_TMP
	for PolyIdx = 0, Count - 1 do
		local PolyBase = PolyIdx * 2048
		for Block = 0, 15 do
			local Base = PolyBase + Block * 128
			local TBase = Block * 128
			local ZBase = Block * 64
			local _ = buffer.readf64(Poly, Base)
			local _ = buffer.readf64(Poly, Base + 120)
			local _ = buffer.readf64(Tmp, TBase)
			local _ = buffer.readf64(Tmp, TBase + 120)
			local _ = buffer.readf64(Zeta, ZBase)
			local _ = buffer.readf64(Zeta, ZBase + 56)
			do
				local C00, C02 = buffer.readf64(Poly, Base + 0), buffer.readf64(Poly, Base + 16)
				C00, C02 = C00 + C02, (C00 - C02) * buffer.readf64(Zeta, ZBase + 0)
				local C04, C06 = buffer.readf64(Poly, Base + 32), buffer.readf64(Poly, Base + 48)
				C04, C06 = C04 + C06, (C04 - C06) * buffer.readf64(Zeta, ZBase + 8)
				local Y1 = buffer.readf64(Zeta, ZBase + 32)
				C00, C04 = C00 + C04, (C00 - C04) * Y1
				C02, C06 = C02 + C06, (C02 - C06) * Y1
				local C08, C10 = buffer.readf64(Poly, Base + 64), buffer.readf64(Poly, Base + 80)
				C08, C10 = C08 + C10, (C08 - C10) * buffer.readf64(Zeta, ZBase + 16)
				local C12, C14 = buffer.readf64(Poly, Base + 96), buffer.readf64(Poly, Base + 112)
				C12, C14 = C12 + C14, (C12 - C14) * buffer.readf64(Zeta, ZBase + 24)
				local Y2 = buffer.readf64(Zeta, ZBase + 40)
				C08, C12 = C08 + C12, (C08 - C12) * Y2
				C10, C14 = C10 + C14, (C10 - C14) * Y2
				local Y0, Y0I = buffer.readf64(Zeta, ZBase + 48), buffer.readf64(Zeta, ZBase + 56)
				local D0, S1, D1, S2, D2, S3, D3 =
					C00 - C08, C02 + C10, C02 - C10, C04 + C12, C04 - C12, C06 + C14, C06 - C14
				buffer.writef64(Tmp, TBase + 0, C00 + C08)
				buffer.writef64(Tmp, TBase + 64, D0 * Y0 - math.floor(D0 * Y0I) * ModQVal)
				buffer.writef64(Tmp, TBase + 16, S1 - math.floor(S1 * InvQVal) * ModQVal)
				buffer.writef64(Tmp, TBase + 80, D1 * Y0 - math.floor(D1 * Y0I) * ModQVal)
				buffer.writef64(Tmp, TBase + 32, S2 - math.floor(S2 * InvQVal) * ModQVal)
				buffer.writef64(Tmp, TBase + 96, D2 * Y0 - math.floor(D2 * Y0I) * ModQVal)
				buffer.writef64(Tmp, TBase + 48, S3 - math.floor(S3 * InvQVal) * ModQVal)
				buffer.writef64(Tmp, TBase + 112, D3 * Y0 - math.floor(D3 * Y0I) * ModQVal)
			end
			do
				local C01, C03 = buffer.readf64(Poly, Base + 8), buffer.readf64(Poly, Base + 24)
				C01, C03 = C01 + C03, (C01 - C03) * buffer.readf64(Zeta, ZBase + 0)
				local C05, C07 = buffer.readf64(Poly, Base + 40), buffer.readf64(Poly, Base + 56)
				C05, C07 = C05 + C07, (C05 - C07) * buffer.readf64(Zeta, ZBase + 8)
				local Y1 = buffer.readf64(Zeta, ZBase + 32)
				C01, C05 = C01 + C05, (C01 - C05) * Y1
				C03, C07 = C03 + C07, (C03 - C07) * Y1
				local C09, C11 = buffer.readf64(Poly, Base + 72), buffer.readf64(Poly, Base + 88)
				C09, C11 = C09 + C11, (C09 - C11) * buffer.readf64(Zeta, ZBase + 16)
				local C13, C15 = buffer.readf64(Poly, Base + 104), buffer.readf64(Poly, Base + 120)
				C13, C15 = C13 + C15, (C13 - C15) * buffer.readf64(Zeta, ZBase + 24)
				local Y2 = buffer.readf64(Zeta, ZBase + 40)
				C09, C13 = C09 + C13, (C09 - C13) * Y2
				C11, C15 = C11 + C15, (C11 - C15) * Y2
				local Y0, Y0I = buffer.readf64(Zeta, ZBase + 48), buffer.readf64(Zeta, ZBase + 56)
				local D0, S1, D1, S2, D2, S3, D3 =
					C01 - C09, C03 + C11, C03 - C11, C05 + C13, C05 - C13, C07 + C15, C07 - C15
				buffer.writef64(Tmp, TBase + 8, C01 + C09)
				buffer.writef64(Tmp, TBase + 72, D0 * Y0 - math.floor(D0 * Y0I) * ModQVal)
				buffer.writef64(Tmp, TBase + 24, S1 - math.floor(S1 * InvQVal) * ModQVal)
				buffer.writef64(Tmp, TBase + 88, D1 * Y0 - math.floor(D1 * Y0I) * ModQVal)
				buffer.writef64(Tmp, TBase + 40, S2 - math.floor(S2 * InvQVal) * ModQVal)
				buffer.writef64(Tmp, TBase + 104, D2 * Y0 - math.floor(D2 * Y0I) * ModQVal)
				buffer.writef64(Tmp, TBase + 56, S3 - math.floor(S3 * InvQVal) * ModQVal)
				buffer.writef64(Tmp, TBase + 120, D3 * Y0 - math.floor(D3 * Y0I) * ModQVal)
			end
		end
		for Group = 0, 15 do
			local TBase = Group * 8
			local Base = PolyBase + Group * 8
			local _ = buffer.readf64(Poly, Base)
			local _ = buffer.readf64(Poly, Base + 1920)
			local A00, A01, A02, A03 =
				buffer.readf64(Tmp, TBase + 0),
				buffer.readf64(Tmp, TBase + 128),
				buffer.readf64(Tmp, TBase + 256),
				buffer.readf64(Tmp, TBase + 384)
			local S00, D00, S01, D01 = A00 + A01, A00 - A01, A02 + A03, A02 - A03
			local C00 = S00 + S01
			local C01 = D00 * IZ15 + D01 * IZ14
			local C02 = (S00 - S01) * IZ07
			local C03 = D00 * IZ11 - D01 * IZ10

			local A04, A05, A06, A07 =
				buffer.readf64(Tmp, TBase + 512),
				buffer.readf64(Tmp, TBase + 640),
				buffer.readf64(Tmp, TBase + 768),
				buffer.readf64(Tmp, TBase + 896)
			local S02, D02, S03, D03 = A04 + A05, A04 - A05, A06 + A07, A06 - A07
			local C04 = S02 + S03
			local C05 = D02 * IZ13 + D03 * IZ12
			local C06 = (S02 - S03) * IZ06
			local C07 = D02 * IZ08 + D03 * IZ09

			local A08, A09, A10, A11 =
				buffer.readf64(Tmp, TBase + 1024),
				buffer.readf64(Tmp, TBase + 1152),
				buffer.readf64(Tmp, TBase + 1280),
				buffer.readf64(Tmp, TBase + 1408)
			local S04, D04, S05, D05 = A08 + A09, A08 - A09, A10 + A11, A10 - A11
			local C08 = S04 + S05
			local C09 = D04 * IZ11 + D05 * IZ10
			local C10 = (S04 - S05) * IZ05
			local C11 = D04 * IZ14 + D05 * IZ15

			local A12, A13, A14, A15 =
				buffer.readf64(Tmp, TBase + 1536),
				buffer.readf64(Tmp, TBase + 1664),
				buffer.readf64(Tmp, TBase + 1792),
				buffer.readf64(Tmp, TBase + 1920)
			local S06, D06, S07, D07 = A12 + A13, A12 - A13, A14 + A15, A14 - A15
			local C12 = S06 + S07
			local C13 = D06 * IZ09 + D07 * IZ08
			local C14 = (S06 - S07) * IZ04
			local C15 = -D06 * IZ13 + D07 * IZ12

			do
				local S0, D0 = C00 + C04, C00 - C04
				local S1, D1 = C08 + C12, C08 - C12
				local R0, R2 = S0 + S1, S0 - S1
				local K1, K2 = (D0 + D1) * IZ_SUM, (D0 - D1) * IZ_DIFF
				local R1, R3 = K1 + K2, K1 - K2
				buffer.writef64(Poly, Base + 0, R0 * INV_N - math.floor(R0 * INV_N_INVQ) * ModQVal)
				buffer.writef64(Poly, Base + 1024, R2 * IZ01_SCALED - math.floor(R2 * IZ01_SCALED_INVQ) * ModQVal)
				buffer.writef64(Poly, Base + 512, R1 - math.floor(R1 * InvQVal) * ModQVal)
				buffer.writef64(Poly, Base + 1536, R3 - math.floor(R3 * InvQVal) * ModQVal)
			end
			do
				local S0, D0 = C01 + C05, C01 - C05
				local S1, D1 = C09 + C13, C09 - C13
				local R0, R2 = S0 + S1, S0 - S1
				local K1, K2 = (D0 + D1) * IZ_SUM, (D0 - D1) * IZ_DIFF
				local R1, R3 = K1 + K2, K1 - K2
				buffer.writef64(Poly, Base + 128, R0 * INV_N - math.floor(R0 * INV_N_INVQ) * ModQVal)
				buffer.writef64(Poly, Base + 1152, R2 * IZ01_SCALED - math.floor(R2 * IZ01_SCALED_INVQ) * ModQVal)
				buffer.writef64(Poly, Base + 640, R1 - math.floor(R1 * InvQVal) * ModQVal)
				buffer.writef64(Poly, Base + 1664, R3 - math.floor(R3 * InvQVal) * ModQVal)
			end
			do
				local S0, D0 = C02 + C06, C02 - C06
				local S1, D1 = C10 + C14, C10 - C14
				local R0, R2 = S0 + S1, S0 - S1
				local K1, K2 = (D0 + D1) * IZ_SUM, (D0 - D1) * IZ_DIFF
				local R1, R3 = K1 + K2, K1 - K2
				buffer.writef64(Poly, Base + 256, R0 * INV_N - math.floor(R0 * INV_N_INVQ) * ModQVal)
				buffer.writef64(Poly, Base + 1280, R2 * IZ01_SCALED - math.floor(R2 * IZ01_SCALED_INVQ) * ModQVal)
				buffer.writef64(Poly, Base + 768, R1 - math.floor(R1 * InvQVal) * ModQVal)
				buffer.writef64(Poly, Base + 1792, R3 - math.floor(R3 * InvQVal) * ModQVal)
			end
			do
				local S0, D0 = C03 + C07, C03 - C07
				local S1, D1 = C11 + C15, C11 - C15
				local R0, R2 = S0 + S1, S0 - S1
				local K1, K2 = (D0 + D1) * IZ_SUM, (D0 - D1) * IZ_DIFF
				local R1, R3 = K1 + K2, K1 - K2
				buffer.writef64(Poly, Base + 384, R0 * INV_N - math.floor(R0 * INV_N_INVQ) * ModQVal)
				buffer.writef64(Poly, Base + 1408, R2 * IZ01_SCALED - math.floor(R2 * IZ01_SCALED_INVQ) * ModQVal)
				buffer.writef64(Poly, Base + 896, R1 - math.floor(R1 * InvQVal) * ModQVal)
				buffer.writef64(Poly, Base + 1920, R3 - math.floor(R3 * InvQVal) * ModQVal)
			end
		end
	end
end

-- stylua: ignore start
@native
local function DotMul2(F: buffer, G: buffer, H: buffer, ModQVal: number, InvQVal: number): ()
	local PolyZeta = POLY_ZETA
	for I = 0, 127 do
		local E0 = I * 16
		local Zeta = buffer.readf64(PolyZeta, I * 8)
		local F0, F1 = buffer.readf64(F, E0), buffer.readf64(F, E0 + 8)
		local G0, G1 = buffer.readf64(G, E0), buffer.readf64(G, E0 + 8)
		local S0, S1, Acc1 = F0 * G0, F1 * G1, F0 * G1 + F1 * G0
		F0 = buffer.readf64(F, E0 + 2048); F1 = buffer.readf64(F, E0 + 2056)
		G0 = buffer.readf64(G, E0 + 2048); G1 = buffer.readf64(G, E0 + 2056)
		S0 += F0 * G0; S1 += F1 * G1; Acc1 += F0 * G1 + F1 * G0
		local Acc0 = S0 + S1 * Zeta
		buffer.writef64(H, E0, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
		buffer.writef64(H, E0 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
	end
end

@native
local function DotMul3(F: buffer, G: buffer, H: buffer, ModQVal: number, InvQVal: number): ()
	local PolyZeta = POLY_ZETA
	for I = 0, 127 do
		local E0 = I * 16
		local E2 = E0 + 4096
		local Zeta = buffer.readf64(PolyZeta, I * 8)
		local F0, F1 = buffer.readf64(F, E0), buffer.readf64(F, E0 + 8)
		local G0, G1 = buffer.readf64(G, E0), buffer.readf64(G, E0 + 8)
		local S0, S1, Acc1 = F0 * G0, F1 * G1, F0 * G1 + F1 * G0
		F0 = buffer.readf64(F, E0 + 2048); F1 = buffer.readf64(F, E0 + 2056)
		G0 = buffer.readf64(G, E0 + 2048); G1 = buffer.readf64(G, E0 + 2056)
		S0 += F0 * G0; S1 += F1 * G1; Acc1 += F0 * G1 + F1 * G0
		F0 = buffer.readf64(F, E2); F1 = buffer.readf64(F, E2 + 8)
		G0 = buffer.readf64(G, E2); G1 = buffer.readf64(G, E2 + 8)
		S0 += F0 * G0; S1 += F1 * G1; Acc1 += F0 * G1 + F1 * G0
		local Acc0 = S0 + S1 * Zeta
		buffer.writef64(H, E0, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
		buffer.writef64(H, E0 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
	end
end

@native
local function DotMul4(F: buffer, G: buffer, H: buffer, ModQVal: number, InvQVal: number): ()
	local PolyZeta = POLY_ZETA
	for I = 0, 127 do
		local E0 = I * 16
		local E2 = E0 + 4096
		local Zeta = buffer.readf64(PolyZeta, I * 8)
		local F0, F1 = buffer.readf64(F, E0), buffer.readf64(F, E0 + 8)
		local G0, G1 = buffer.readf64(G, E0), buffer.readf64(G, E0 + 8)
		local S0, S1, Acc1 = F0 * G0, F1 * G1, F0 * G1 + F1 * G0
		F0 = buffer.readf64(F, E0 + 2048); F1 = buffer.readf64(F, E0 + 2056)
		G0 = buffer.readf64(G, E0 + 2048); G1 = buffer.readf64(G, E0 + 2056)
		S0 += F0 * G0; S1 += F1 * G1; Acc1 += F0 * G1 + F1 * G0
		F0 = buffer.readf64(F, E2); F1 = buffer.readf64(F, E2 + 8)
		G0 = buffer.readf64(G, E2); G1 = buffer.readf64(G, E2 + 8)
		S0 += F0 * G0; S1 += F1 * G1; Acc1 += F0 * G1 + F1 * G0
		F0 = buffer.readf64(F, E2 + 2048); F1 = buffer.readf64(F, E2 + 2056)
		G0 = buffer.readf64(G, E2 + 2048); G1 = buffer.readf64(G, E2 + 2056)
		S0 += F0 * G0; S1 += F1 * G1; Acc1 += F0 * G1 + F1 * G0
		local Acc0 = S0 + S1 * Zeta
		buffer.writef64(H, E0, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
		buffer.writef64(H, E0 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
	end
end

@native
local function MatrixAccumulate2(A: buffer, G: buffer, H: buffer, ModQVal: number, InvQVal: number): ()
	local PolyZeta = POLY_ZETA
	for I = 0, 127 do
		local E0 = I * 16
		local A0 = I * 64
		local Zeta = buffer.readf64(PolyZeta, I * 8)
		local G00, G10 = buffer.readf64(G, E0), buffer.readf64(G, E0 + 8)
		local G01, G11 = buffer.readf64(G, E0 + 2048), buffer.readf64(G, E0 + 2056)
		local _ = buffer.readf64(A, A0)
		local _ = buffer.readf64(A, A0 + 56)
		local _ = buffer.readf64(H, E0)
		local _ = buffer.readf64(H, E0 + 2056)
		do
			local F0, F1 = buffer.readf64(A, A0 + 0), buffer.readf64(A, A0 + 32)
			local S0, S1, Acc1 = buffer.readf64(H, E0) + F0 * G00, F1 * G10, buffer.readf64(H, E0 + 8) + F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 8); F1 = buffer.readf64(A, A0 + 40)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E0, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E0 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(A, A0 + 16), buffer.readf64(A, A0 + 48)
			local S0, S1, Acc1 = buffer.readf64(H, E0 + 2048) + F0 * G00, F1 * G10, buffer.readf64(H, E0 + 2056) + F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 24); F1 = buffer.readf64(A, A0 + 56)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E0 + 2048, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E0 + 2056, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
	end
end

@native
local function MatrixAccumulate3(A: buffer, G: buffer, H: buffer, ModQVal: number, InvQVal: number): ()
	local PolyZeta = POLY_ZETA
	for I = 0, 127 do
		local E0 = I * 16
		local E2 = E0 + 4096
		local A0 = I * 144
		local Zeta = buffer.readf64(PolyZeta, I * 8)
		local G00, G10 = buffer.readf64(G, E0), buffer.readf64(G, E0 + 8)
		local G01, G11 = buffer.readf64(G, E0 + 2048), buffer.readf64(G, E0 + 2056)
		local G02, G12 = buffer.readf64(G, E2), buffer.readf64(G, E2 + 8)
		local _ = buffer.readf64(A, A0)
		local _ = buffer.readf64(A, A0 + 136)
		local _ = buffer.readf64(H, E0)
		local _ = buffer.readf64(H, E0 + 2056)
		local _ = buffer.readf64(H, E2)
		local _ = buffer.readf64(H, E2 + 8)
		do
			local F0, F1 = buffer.readf64(A, A0 + 0), buffer.readf64(A, A0 + 72)
			local S0, S1, Acc1 = buffer.readf64(H, E0) + F0 * G00, F1 * G10, buffer.readf64(H, E0 + 8) + F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 8); F1 = buffer.readf64(A, A0 + 80)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 16); F1 = buffer.readf64(A, A0 + 88)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E0, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E0 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(A, A0 + 24), buffer.readf64(A, A0 + 96)
			local S0, S1, Acc1 = buffer.readf64(H, E0 + 2048) + F0 * G00, F1 * G10, buffer.readf64(H, E0 + 2056) + F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 32); F1 = buffer.readf64(A, A0 + 104)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 40); F1 = buffer.readf64(A, A0 + 112)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E0 + 2048, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E0 + 2056, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(A, A0 + 48), buffer.readf64(A, A0 + 120)
			local S0, S1, Acc1 = buffer.readf64(H, E2) + F0 * G00, F1 * G10, buffer.readf64(H, E2 + 8) + F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 56); F1 = buffer.readf64(A, A0 + 128)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 64); F1 = buffer.readf64(A, A0 + 136)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E2, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E2 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
	end
end

@native
local function MatrixAccumulate4(A: buffer, G: buffer, H: buffer, ModQVal: number, InvQVal: number): ()
	local PolyZeta = POLY_ZETA
	for I = 0, 127 do
		local E0 = I * 16
		local E2 = E0 + 4096
		local A0 = I * 256
		local Zeta = buffer.readf64(PolyZeta, I * 8)
		local G00, G10 = buffer.readf64(G, E0), buffer.readf64(G, E0 + 8)
		local G01, G11 = buffer.readf64(G, E0 + 2048), buffer.readf64(G, E0 + 2056)
		local G02, G12 = buffer.readf64(G, E2), buffer.readf64(G, E2 + 8)
		local G03, G13 = buffer.readf64(G, E2 + 2048), buffer.readf64(G, E2 + 2056)
		local _ = buffer.readf64(A, A0)
		local _ = buffer.readf64(A, A0 + 248)
		local _ = buffer.readf64(H, E0)
		local _ = buffer.readf64(H, E0 + 2056)
		local _ = buffer.readf64(H, E2)
		local _ = buffer.readf64(H, E2 + 2056)
		do
			local F0, F1 = buffer.readf64(A, A0 + 0), buffer.readf64(A, A0 + 128)
			local S0, S1, Acc1 = buffer.readf64(H, E0) + F0 * G00, F1 * G10, buffer.readf64(H, E0 + 8) + F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 8); F1 = buffer.readf64(A, A0 + 136)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 16); F1 = buffer.readf64(A, A0 + 144)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			F0 = buffer.readf64(A, A0 + 24); F1 = buffer.readf64(A, A0 + 152)
			S0 += F0 * G03; S1 += F1 * G13; Acc1 += F0 * G13 + F1 * G03
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E0, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E0 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(A, A0 + 32), buffer.readf64(A, A0 + 160)
			local S0, S1, Acc1 = buffer.readf64(H, E0 + 2048) + F0 * G00, F1 * G10, buffer.readf64(H, E0 + 2056) + F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 40); F1 = buffer.readf64(A, A0 + 168)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 48); F1 = buffer.readf64(A, A0 + 176)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			F0 = buffer.readf64(A, A0 + 56); F1 = buffer.readf64(A, A0 + 184)
			S0 += F0 * G03; S1 += F1 * G13; Acc1 += F0 * G13 + F1 * G03
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E0 + 2048, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E0 + 2056, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(A, A0 + 64), buffer.readf64(A, A0 + 192)
			local S0, S1, Acc1 = buffer.readf64(H, E2) + F0 * G00, F1 * G10, buffer.readf64(H, E2 + 8) + F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 72); F1 = buffer.readf64(A, A0 + 200)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 80); F1 = buffer.readf64(A, A0 + 208)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			F0 = buffer.readf64(A, A0 + 88); F1 = buffer.readf64(A, A0 + 216)
			S0 += F0 * G03; S1 += F1 * G13; Acc1 += F0 * G13 + F1 * G03
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E2, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E2 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(A, A0 + 96), buffer.readf64(A, A0 + 224)
			local S0, S1, Acc1 = buffer.readf64(H, E2 + 2048) + F0 * G00, F1 * G10, buffer.readf64(H, E2 + 2056) + F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 104); F1 = buffer.readf64(A, A0 + 232)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 112); F1 = buffer.readf64(A, A0 + 240)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			F0 = buffer.readf64(A, A0 + 120); F1 = buffer.readf64(A, A0 + 248)
			S0 += F0 * G03; S1 += F1 * G13; Acc1 += F0 * G13 + F1 * G03
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E2 + 2048, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E2 + 2056, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
	end
end

@native
local function MatrixMulAndDot2(A: buffer, T: buffer, G: buffer, H: buffer, V: buffer, ModQVal: number, InvQVal: number): ()
	local PolyZeta = POLY_ZETA
	for I = 0, 127 do
		local E0 = I * 16
		local A0 = I * 64
		local Zeta = buffer.readf64(PolyZeta, I * 8)
		local G00, G10 = buffer.readf64(G, E0), buffer.readf64(G, E0 + 8)
		local G01, G11 = buffer.readf64(G, E0 + 2048), buffer.readf64(G, E0 + 2056)
		local _ = buffer.readf64(A, A0)
		local _ = buffer.readf64(A, A0 + 56)
		local _ = buffer.readf64(H, E0)
		local _ = buffer.readf64(H, E0 + 2056)
		do
			local F0, F1 = buffer.readf64(A, A0 + 0), buffer.readf64(A, A0 + 32)
			local S0, S1, Acc1 = F0 * G00, F1 * G10, F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 16); F1 = buffer.readf64(A, A0 + 48)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E0, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E0 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(A, A0 + 8), buffer.readf64(A, A0 + 40)
			local S0, S1, Acc1 = F0 * G00, F1 * G10, F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 24); F1 = buffer.readf64(A, A0 + 56)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E0 + 2048, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E0 + 2056, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(T, E0), buffer.readf64(T, E0 + 8)
			local S0, S1, Acc1 = F0 * G00, F1 * G10, F0 * G10 + F1 * G00
			F0 = buffer.readf64(T, E0 + 2048); F1 = buffer.readf64(T, E0 + 2056)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(V, E0, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(V, E0 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
	end
end

@native
local function MatrixMulAndDot3(A: buffer, T: buffer, G: buffer, H: buffer, V: buffer, ModQVal: number, InvQVal: number): ()
	local PolyZeta = POLY_ZETA
	for I = 0, 127 do
		local E0 = I * 16
		local E2 = E0 + 4096
		local A0 = I * 144
		local Zeta = buffer.readf64(PolyZeta, I * 8)
		local G00, G10 = buffer.readf64(G, E0), buffer.readf64(G, E0 + 8)
		local G01, G11 = buffer.readf64(G, E0 + 2048), buffer.readf64(G, E0 + 2056)
		local G02, G12 = buffer.readf64(G, E2), buffer.readf64(G, E2 + 8)
		local _ = buffer.readf64(A, A0)
		local _ = buffer.readf64(A, A0 + 136)
		local _ = buffer.readf64(H, E0)
		local _ = buffer.readf64(H, E0 + 2056)
		local _ = buffer.readf64(H, E2)
		local _ = buffer.readf64(H, E2 + 8)
		do
			local F0, F1 = buffer.readf64(A, A0 + 0), buffer.readf64(A, A0 + 72)
			local S0, S1, Acc1 = F0 * G00, F1 * G10, F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 24); F1 = buffer.readf64(A, A0 + 96)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 48); F1 = buffer.readf64(A, A0 + 120)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E0, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E0 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(A, A0 + 8), buffer.readf64(A, A0 + 80)
			local S0, S1, Acc1 = F0 * G00, F1 * G10, F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 32); F1 = buffer.readf64(A, A0 + 104)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 56); F1 = buffer.readf64(A, A0 + 128)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E0 + 2048, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E0 + 2056, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(A, A0 + 16), buffer.readf64(A, A0 + 88)
			local S0, S1, Acc1 = F0 * G00, F1 * G10, F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 40); F1 = buffer.readf64(A, A0 + 112)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 64); F1 = buffer.readf64(A, A0 + 136)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E2, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E2 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(T, E0), buffer.readf64(T, E0 + 8)
			local S0, S1, Acc1 = F0 * G00, F1 * G10, F0 * G10 + F1 * G00
			F0 = buffer.readf64(T, E0 + 2048); F1 = buffer.readf64(T, E0 + 2056)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(T, E2); F1 = buffer.readf64(T, E2 + 8)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(V, E0, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(V, E0 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
	end
end

@native
local function MatrixMulAndDot4(A: buffer, T: buffer, G: buffer, H: buffer, V: buffer, ModQVal: number, InvQVal: number): ()
	local PolyZeta = POLY_ZETA
	for I = 0, 127 do
		local E0 = I * 16
		local E2 = E0 + 4096
		local A0 = I * 256
		local Zeta = buffer.readf64(PolyZeta, I * 8)
		local G00, G10 = buffer.readf64(G, E0), buffer.readf64(G, E0 + 8)
		local G01, G11 = buffer.readf64(G, E0 + 2048), buffer.readf64(G, E0 + 2056)
		local G02, G12 = buffer.readf64(G, E2), buffer.readf64(G, E2 + 8)
		local G03, G13 = buffer.readf64(G, E2 + 2048), buffer.readf64(G, E2 + 2056)
		local _ = buffer.readf64(A, A0)
		local _ = buffer.readf64(A, A0 + 248)
		local _ = buffer.readf64(H, E0)
		local _ = buffer.readf64(H, E0 + 2056)
		local _ = buffer.readf64(H, E2)
		local _ = buffer.readf64(H, E2 + 2056)
		do
			local F0, F1 = buffer.readf64(A, A0 + 0), buffer.readf64(A, A0 + 128)
			local S0, S1, Acc1 = F0 * G00, F1 * G10, F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 32); F1 = buffer.readf64(A, A0 + 160)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 64); F1 = buffer.readf64(A, A0 + 192)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			F0 = buffer.readf64(A, A0 + 96); F1 = buffer.readf64(A, A0 + 224)
			S0 += F0 * G03; S1 += F1 * G13; Acc1 += F0 * G13 + F1 * G03
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E0, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E0 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(A, A0 + 8), buffer.readf64(A, A0 + 136)
			local S0, S1, Acc1 = F0 * G00, F1 * G10, F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 40); F1 = buffer.readf64(A, A0 + 168)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 72); F1 = buffer.readf64(A, A0 + 200)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			F0 = buffer.readf64(A, A0 + 104); F1 = buffer.readf64(A, A0 + 232)
			S0 += F0 * G03; S1 += F1 * G13; Acc1 += F0 * G13 + F1 * G03
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E0 + 2048, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E0 + 2056, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(A, A0 + 16), buffer.readf64(A, A0 + 144)
			local S0, S1, Acc1 = F0 * G00, F1 * G10, F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 48); F1 = buffer.readf64(A, A0 + 176)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 80); F1 = buffer.readf64(A, A0 + 208)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			F0 = buffer.readf64(A, A0 + 112); F1 = buffer.readf64(A, A0 + 240)
			S0 += F0 * G03; S1 += F1 * G13; Acc1 += F0 * G13 + F1 * G03
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E2, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E2 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(A, A0 + 24), buffer.readf64(A, A0 + 152)
			local S0, S1, Acc1 = F0 * G00, F1 * G10, F0 * G10 + F1 * G00
			F0 = buffer.readf64(A, A0 + 56); F1 = buffer.readf64(A, A0 + 184)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(A, A0 + 88); F1 = buffer.readf64(A, A0 + 216)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			F0 = buffer.readf64(A, A0 + 120); F1 = buffer.readf64(A, A0 + 248)
			S0 += F0 * G03; S1 += F1 * G13; Acc1 += F0 * G13 + F1 * G03
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(H, E2 + 2048, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(H, E2 + 2056, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
		do
			local F0, F1 = buffer.readf64(T, E0), buffer.readf64(T, E0 + 8)
			local S0, S1, Acc1 = F0 * G00, F1 * G10, F0 * G10 + F1 * G00
			F0 = buffer.readf64(T, E0 + 2048); F1 = buffer.readf64(T, E0 + 2056)
			S0 += F0 * G01; S1 += F1 * G11; Acc1 += F0 * G11 + F1 * G01
			F0 = buffer.readf64(T, E2); F1 = buffer.readf64(T, E2 + 8)
			S0 += F0 * G02; S1 += F1 * G12; Acc1 += F0 * G12 + F1 * G02
			F0 = buffer.readf64(T, E2 + 2048); F1 = buffer.readf64(T, E2 + 2056)
			S0 += F0 * G03; S1 += F1 * G13; Acc1 += F0 * G13 + F1 * G03
			local Acc0 = S0 + S1 * Zeta
			buffer.writef64(V, E0, Acc0 - math.floor(Acc0 * InvQVal) * ModQVal)
			buffer.writef64(V, E0 + 8, Acc1 - math.floor(Acc1 * InvQVal) * ModQVal)
		end
	end
end
-- stylua: ignore end

local Ntt = {}

function Ntt.NttVec(Poly: buffer, Count: number): ()
	NttVecCore(Poly, Count, Q, INV_Q)
end

function Ntt.InttVec(Poly: buffer, Count: number): ()
	InttVecCore(Poly, Count, Q, INV_Q)
end

function Ntt.DotMul(F: buffer, G: buffer, K: number, H: buffer): ()
	if K == 2 then
		DotMul2(F, G, H, Q, INV_Q)
	elseif K == 3 then
		DotMul3(F, G, H, Q, INV_Q)
	else
		DotMul4(F, G, H, Q, INV_Q)
	end
end

function Ntt.MatrixAccumulate(A: buffer, G: buffer, H: buffer, K: number): ()
	if K == 2 then
		MatrixAccumulate2(A, G, H, Q, INV_Q)
	elseif K == 3 then
		MatrixAccumulate3(A, G, H, Q, INV_Q)
	else
		MatrixAccumulate4(A, G, H, Q, INV_Q)
	end
end

function Ntt.MatrixMulAndDot(A: buffer, T: buffer, G: buffer, H: buffer, V: buffer, K: number): ()
	if K == 2 then
		MatrixMulAndDot2(A, T, G, H, V, Q, INV_Q)
	elseif K == 3 then
		MatrixMulAndDot3(A, T, G, H, V, Q, INV_Q)
	else
		MatrixMulAndDot4(A, T, G, H, V, Q, INV_Q)
	end
end

function Ntt.ClearCaches(): ()
	buffer.fill(NTT_TMP, 0, 0)
end

return table.freeze(Ntt)
