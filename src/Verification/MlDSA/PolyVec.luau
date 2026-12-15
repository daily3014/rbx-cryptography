--[=[
	Vector operations on degree-255 polynomials

	Works on vectors of polynomials including matrix multiplication,
	NTT transforms, and encoding/decoding for ML-DSA.

	Example usage:
		local Vec = buffer.create(4 * 256 * 8) -- 4 polynomials
		local TooLarge = PolyVec.InfinityNormExceeds(Vec, 4, 130994)
		PolyVec.ForwardNTT(Vec, 4)
--]=]

--!strict
--!optimize 2

local NTT = require("./NTT")
local InverseNTTProduct = NTT.InverseNTTProduct
local InverseNTTProductCentered = NTT.InverseNTTProductCentered

local Q = 8380417
local INV_Q = 1 / Q
local N = 256
local POLY_SIZE = N * 4
local GAMMA2_88 = 95232

local PolyVec = {}

local function Unmasked32(R: number): number
	local B = bit32.rshift(R + 127, 7)
	return bit32.rshift(bit32.bor(bit32.bor(bit32.lshift(B, 10) + B, 0) + 2097152, 0), 22)
end

local function Unmasked88(R: number): number
	local B = bit32.rshift(R + 127, 7)
	local B1025 = bit32.bor(bit32.lshift(B, 10) + B, 0)
	local Prod = bit32.bor(bit32.bor(bit32.lshift(B1025, 3) + bit32.lshift(B1025, 1), 0) + B1025, 0)
	return bit32.rshift(bit32.bor(Prod + 8388608, 0), 24)
end

local function Center32(Unmasked: number): number
	return bit32.bor(bit32.lshift(Unmasked, 19) - bit32.lshift(Unmasked, 9), 0)
end

local function Center88(Unmasked: number): number
	local U3 = bit32.bor(bit32.lshift(Unmasked, 1) + Unmasked, 0)
	local U93 = bit32.bor(bit32.lshift(U3, 5) - U3, 0)
	return bit32.lshift(U93, 11)
end

local function HighBits32(R: number): number
	return bit32.band(Unmasked32(R), 15)
end

local function HighBits88(R: number): number
	local Unmasked = Unmasked88(R)
	return bit32.band(Unmasked, bit32.arshift(Unmasked - 44, 31))
end

local function AddModQ(A: number, B: number): number
	local Difference = bit32.bor(bit32.bor(A + B, 0) - Q, 0)
	return bit32.bor(bit32.band(bit32.arshift(Difference, 31), Q) + Difference, 0)
end

local function SubtractModQ(A: number, B: number): number
	local Difference = bit32.bor(A - B, 0)
	return bit32.bor(bit32.band(bit32.arshift(Difference, 31), Q) + Difference, 0)
end

function PolyVec.ForwardNTT(Vec: buffer, K: number): ()
	NTT.ForwardNTTVec(Vec, Vec, K)
end

function PolyVec.ForwardNTTInto(Src: buffer, Dst: buffer, K: number): ()
	NTT.ForwardNTTVec(Src, Dst, K)
end

function PolyVec.InverseNTTProduct(Factor: buffer, Source: buffer, Destination: buffer, K: number): ()
	NTT.InverseNTTProductVec(Factor, Source, Destination, K)
end

function PolyVec.InverseNTT(Vec: buffer, K: number): ()
	NTT.InverseNTTVec(Vec, K)
end

@native
local function MatrixMultiply4(A: buffer, B: buffer, C: buffer, ModQVal: number, InvQVal: number): ()
	for E = 0, 2040, 8 do
		local E2 = E + 4096
		local B0 = buffer.readf64(B, E)
		local B1 = buffer.readf64(B, E + 2048)
		local B2 = buffer.readf64(B, E2)
		local B3 = buffer.readf64(B, E2 + 2048)
		local ABase = E * 16
		local _ = buffer.readf64(A, ABase) -- every "local _" read in this file places a bounds check up front
		local _ = buffer.readf64(A, ABase + 120)
		local _ = buffer.readf64(C, E)
		local _ = buffer.readf64(C, E + 2048)
		local _ = buffer.readf64(C, E2)
		local _ = buffer.readf64(C, E2 + 2048)
		do
			local Acc = (buffer.readf64(A, ABase + 0) * B0 + buffer.readf64(A, ABase + 8) * B1)
				+ (buffer.readf64(A, ABase + 16) * B2 + buffer.readf64(A, ABase + 24) * B3)
			buffer.writef64(C, E, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 32) * B0 + buffer.readf64(A, ABase + 40) * B1)
				+ (buffer.readf64(A, ABase + 48) * B2 + buffer.readf64(A, ABase + 56) * B3)
			buffer.writef64(C, E + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 64) * B0 + buffer.readf64(A, ABase + 72) * B1)
				+ (buffer.readf64(A, ABase + 80) * B2 + buffer.readf64(A, ABase + 88) * B3)
			buffer.writef64(C, E2, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 96) * B0 + buffer.readf64(A, ABase + 104) * B1)
				+ (buffer.readf64(A, ABase + 112) * B2 + buffer.readf64(A, ABase + 120) * B3)
			buffer.writef64(C, E2 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
	end
end

@native
local function MatrixMultiply5(A: buffer, B: buffer, C: buffer, ModQVal: number, InvQVal: number): ()
	for E = 0, 2040, 8 do
		local E2 = E + 4096
		local E4 = E + 8192
		local B0 = buffer.readf64(B, E)
		local B1 = buffer.readf64(B, E + 2048)
		local B2 = buffer.readf64(B, E2)
		local B3 = buffer.readf64(B, E2 + 2048)
		local B4 = buffer.readf64(B, E4)
		local ABase = E * 30
		local _ = buffer.readf64(A, ABase)
		local _ = buffer.readf64(A, ABase + 232)
		local _ = buffer.readf64(C, E)
		local _ = buffer.readf64(C, E + 2048)
		local _ = buffer.readf64(C, E2)
		local _ = buffer.readf64(C, E2 + 2048)
		local _ = buffer.readf64(C, E4)
		local _ = buffer.readf64(C, E4 + 2048)
		do
			local Acc = (buffer.readf64(A, ABase + 0) * B0 + buffer.readf64(A, ABase + 8) * B1)
				+ (buffer.readf64(A, ABase + 16) * B2 + buffer.readf64(A, ABase + 24) * B3)
				+ buffer.readf64(A, ABase + 32) * B4
			buffer.writef64(C, E, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 40) * B0 + buffer.readf64(A, ABase + 48) * B1)
				+ (buffer.readf64(A, ABase + 56) * B2 + buffer.readf64(A, ABase + 64) * B3)
				+ buffer.readf64(A, ABase + 72) * B4
			buffer.writef64(C, E + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 80) * B0 + buffer.readf64(A, ABase + 88) * B1)
				+ (buffer.readf64(A, ABase + 96) * B2 + buffer.readf64(A, ABase + 104) * B3)
				+ buffer.readf64(A, ABase + 112) * B4
			buffer.writef64(C, E2, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 120) * B0 + buffer.readf64(A, ABase + 128) * B1)
				+ (buffer.readf64(A, ABase + 136) * B2 + buffer.readf64(A, ABase + 144) * B3)
				+ buffer.readf64(A, ABase + 152) * B4
			buffer.writef64(C, E2 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 160) * B0 + buffer.readf64(A, ABase + 168) * B1)
				+ (buffer.readf64(A, ABase + 176) * B2 + buffer.readf64(A, ABase + 184) * B3)
				+ buffer.readf64(A, ABase + 192) * B4
			buffer.writef64(C, E4, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 200) * B0 + buffer.readf64(A, ABase + 208) * B1)
				+ (buffer.readf64(A, ABase + 216) * B2 + buffer.readf64(A, ABase + 224) * B3)
				+ buffer.readf64(A, ABase + 232) * B4
			buffer.writef64(C, E4 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
	end
end

@native
local function MatrixMultiply7(A: buffer, B: buffer, C: buffer, ModQVal: number, InvQVal: number): ()
	for E = 0, 2040, 8 do
		local E2 = E + 4096
		local E4 = E + 8192
		local E6 = E + 12288
		local B0 = buffer.readf64(B, E)
		local B1 = buffer.readf64(B, E + 2048)
		local B2 = buffer.readf64(B, E2)
		local B3 = buffer.readf64(B, E2 + 2048)
		local B4 = buffer.readf64(B, E4)
		local B5 = buffer.readf64(B, E4 + 2048)
		local B6 = buffer.readf64(B, E6)
		local ABase = E * 56
		local _ = buffer.readf64(A, ABase)
		local _ = buffer.readf64(A, ABase + 440)
		local _ = buffer.readf64(C, E)
		local _ = buffer.readf64(C, E + 2048)
		local _ = buffer.readf64(C, E2)
		local _ = buffer.readf64(C, E2 + 2048)
		local _ = buffer.readf64(C, E4)
		local _ = buffer.readf64(C, E4 + 2048)
		local _ = buffer.readf64(C, E6)
		local _ = buffer.readf64(C, E6 + 2048)
		do
			local Acc = (buffer.readf64(A, ABase + 0) * B0 + buffer.readf64(A, ABase + 8) * B1)
				+ (buffer.readf64(A, ABase + 16) * B2 + buffer.readf64(A, ABase + 24) * B3)
				+ (buffer.readf64(A, ABase + 32) * B4 + buffer.readf64(A, ABase + 40) * B5)
				+ buffer.readf64(A, ABase + 48) * B6
			buffer.writef64(C, E, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 56) * B0 + buffer.readf64(A, ABase + 64) * B1)
				+ (buffer.readf64(A, ABase + 72) * B2 + buffer.readf64(A, ABase + 80) * B3)
				+ (buffer.readf64(A, ABase + 88) * B4 + buffer.readf64(A, ABase + 96) * B5)
				+ buffer.readf64(A, ABase + 104) * B6
			buffer.writef64(C, E + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 112) * B0 + buffer.readf64(A, ABase + 120) * B1)
				+ (buffer.readf64(A, ABase + 128) * B2 + buffer.readf64(A, ABase + 136) * B3)
				+ (buffer.readf64(A, ABase + 144) * B4 + buffer.readf64(A, ABase + 152) * B5)
				+ buffer.readf64(A, ABase + 160) * B6
			buffer.writef64(C, E2, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 168) * B0 + buffer.readf64(A, ABase + 176) * B1)
				+ (buffer.readf64(A, ABase + 184) * B2 + buffer.readf64(A, ABase + 192) * B3)
				+ (buffer.readf64(A, ABase + 200) * B4 + buffer.readf64(A, ABase + 208) * B5)
				+ buffer.readf64(A, ABase + 216) * B6
			buffer.writef64(C, E2 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 224) * B0 + buffer.readf64(A, ABase + 232) * B1)
				+ (buffer.readf64(A, ABase + 240) * B2 + buffer.readf64(A, ABase + 248) * B3)
				+ (buffer.readf64(A, ABase + 256) * B4 + buffer.readf64(A, ABase + 264) * B5)
				+ buffer.readf64(A, ABase + 272) * B6
			buffer.writef64(C, E4, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 280) * B0 + buffer.readf64(A, ABase + 288) * B1)
				+ (buffer.readf64(A, ABase + 296) * B2 + buffer.readf64(A, ABase + 304) * B3)
				+ (buffer.readf64(A, ABase + 312) * B4 + buffer.readf64(A, ABase + 320) * B5)
				+ buffer.readf64(A, ABase + 328) * B6
			buffer.writef64(C, E4 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 336) * B0 + buffer.readf64(A, ABase + 344) * B1)
				+ (buffer.readf64(A, ABase + 352) * B2 + buffer.readf64(A, ABase + 360) * B3)
				+ (buffer.readf64(A, ABase + 368) * B4 + buffer.readf64(A, ABase + 376) * B5)
				+ buffer.readf64(A, ABase + 384) * B6
			buffer.writef64(C, E6, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 392) * B0 + buffer.readf64(A, ABase + 400) * B1)
				+ (buffer.readf64(A, ABase + 408) * B2 + buffer.readf64(A, ABase + 416) * B3)
				+ (buffer.readf64(A, ABase + 424) * B4 + buffer.readf64(A, ABase + 432) * B5)
				+ buffer.readf64(A, ABase + 440) * B6
			buffer.writef64(C, E6 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
	end
end

@native
local function MatrixMultiplySubtract4(
	A: buffer,
	B: buffer,
	Challenge: buffer,
	T1: buffer,
	C: buffer,
	ModQVal: number,
	InvQVal: number
): ()
	for E = 0, 2040, 8 do
		local E2 = E + 4096
		local B0 = buffer.readf64(B, E)
		local B1 = buffer.readf64(B, E + 2048)
		local B2 = buffer.readf64(B, E2)
		local B3 = buffer.readf64(B, E2 + 2048)
		local Factor = buffer.readf64(Challenge, E)
		local ABase = E * 16
		local _ = buffer.readf64(A, ABase)
		local _ = buffer.readf64(A, ABase + 120)
		local _ = buffer.readf64(T1, E)
		local _ = buffer.readf64(T1, E + 2048)
		local _ = buffer.readf64(T1, E2)
		local _ = buffer.readf64(T1, E2 + 2048)
		local _ = buffer.readf64(C, E)
		local _ = buffer.readf64(C, E + 2048)
		local _ = buffer.readf64(C, E2)
		local _ = buffer.readf64(C, E2 + 2048)
		do
			local Acc = (buffer.readf64(A, ABase + 0) * B0 + buffer.readf64(A, ABase + 8) * B1)
				+ (buffer.readf64(A, ABase + 16) * B2 + buffer.readf64(A, ABase + 24) * B3)
				- Factor * buffer.readf64(T1, E)
			buffer.writef64(C, E, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 32) * B0 + buffer.readf64(A, ABase + 40) * B1)
				+ (buffer.readf64(A, ABase + 48) * B2 + buffer.readf64(A, ABase + 56) * B3)
				- Factor * buffer.readf64(T1, E + 2048)
			buffer.writef64(C, E + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 64) * B0 + buffer.readf64(A, ABase + 72) * B1)
				+ (buffer.readf64(A, ABase + 80) * B2 + buffer.readf64(A, ABase + 88) * B3)
				- Factor * buffer.readf64(T1, E2)
			buffer.writef64(C, E2, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 96) * B0 + buffer.readf64(A, ABase + 104) * B1)
				+ (buffer.readf64(A, ABase + 112) * B2 + buffer.readf64(A, ABase + 120) * B3)
				- Factor * buffer.readf64(T1, E2 + 2048)
			buffer.writef64(C, E2 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
	end
end

@native
local function MatrixMultiplySubtract5(
	A: buffer,
	B: buffer,
	Challenge: buffer,
	T1: buffer,
	C: buffer,
	ModQVal: number,
	InvQVal: number
): ()
	for E = 0, 2040, 8 do
		local E2 = E + 4096
		local E4 = E + 8192
		local B0 = buffer.readf64(B, E)
		local B1 = buffer.readf64(B, E + 2048)
		local B2 = buffer.readf64(B, E2)
		local B3 = buffer.readf64(B, E2 + 2048)
		local B4 = buffer.readf64(B, E4)
		local Factor = buffer.readf64(Challenge, E)
		local ABase = E * 30
		local _ = buffer.readf64(A, ABase)
		local _ = buffer.readf64(A, ABase + 232)
		local _ = buffer.readf64(T1, E)
		local _ = buffer.readf64(T1, E + 2048)
		local _ = buffer.readf64(T1, E2)
		local _ = buffer.readf64(T1, E2 + 2048)
		local _ = buffer.readf64(T1, E4)
		local _ = buffer.readf64(T1, E4 + 2048)
		local _ = buffer.readf64(C, E)
		local _ = buffer.readf64(C, E + 2048)
		local _ = buffer.readf64(C, E2)
		local _ = buffer.readf64(C, E2 + 2048)
		local _ = buffer.readf64(C, E4)
		local _ = buffer.readf64(C, E4 + 2048)
		do
			local Acc = (buffer.readf64(A, ABase + 0) * B0 + buffer.readf64(A, ABase + 8) * B1)
				+ (buffer.readf64(A, ABase + 16) * B2 + buffer.readf64(A, ABase + 24) * B3)
				+ (buffer.readf64(A, ABase + 32) * B4 - Factor * buffer.readf64(T1, E))
			buffer.writef64(C, E, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 40) * B0 + buffer.readf64(A, ABase + 48) * B1)
				+ (buffer.readf64(A, ABase + 56) * B2 + buffer.readf64(A, ABase + 64) * B3)
				+ (buffer.readf64(A, ABase + 72) * B4 - Factor * buffer.readf64(T1, E + 2048))
			buffer.writef64(C, E + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 80) * B0 + buffer.readf64(A, ABase + 88) * B1)
				+ (buffer.readf64(A, ABase + 96) * B2 + buffer.readf64(A, ABase + 104) * B3)
				+ (buffer.readf64(A, ABase + 112) * B4 - Factor * buffer.readf64(T1, E2))
			buffer.writef64(C, E2, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 120) * B0 + buffer.readf64(A, ABase + 128) * B1)
				+ (buffer.readf64(A, ABase + 136) * B2 + buffer.readf64(A, ABase + 144) * B3)
				+ (buffer.readf64(A, ABase + 152) * B4 - Factor * buffer.readf64(T1, E2 + 2048))
			buffer.writef64(C, E2 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 160) * B0 + buffer.readf64(A, ABase + 168) * B1)
				+ (buffer.readf64(A, ABase + 176) * B2 + buffer.readf64(A, ABase + 184) * B3)
				+ (buffer.readf64(A, ABase + 192) * B4 - Factor * buffer.readf64(T1, E4))
			buffer.writef64(C, E4, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 200) * B0 + buffer.readf64(A, ABase + 208) * B1)
				+ (buffer.readf64(A, ABase + 216) * B2 + buffer.readf64(A, ABase + 224) * B3)
				+ (buffer.readf64(A, ABase + 232) * B4 - Factor * buffer.readf64(T1, E4 + 2048))
			buffer.writef64(C, E4 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
	end
end

@native
local function MatrixMultiplySubtract7(
	A: buffer,
	B: buffer,
	Challenge: buffer,
	T1: buffer,
	C: buffer,
	ModQVal: number,
	InvQVal: number
): ()
	for E = 0, 2040, 8 do
		local E2 = E + 4096
		local E4 = E + 8192
		local E6 = E + 12288
		local B0 = buffer.readf64(B, E)
		local B1 = buffer.readf64(B, E + 2048)
		local B2 = buffer.readf64(B, E2)
		local B3 = buffer.readf64(B, E2 + 2048)
		local B4 = buffer.readf64(B, E4)
		local B5 = buffer.readf64(B, E4 + 2048)
		local B6 = buffer.readf64(B, E6)
		local Factor = buffer.readf64(Challenge, E)
		local ABase = E * 56
		local _ = buffer.readf64(A, ABase)
		local _ = buffer.readf64(A, ABase + 440)
		local _ = buffer.readf64(T1, E)
		local _ = buffer.readf64(T1, E + 2048)
		local _ = buffer.readf64(T1, E2)
		local _ = buffer.readf64(T1, E2 + 2048)
		local _ = buffer.readf64(T1, E4)
		local _ = buffer.readf64(T1, E4 + 2048)
		local _ = buffer.readf64(T1, E6)
		local _ = buffer.readf64(T1, E6 + 2048)
		local _ = buffer.readf64(C, E)
		local _ = buffer.readf64(C, E + 2048)
		local _ = buffer.readf64(C, E2)
		local _ = buffer.readf64(C, E2 + 2048)
		local _ = buffer.readf64(C, E4)
		local _ = buffer.readf64(C, E4 + 2048)
		local _ = buffer.readf64(C, E6)
		local _ = buffer.readf64(C, E6 + 2048)
		do
			local Acc = (buffer.readf64(A, ABase + 0) * B0 + buffer.readf64(A, ABase + 8) * B1)
				+ (buffer.readf64(A, ABase + 16) * B2 + buffer.readf64(A, ABase + 24) * B3)
				+ (buffer.readf64(A, ABase + 32) * B4 + buffer.readf64(A, ABase + 40) * B5)
				+ (buffer.readf64(A, ABase + 48) * B6 - Factor * buffer.readf64(T1, E))
			buffer.writef64(C, E, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 56) * B0 + buffer.readf64(A, ABase + 64) * B1)
				+ (buffer.readf64(A, ABase + 72) * B2 + buffer.readf64(A, ABase + 80) * B3)
				+ (buffer.readf64(A, ABase + 88) * B4 + buffer.readf64(A, ABase + 96) * B5)
				+ (buffer.readf64(A, ABase + 104) * B6 - Factor * buffer.readf64(T1, E + 2048))
			buffer.writef64(C, E + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 112) * B0 + buffer.readf64(A, ABase + 120) * B1)
				+ (buffer.readf64(A, ABase + 128) * B2 + buffer.readf64(A, ABase + 136) * B3)
				+ (buffer.readf64(A, ABase + 144) * B4 + buffer.readf64(A, ABase + 152) * B5)
				+ (buffer.readf64(A, ABase + 160) * B6 - Factor * buffer.readf64(T1, E2))
			buffer.writef64(C, E2, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 168) * B0 + buffer.readf64(A, ABase + 176) * B1)
				+ (buffer.readf64(A, ABase + 184) * B2 + buffer.readf64(A, ABase + 192) * B3)
				+ (buffer.readf64(A, ABase + 200) * B4 + buffer.readf64(A, ABase + 208) * B5)
				+ (buffer.readf64(A, ABase + 216) * B6 - Factor * buffer.readf64(T1, E2 + 2048))
			buffer.writef64(C, E2 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 224) * B0 + buffer.readf64(A, ABase + 232) * B1)
				+ (buffer.readf64(A, ABase + 240) * B2 + buffer.readf64(A, ABase + 248) * B3)
				+ (buffer.readf64(A, ABase + 256) * B4 + buffer.readf64(A, ABase + 264) * B5)
				+ (buffer.readf64(A, ABase + 272) * B6 - Factor * buffer.readf64(T1, E4))
			buffer.writef64(C, E4, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 280) * B0 + buffer.readf64(A, ABase + 288) * B1)
				+ (buffer.readf64(A, ABase + 296) * B2 + buffer.readf64(A, ABase + 304) * B3)
				+ (buffer.readf64(A, ABase + 312) * B4 + buffer.readf64(A, ABase + 320) * B5)
				+ (buffer.readf64(A, ABase + 328) * B6 - Factor * buffer.readf64(T1, E4 + 2048))
			buffer.writef64(C, E4 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 336) * B0 + buffer.readf64(A, ABase + 344) * B1)
				+ (buffer.readf64(A, ABase + 352) * B2 + buffer.readf64(A, ABase + 360) * B3)
				+ (buffer.readf64(A, ABase + 368) * B4 + buffer.readf64(A, ABase + 376) * B5)
				+ (buffer.readf64(A, ABase + 384) * B6 - Factor * buffer.readf64(T1, E6))
			buffer.writef64(C, E6, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
		do
			local Acc = (buffer.readf64(A, ABase + 392) * B0 + buffer.readf64(A, ABase + 400) * B1)
				+ (buffer.readf64(A, ABase + 408) * B2 + buffer.readf64(A, ABase + 416) * B3)
				+ (buffer.readf64(A, ABase + 424) * B4 + buffer.readf64(A, ABase + 432) * B5)
				+ (buffer.readf64(A, ABase + 440) * B6 - Factor * buffer.readf64(T1, E6 + 2048))
			buffer.writef64(C, E6 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal)
		end
	end
end

function PolyVec.MatrixMultiply(A: buffer, B: buffer, C: buffer, L: number): ()
	if L == 4 then
		MatrixMultiply4(A, B, C, Q, INV_Q)
	elseif L == 5 then
		MatrixMultiply5(A, B, C, Q, INV_Q)
	else
		MatrixMultiply7(A, B, C, Q, INV_Q)
	end
end

function PolyVec.MatrixMultiplySubtract(A: buffer, B: buffer, Challenge: buffer, T1: buffer, C: buffer, L: number): ()
	if L == 4 then
		MatrixMultiplySubtract4(A, B, Challenge, T1, C, Q, INV_Q)
	elseif L == 5 then
		MatrixMultiplySubtract5(A, B, Challenge, T1, C, Q, INV_Q)
	else
		MatrixMultiplySubtract7(A, B, Challenge, T1, C, Q, INV_Q)
	end
end

@native
function PolyVec.Power2RoundSum(T: buffer, S2: buffer, T1: buffer, T0: buffer, K: number): ()
	for Offset = 0, K * POLY_SIZE - 16, 16 do
		local _ = buffer.readu32(T, Offset)
		local _ = buffer.readu32(T, Offset + 12)
		local _ = buffer.readu32(S2, Offset)
		local _ = buffer.readu32(S2, Offset + 12)
		local _ = buffer.readu32(T1, Offset)
		local _ = buffer.readu32(T1, Offset + 12)
		local _ = buffer.readu32(T0, Offset)
		local _ = buffer.readu32(T0, Offset + 12)
		do
			local Sum = AddModQ(buffer.readu32(T, Offset), buffer.readu32(S2, Offset))
			local High = bit32.rshift(Sum + 4095, 13)
			buffer.writeu32(T1, Offset, High)
			buffer.writeu32(T0, Offset, SubtractModQ(Sum, bit32.lshift(High, 13)))
		end
		do
			local Sum = AddModQ(buffer.readu32(T, Offset + 4), buffer.readu32(S2, Offset + 4))
			local High = bit32.rshift(Sum + 4095, 13)
			buffer.writeu32(T1, Offset + 4, High)
			buffer.writeu32(T0, Offset + 4, SubtractModQ(Sum, bit32.lshift(High, 13)))
		end
		do
			local Sum = AddModQ(buffer.readu32(T, Offset + 8), buffer.readu32(S2, Offset + 8))
			local High = bit32.rshift(Sum + 4095, 13)
			buffer.writeu32(T1, Offset + 8, High)
			buffer.writeu32(T0, Offset + 8, SubtractModQ(Sum, bit32.lshift(High, 13)))
		end
		do
			local Sum = AddModQ(buffer.readu32(T, Offset + 12), buffer.readu32(S2, Offset + 12))
			local High = bit32.rshift(Sum + 4095, 13)
			buffer.writeu32(T1, Offset + 12, High)
			buffer.writeu32(T0, Offset + 12, SubtractModQ(Sum, bit32.lshift(High, 13)))
		end
	end
end

@native
function PolyVec.InfinityNormExceeds(Vec: buffer, K: number, Bound: number): boolean
	local Lower = Bound
	local Upper = Q - Bound + 1
	local Exceeds = 0
	for Offset = 0, K * POLY_SIZE - 64, 64 do
		local _ = buffer.readu32(Vec, Offset)
		local _ = buffer.readu32(Vec, Offset + 60)
		local LowerU = bit32.bor(Lower, 0)
		local UpperU = bit32.bor(Upper, 0)
		local V = buffer.readu32(Vec, Offset)
		local E = bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0))
		V = buffer.readu32(Vec, Offset + 4)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 8)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 12)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 16)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 20)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 24)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 28)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 32)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 36)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 40)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 44)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 48)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 52)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 56)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		V = buffer.readu32(Vec, Offset + 60)
		E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU, 0), bit32.bor(V - UpperU, 0)))
		Exceeds = bit32.bor(Exceeds, E)
	end
	return bit32.btest(Exceeds, 0x80000000)
end

@native
local function AddExceedsPoly(Y: buffer, Z: buffer, PolyOffset: number, Lower: number, Upper: number): boolean
	local Exceeds = 0
	for Offset = PolyOffset, PolyOffset + POLY_SIZE - 32, 32 do
		local _ = buffer.readu32(Y, Offset)
		local _ = buffer.readu32(Y, Offset + 28)
		local _ = buffer.readu32(Z, Offset)
		local _ = buffer.readu32(Z, Offset + 28)
		local LowerU = bit32.bor(Lower, 0)
		local UpperU = bit32.bor(Upper, 0)
		local S = AddModQ(buffer.readu32(Y, Offset), buffer.readu32(Z, Offset))
		buffer.writeu32(Z, Offset, S)
		local E = bit32.bxor(bit32.bor(S - LowerU, 0), bit32.bor(S - UpperU, 0))
		S = AddModQ(buffer.readu32(Y, Offset + 4), buffer.readu32(Z, Offset + 4))
		buffer.writeu32(Z, Offset + 4, S)
		E = bit32.bor(E, bit32.bxor(bit32.bor(S - LowerU, 0), bit32.bor(S - UpperU, 0)))
		S = AddModQ(buffer.readu32(Y, Offset + 8), buffer.readu32(Z, Offset + 8))
		buffer.writeu32(Z, Offset + 8, S)
		E = bit32.bor(E, bit32.bxor(bit32.bor(S - LowerU, 0), bit32.bor(S - UpperU, 0)))
		S = AddModQ(buffer.readu32(Y, Offset + 12), buffer.readu32(Z, Offset + 12))
		buffer.writeu32(Z, Offset + 12, S)
		E = bit32.bor(E, bit32.bxor(bit32.bor(S - LowerU, 0), bit32.bor(S - UpperU, 0)))
		S = AddModQ(buffer.readu32(Y, Offset + 16), buffer.readu32(Z, Offset + 16))
		buffer.writeu32(Z, Offset + 16, S)
		E = bit32.bor(E, bit32.bxor(bit32.bor(S - LowerU, 0), bit32.bor(S - UpperU, 0)))
		S = AddModQ(buffer.readu32(Y, Offset + 20), buffer.readu32(Z, Offset + 20))
		buffer.writeu32(Z, Offset + 20, S)
		E = bit32.bor(E, bit32.bxor(bit32.bor(S - LowerU, 0), bit32.bor(S - UpperU, 0)))
		S = AddModQ(buffer.readu32(Y, Offset + 24), buffer.readu32(Z, Offset + 24))
		buffer.writeu32(Z, Offset + 24, S)
		E = bit32.bor(E, bit32.bxor(bit32.bor(S - LowerU, 0), bit32.bor(S - UpperU, 0)))
		S = AddModQ(buffer.readu32(Y, Offset + 28), buffer.readu32(Z, Offset + 28))
		buffer.writeu32(Z, Offset + 28, S)
		E = bit32.bor(E, bit32.bxor(bit32.bor(S - LowerU, 0), bit32.bor(S - UpperU, 0)))
		Exceeds = bit32.bor(Exceeds, E)
	end
	return bit32.btest(Exceeds, 0x80000000)
end

function PolyVec.InverseNTTProductAddExceeds(
	Factor: buffer,
	Source: buffer,
	Y: buffer,
	Z: buffer,
	L: number,
	Bound: number
): boolean
	local Upper = Q - Bound + 1
	for I = 0, L - 1 do
		local PolyOffset = I * POLY_SIZE
		InverseNTTProduct(Factor, Source, I * 2048, Z, PolyOffset)
		if AddExceedsPoly(Y, Z, PolyOffset, Bound, Upper) then
			return true
		end
	end
	return false
end

@native
local function SubtractLowBitsExceedsPoly(W0: buffer, Product: buffer, PolyOffset: number, Limit: number): boolean
	local Exceeds = 0
	for Offset = PolyOffset, PolyOffset + POLY_SIZE - 32, 32 do
		local _ = buffer.readu32(W0, Offset)
		local _ = buffer.readu32(W0, Offset + 28)
		local _ = buffer.readu32(Product, Offset)
		local _ = buffer.readu32(Product, Offset + 28)
		local LimitU = bit32.bor(Limit, 0)
		local SpanU = bit32.lshift(LimitU, 1)
		local E = 0
		do
			local U = bit32.bor(buffer.readu32(W0, Offset) - buffer.readu32(Product, Offset), 0)
			buffer.writeu32(Product, Offset, U)
			local S = bit32.bor(U + LimitU, 0)
			E = bit32.bor(S, bit32.bor(SpanU - S, 0))
		end
		do
			local U = bit32.bor(buffer.readu32(W0, Offset + 4) - buffer.readu32(Product, Offset + 4), 0)
			buffer.writeu32(Product, Offset + 4, U)
			local S = bit32.bor(U + LimitU, 0)
			E = bit32.bor(E, S, bit32.bor(SpanU - S, 0))
		end
		do
			local U = bit32.bor(buffer.readu32(W0, Offset + 8) - buffer.readu32(Product, Offset + 8), 0)
			buffer.writeu32(Product, Offset + 8, U)
			local S = bit32.bor(U + LimitU, 0)
			E = bit32.bor(E, S, bit32.bor(SpanU - S, 0))
		end
		do
			local U = bit32.bor(buffer.readu32(W0, Offset + 12) - buffer.readu32(Product, Offset + 12), 0)
			buffer.writeu32(Product, Offset + 12, U)
			local S = bit32.bor(U + LimitU, 0)
			E = bit32.bor(E, S, bit32.bor(SpanU - S, 0))
		end
		do
			local U = bit32.bor(buffer.readu32(W0, Offset + 16) - buffer.readu32(Product, Offset + 16), 0)
			buffer.writeu32(Product, Offset + 16, U)
			local S = bit32.bor(U + LimitU, 0)
			E = bit32.bor(E, S, bit32.bor(SpanU - S, 0))
		end
		do
			local U = bit32.bor(buffer.readu32(W0, Offset + 20) - buffer.readu32(Product, Offset + 20), 0)
			buffer.writeu32(Product, Offset + 20, U)
			local S = bit32.bor(U + LimitU, 0)
			E = bit32.bor(E, S, bit32.bor(SpanU - S, 0))
		end
		do
			local U = bit32.bor(buffer.readu32(W0, Offset + 24) - buffer.readu32(Product, Offset + 24), 0)
			buffer.writeu32(Product, Offset + 24, U)
			local S = bit32.bor(U + LimitU, 0)
			E = bit32.bor(E, S, bit32.bor(SpanU - S, 0))
		end
		do
			local U = bit32.bor(buffer.readu32(W0, Offset + 28) - buffer.readu32(Product, Offset + 28), 0)
			buffer.writeu32(Product, Offset + 28, U)
			local S = bit32.bor(U + LimitU, 0)
			E = bit32.bor(E, S, bit32.bor(SpanU - S, 0))
		end
		Exceeds = bit32.bor(Exceeds, E)
	end
	return bit32.btest(Exceeds, 0x80000000)
end

function PolyVec.InverseNTTProductSubtractLowBitsExceeds(
	Factor: buffer,
	Source: buffer,
	W0: buffer,
	R: buffer,
	K: number,
	Bound: number
): boolean
	local Limit = Bound - 1
	for I = 0, K - 1 do
		local PolyOffset = I * POLY_SIZE
		InverseNTTProductCentered(Factor, Source, I * 2048, R, PolyOffset)
		if SubtractLowBitsExceedsPoly(W0, R, PolyOffset, Limit) then
			return true
		end
	end
	return false
end

@native
local function MakeHints88Poly(
	R: buffer,
	Product: buffer,
	PolyOffset: number,
	W1Packed: buffer,
	W1PolyOffset: number,
	Hints: buffer,
	HintPolyOffset: number
): (boolean, number)
	local Exceeds = 0
	local Count = 0
	for Group = 0, 63 do
		local ROff = PolyOffset + Group * 16
		local POff = Group * 16
		local W1Off = W1PolyOffset + Group * 3
		local _ = buffer.readu32(R, ROff)
		local _ = buffer.readu32(R, ROff + 12)
		local _ = buffer.readu32(Product, POff)
		local _ = buffer.readu32(Product, POff + 12)
		local W1 = bit32.bor(buffer.readu16(W1Packed, W1Off), bit32.lshift(buffer.readu8(W1Packed, W1Off + 2), 16))
		local E = 0
		local HintsWord = 0
		local GroupCount = 0

		do
			local Ct = buffer.readu32(Product, POff)
			local S = bit32.bor(Ct + 95231, 0)
			E = bit32.bor(S, bit32.bor(190462 - S, 0))
			local V = bit32.bor(buffer.readu32(R, ROff) + Ct, 0)
			local Hint = bit32.rshift(
				bit32.bor(
					bit32.bor(95232 - V, 0),
					bit32.bor(bit32.bor(V + 95231, 0) + bit32.rshift(bit32.band(W1, 63) - 1, 31), 0)
				),
				31
			)
			HintsWord = Hint
			GroupCount = Hint
		end
		do
			local Ct = buffer.readu32(Product, POff + 4)
			local S = bit32.bor(Ct + 95231, 0)
			E = bit32.bor(E, S, bit32.bor(190462 - S, 0))
			local V = bit32.bor(buffer.readu32(R, ROff + 4) + Ct, 0)
			local Hint = bit32.rshift(
				bit32.bor(
					bit32.bor(95232 - V, 0),
					bit32.bor(bit32.bor(V + 95231, 0) + bit32.rshift(bit32.band(bit32.rshift(W1, 6), 63) - 1, 31), 0)
				),
				31
			)
			HintsWord = bit32.bor(HintsWord, bit32.lshift(Hint, 8))
			GroupCount = bit32.bor(GroupCount + Hint, 0)
		end
		do
			local Ct = buffer.readu32(Product, POff + 8)
			local S = bit32.bor(Ct + 95231, 0)
			E = bit32.bor(E, S, bit32.bor(190462 - S, 0))
			local V = bit32.bor(buffer.readu32(R, ROff + 8) + Ct, 0)
			local Hint = bit32.rshift(
				bit32.bor(
					bit32.bor(95232 - V, 0),
					bit32.bor(bit32.bor(V + 95231, 0) + bit32.rshift(bit32.band(bit32.rshift(W1, 12), 63) - 1, 31), 0)
				),
				31
			)
			HintsWord = bit32.bor(HintsWord, bit32.lshift(Hint, 16))
			GroupCount = bit32.bor(GroupCount + Hint, 0)
		end
		do
			local Ct = buffer.readu32(Product, POff + 12)
			local S = bit32.bor(Ct + 95231, 0)
			Exceeds = bit32.bor(Exceeds, E, S, bit32.bor(190462 - S, 0))
			local V = bit32.bor(buffer.readu32(R, ROff + 12) + Ct, 0)
			local Hint = bit32.rshift(
				bit32.bor(
					bit32.bor(95232 - V, 0),
					bit32.bor(bit32.bor(V + 95231, 0) + bit32.rshift(bit32.rshift(W1, 18) - 1, 31), 0)
				),
				31
			)
			HintsWord = bit32.bor(HintsWord, bit32.lshift(Hint, 24))
			GroupCount = bit32.bor(GroupCount + Hint, 0)
		end

		buffer.writeu32(Hints, HintPolyOffset + Group * 4, HintsWord)
		Count += GroupCount
	end
	return bit32.btest(Exceeds, 0x80000000), Count
end

@native
local function MakeHints32Poly(
	R: buffer,
	Product: buffer,
	PolyOffset: number,
	W1Packed: buffer,
	W1PolyOffset: number,
	Hints: buffer,
	HintPolyOffset: number
): (boolean, number)
	local Exceeds = 0
	local Count = 0
	for Group = 0, 63 do
		local ROff = PolyOffset + Group * 16
		local POff = Group * 16
		local _ = buffer.readu32(R, ROff)
		local _ = buffer.readu32(R, ROff + 12)
		local _ = buffer.readu32(Product, POff)
		local _ = buffer.readu32(Product, POff + 12)
		local W1 = buffer.readu16(W1Packed, W1PolyOffset + Group * 2)
		local E = 0
		local HintsWord = 0
		local GroupCount = 0

		do
			local Ct = buffer.readu32(Product, POff)
			local S = bit32.bor(Ct + 261887, 0)
			E = bit32.bor(S, bit32.bor(523774 - S, 0))
			local V = bit32.bor(buffer.readu32(R, ROff) + Ct, 0)
			local Hint = bit32.rshift(
				bit32.bor(
					bit32.bor(261888 - V, 0),
					bit32.bor(bit32.bor(V + 261887, 0) + bit32.rshift(bit32.band(W1, 15) - 1, 31), 0)
				),
				31
			)
			HintsWord = Hint
			GroupCount = Hint
		end
		do
			local Ct = buffer.readu32(Product, POff + 4)
			local S = bit32.bor(Ct + 261887, 0)
			E = bit32.bor(E, S, bit32.bor(523774 - S, 0))
			local V = bit32.bor(buffer.readu32(R, ROff + 4) + Ct, 0)
			local Hint = bit32.rshift(
				bit32.bor(
					bit32.bor(261888 - V, 0),
					bit32.bor(bit32.bor(V + 261887, 0) + bit32.rshift(bit32.band(bit32.rshift(W1, 4), 15) - 1, 31), 0)
				),
				31
			)
			HintsWord = bit32.bor(HintsWord, bit32.lshift(Hint, 8))
			GroupCount = bit32.bor(GroupCount + Hint, 0)
		end
		do
			local Ct = buffer.readu32(Product, POff + 8)
			local S = bit32.bor(Ct + 261887, 0)
			E = bit32.bor(E, S, bit32.bor(523774 - S, 0))
			local V = bit32.bor(buffer.readu32(R, ROff + 8) + Ct, 0)
			local Hint = bit32.rshift(
				bit32.bor(
					bit32.bor(261888 - V, 0),
					bit32.bor(bit32.bor(V + 261887, 0) + bit32.rshift(bit32.band(bit32.rshift(W1, 8), 15) - 1, 31), 0)
				),
				31
			)
			HintsWord = bit32.bor(HintsWord, bit32.lshift(Hint, 16))
			GroupCount = bit32.bor(GroupCount + Hint, 0)
		end
		do
			local Ct = buffer.readu32(Product, POff + 12)
			local S = bit32.bor(Ct + 261887, 0)
			Exceeds = bit32.bor(Exceeds, E, S, bit32.bor(523774 - S, 0))
			local V = bit32.bor(buffer.readu32(R, ROff + 12) + Ct, 0)
			local Hint = bit32.rshift(
				bit32.bor(
					bit32.bor(261888 - V, 0),
					bit32.bor(bit32.bor(V + 261887, 0) + bit32.rshift(bit32.rshift(W1, 12) - 1, 31), 0)
				),
				31
			)
			HintsWord = bit32.bor(HintsWord, bit32.lshift(Hint, 24))
			GroupCount = bit32.bor(GroupCount + Hint, 0)
		end

		buffer.writeu32(Hints, HintPolyOffset + Group * 4, HintsWord)
		Count += GroupCount
	end
	return bit32.btest(Exceeds, 0x80000000), Count
end

function PolyVec.InverseNTTProductMakeHints(
	Factor: buffer,
	Source: buffer,
	R: buffer,
	Product: buffer,
	W1Packed: buffer,
	W1Offset: number,
	Hints: buffer,
	K: number,
	Gamma2: number,
	Omega: number
): boolean
	local Total = 0
	if Gamma2 == GAMMA2_88 then
		for I = 0, K - 1 do
			InverseNTTProductCentered(Factor, Source, I * 2048, Product, 0)
			local Exceeds, Count =
				MakeHints88Poly(R, Product, I * POLY_SIZE, W1Packed, W1Offset + I * 192, Hints, I * N)
			Total += Count
			if Exceeds or Total > Omega then
				return false
			end
		end
	else
		for I = 0, K - 1 do
			InverseNTTProductCentered(Factor, Source, I * 2048, Product, 0)
			local Exceeds, Count =
				MakeHints32Poly(R, Product, I * POLY_SIZE, W1Packed, W1Offset + I * 128, Hints, I * N)
			Total += Count
			if Exceeds or Total > Omega then
				return false
			end
		end
	end
	return true
end

@native
function PolyVec.DecomposeEncode(W: buffer, K: number, Gamma2: number, Output: buffer, OutputOffset: number): ()
	if Gamma2 == GAMMA2_88 then
		for Group = 0, K * 64 - 1 do
			local In = Group * 16
			local _ = buffer.readu32(W, In)
			local _ = buffer.readu32(W, In + 12)
			local Packed = 0
			do
				local R = buffer.readu32(W, In)
				local U = Unmasked88(R)
				local T = bit32.bor(R - Center88(U), 0)
				local Mask = bit32.arshift(U - 44, 31)
				Packed = bit32.band(U, Mask)
				buffer.writeu32(W, In, bit32.bor(bit32.bor(T - 1, 0) - Mask, 0))
			end
			do
				local R = buffer.readu32(W, In + 4)
				local U = Unmasked88(R)
				local T = bit32.bor(R - Center88(U), 0)
				local Mask = bit32.arshift(U - 44, 31)
				Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, Mask), 6))
				buffer.writeu32(W, In + 4, bit32.bor(bit32.bor(T - 1, 0) - Mask, 0))
			end
			do
				local R = buffer.readu32(W, In + 8)
				local U = Unmasked88(R)
				local T = bit32.bor(R - Center88(U), 0)
				local Mask = bit32.arshift(U - 44, 31)
				Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, Mask), 12))
				buffer.writeu32(W, In + 8, bit32.bor(bit32.bor(T - 1, 0) - Mask, 0))
			end
			do
				local R = buffer.readu32(W, In + 12)
				local U = Unmasked88(R)
				local T = bit32.bor(R - Center88(U), 0)
				local Mask = bit32.arshift(U - 44, 31)
				Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, Mask), 18))
				buffer.writeu32(W, In + 12, bit32.bor(bit32.bor(T - 1, 0) - Mask, 0))
			end
			local Out = OutputOffset + Group * 3
			buffer.writeu16(Output, Out, Packed)
			buffer.writeu8(Output, Out + 2, bit32.rshift(Packed, 16))
		end
	else
		for Group = 0, K * 32 - 1 do
			local In = Group * 32
			local _ = buffer.readu32(W, In)
			local _ = buffer.readu32(W, In + 28)
			local Packed = 0
			do
				local R = buffer.readu32(W, In)
				local U = Unmasked32(R)
				Packed = bit32.band(U, 15)
				buffer.writeu32(W, In, bit32.bor(bit32.bor(R - Center32(U), 0) - bit32.rshift(U, 4), 0))
			end
			do
				local R = buffer.readu32(W, In + 4)
				local U = Unmasked32(R)
				Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 4))
				buffer.writeu32(W, In + 4, bit32.bor(bit32.bor(R - Center32(U), 0) - bit32.rshift(U, 4), 0))
			end
			do
				local R = buffer.readu32(W, In + 8)
				local U = Unmasked32(R)
				Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 8))
				buffer.writeu32(W, In + 8, bit32.bor(bit32.bor(R - Center32(U), 0) - bit32.rshift(U, 4), 0))
			end
			do
				local R = buffer.readu32(W, In + 12)
				local U = Unmasked32(R)
				Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 12))
				buffer.writeu32(W, In + 12, bit32.bor(bit32.bor(R - Center32(U), 0) - bit32.rshift(U, 4), 0))
			end
			do
				local R = buffer.readu32(W, In + 16)
				local U = Unmasked32(R)
				Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 16))
				buffer.writeu32(W, In + 16, bit32.bor(bit32.bor(R - Center32(U), 0) - bit32.rshift(U, 4), 0))
			end
			do
				local R = buffer.readu32(W, In + 20)
				local U = Unmasked32(R)
				Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 20))
				buffer.writeu32(W, In + 20, bit32.bor(bit32.bor(R - Center32(U), 0) - bit32.rshift(U, 4), 0))
			end
			do
				local R = buffer.readu32(W, In + 24)
				local U = Unmasked32(R)
				Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 24))
				buffer.writeu32(W, In + 24, bit32.bor(bit32.bor(R - Center32(U), 0) - bit32.rshift(U, 4), 0))
			end
			do
				local R = buffer.readu32(W, In + 28)
				local U = Unmasked32(R)
				Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 28))
				buffer.writeu32(W, In + 28, bit32.bor(bit32.bor(R - Center32(U), 0) - bit32.rshift(U, 4), 0))
			end
			buffer.writeu32(Output, OutputOffset + Group * 4, Packed)
		end
	end
end

@native
function PolyVec.HighBitsEncode(W: buffer, K: number, Gamma2: number, Output: buffer, OutputOffset: number): ()
	if Gamma2 == GAMMA2_88 then
		for Group = 0, K * 64 - 1 do
			local In = Group * 16
			local _ = buffer.readu32(W, In)
			local _ = buffer.readu32(W, In + 12)
			local Packed = bit32.bor(
				HighBits88(buffer.readu32(W, In)),
				bit32.lshift(HighBits88(buffer.readu32(W, In + 4)), 6),
				bit32.lshift(HighBits88(buffer.readu32(W, In + 8)), 12),
				bit32.lshift(HighBits88(buffer.readu32(W, In + 12)), 18)
			)
			local Out = OutputOffset + Group * 3
			buffer.writeu16(Output, Out, Packed)
			buffer.writeu8(Output, Out + 2, bit32.rshift(Packed, 16))
		end
	else
		for Group = 0, K * 32 - 1 do
			local In = Group * 32
			local _ = buffer.readu32(W, In)
			local _ = buffer.readu32(W, In + 28)
			local Low = bit32.bor(
				HighBits32(buffer.readu32(W, In)),
				bit32.lshift(HighBits32(buffer.readu32(W, In + 4)), 4),
				bit32.lshift(HighBits32(buffer.readu32(W, In + 8)), 8),
				bit32.lshift(HighBits32(buffer.readu32(W, In + 12)), 12)
			)
			local High = bit32.bor(
				bit32.lshift(HighBits32(buffer.readu32(W, In + 16)), 16),
				bit32.lshift(HighBits32(buffer.readu32(W, In + 20)), 20),
				bit32.lshift(HighBits32(buffer.readu32(W, In + 24)), 24),
				bit32.lshift(HighBits32(buffer.readu32(W, In + 28)), 28)
			)
			buffer.writeu32(Output, OutputOffset + Group * 4, bit32.bor(Low, High))
		end
	end
end

@native
function PolyVec.ApplyHintsEncode(
	Sig: buffer,
	HintOffset: number,
	W: buffer,
	K: number,
	Gamma2: number,
	Omega: number,
	Output: buffer,
	OutputOffset: number
): ()
	local Idx = 0
	if Gamma2 == GAMMA2_88 then
		for I = 0, K - 1 do
			local Till = buffer.readu8(Sig, HintOffset + Omega + I)
			local PolyBase = I * 1024
			local OutPolyBase = OutputOffset + I * 192
			for SigOff = HintOffset + Idx, HintOffset + Till - 1 do
				local Pos = buffer.readu8(Sig, SigOff)
				local R = buffer.readu32(W, bit32.bor(bit32.bor(PolyBase, 0) + bit32.lshift(Pos, 2), 0))
				local Unmasked = Unmasked88(R)
				local H1 = bit32.band(Unmasked, bit32.arshift(Unmasked - 44, 31))
				local Positive = bit32.rshift(Center88(Unmasked) - R, 31)
				local Delta = bit32.bor(bit32.lshift(Positive, 1) - 1, 0)
				local NewH1 = bit32.bor(H1 + Delta, 0)
				NewH1 = bit32.bor(bit32.band(bit32.arshift(NewH1, 31), 44) + NewH1, 0)
				NewH1 = bit32.band(NewH1, bit32.arshift(NewH1 - 44, 31))
				local G = bit32.rshift(Pos, 2)
				local GroupBase = bit32.bor(bit32.bor(OutPolyBase, 0) + bit32.bor(bit32.lshift(G, 1) + G, 0), 0)
				local Lane = bit32.band(Pos, 3)
				local Shift = bit32.lshift(bit32.bor(bit32.lshift(Lane, 1) + Lane, 0), 1)
				local Packed =
					bit32.bor(buffer.readu16(Output, GroupBase), bit32.lshift(buffer.readu8(Output, GroupBase + 2), 16))
				Packed = bit32.bor(bit32.band(Packed, bit32.bnot(bit32.lshift(63, Shift))), bit32.lshift(NewH1, Shift))
				buffer.writeu16(Output, GroupBase, Packed)
				buffer.writeu8(Output, GroupBase + 2, bit32.rshift(Packed, 16))
			end
			Idx = Till
		end
	else
		for I = 0, K - 1 do
			local Till = buffer.readu8(Sig, HintOffset + Omega + I)
			local PolyBase = I * 1024
			local OutPolyBase = OutputOffset + I * 128
			for SigOff = HintOffset + Idx, HintOffset + Till - 1 do
				local Pos = buffer.readu8(Sig, SigOff)
				local R = buffer.readu32(W, bit32.bor(bit32.bor(PolyBase, 0) + bit32.lshift(Pos, 2), 0))
				local Unmasked = Unmasked32(R)
				local Positive = bit32.rshift(Center32(Unmasked) - R, 31)
				local NewH1 = bit32.band(bit32.bor(Unmasked + bit32.bor(bit32.lshift(Positive, 1) - 1, 0), 0), 15)
				local ByteOff = bit32.bor(bit32.bor(OutPolyBase, 0) + bit32.rshift(Pos, 1), 0)
				local Shift = bit32.lshift(bit32.band(Pos, 1), 2)
				local Old = buffer.readu8(Output, ByteOff)
				buffer.writeu8(
					Output,
					ByteOff,
					bit32.bor(bit32.band(Old, bit32.bnot(bit32.lshift(15, Shift))), bit32.lshift(NewH1, Shift))
				)
			end
			Idx = Till
		end
	end
end

return table.freeze(PolyVec)
