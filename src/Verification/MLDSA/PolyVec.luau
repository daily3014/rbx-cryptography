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
local InverseNTTProductCentered = NTT.InverseNTTProductCentered

local Q = 8380417
local INV_Q = 1 / Q
local INV_2G88 = (1 / 190464) * (1 - 2 ^ -30)
local INV_G88 = (1 / 95232) * (1 + 2 ^ -30)
local INV_G32 = (1 / 261888) * (1 + 2 ^ -30)
local N = 256
local POLY_SIZE = N * 4
local GAMMA2_88 = 95232

local PolyVec = {}

local function Unmasked32(R: number): number
	local B = bit32.rshift(R + 127, 7)
	return bit32.rshift(bit32.bor(bit32.bor(bit32.lshift(B, 10) + B) + 2097152), 22)
end

local function Center32(Unmasked: number): number
	return bit32.bor(bit32.lshift(Unmasked, 19) - bit32.lshift(Unmasked, 9))
end

local function HighBits32(R: number): number
	return bit32.band(Unmasked32(R), 15)
end

local function AddModQ(A: number, B: number): number
	local Difference = bit32.bor(bit32.bor(A + B) - Q)
	return bit32.bor(bit32.band(bit32.arshift(Difference, 31), Q) + Difference)
end

local function SubtractModQ(A: number, B: number): number
	local Difference = bit32.bor(A - B)
	return bit32.bor(bit32.band(bit32.arshift(Difference, 31), Q) + Difference)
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

-- stylua: ignore start
@native
local function MatrixMultiply4(A: buffer, B: buffer, C: buffer, ModQVal: number, InvQVal: number): ()
	for E = 0, 2040, 8 do
		local E2 = E + 4096; local B0 = buffer.readf64(B, E); local B1 = buffer.readf64(B, E + 2048); local B2 = buffer.readf64(B, E2); local B3 = buffer.readf64(B, E2 + 2048); local ABase = E * 16; local _ = buffer.readf64(A, ABase); local _ = buffer.readf64(A, ABase + 120); local _ = buffer.readf64(C, E); local _ = buffer.readf64(C, E + 2048); local _ = buffer.readf64(C, E2); local _ = buffer.readf64(C, E2 + 2048)
		do local Acc = (buffer.readf64(A, ABase + 0) * B0 + buffer.readf64(A, ABase + 8) * B1) + (buffer.readf64(A, ABase + 16) * B2 + buffer.readf64(A, ABase + 24) * B3); buffer.writef64(C, E, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 32) * B0 + buffer.readf64(A, ABase + 40) * B1) + (buffer.readf64(A, ABase + 48) * B2 + buffer.readf64(A, ABase + 56) * B3); buffer.writef64(C, E + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 64) * B0 + buffer.readf64(A, ABase + 72) * B1) + (buffer.readf64(A, ABase + 80) * B2 + buffer.readf64(A, ABase + 88) * B3); buffer.writef64(C, E2, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 96) * B0 + buffer.readf64(A, ABase + 104) * B1) + (buffer.readf64(A, ABase + 112) * B2 + buffer.readf64(A, ABase + 120) * B3); buffer.writef64(C, E2 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end
	end
end

@native
local function MatrixMultiply5(A: buffer, B: buffer, C: buffer, ModQVal: number, InvQVal: number): ()
	for E = 0, 2040, 8 do
		local E2 = E + 4096; local E4 = E + 8192; local B0 = buffer.readf64(B, E); local B1 = buffer.readf64(B, E + 2048); local B2 = buffer.readf64(B, E2); local B3 = buffer.readf64(B, E2 + 2048); local B4 = buffer.readf64(B, E4); local ABase = E * 30; local _ = buffer.readf64(A, ABase); local _ = buffer.readf64(A, ABase + 232); local _ = buffer.readf64(C, E); local _ = buffer.readf64(C, E + 2048); local _ = buffer.readf64(C, E2); local _ = buffer.readf64(C, E2 + 2048); local _ = buffer.readf64(C, E4); local _ = buffer.readf64(C, E4 + 2048)
		do local Acc = (buffer.readf64(A, ABase + 0) * B0 + buffer.readf64(A, ABase + 8) * B1) + (buffer.readf64(A, ABase + 16) * B2 + buffer.readf64(A, ABase + 24) * B3) + buffer.readf64(A, ABase + 32) * B4; buffer.writef64(C, E, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 40) * B0 + buffer.readf64(A, ABase + 48) * B1) + (buffer.readf64(A, ABase + 56) * B2 + buffer.readf64(A, ABase + 64) * B3) + buffer.readf64(A, ABase + 72) * B4; buffer.writef64(C, E + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 80) * B0 + buffer.readf64(A, ABase + 88) * B1) + (buffer.readf64(A, ABase + 96) * B2 + buffer.readf64(A, ABase + 104) * B3) + buffer.readf64(A, ABase + 112) * B4; buffer.writef64(C, E2, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 120) * B0 + buffer.readf64(A, ABase + 128) * B1) + (buffer.readf64(A, ABase + 136) * B2 + buffer.readf64(A, ABase + 144) * B3) + buffer.readf64(A, ABase + 152) * B4; buffer.writef64(C, E2 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 160) * B0 + buffer.readf64(A, ABase + 168) * B1) + (buffer.readf64(A, ABase + 176) * B2 + buffer.readf64(A, ABase + 184) * B3) + buffer.readf64(A, ABase + 192) * B4; buffer.writef64(C, E4, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 200) * B0 + buffer.readf64(A, ABase + 208) * B1) + (buffer.readf64(A, ABase + 216) * B2 + buffer.readf64(A, ABase + 224) * B3) + buffer.readf64(A, ABase + 232) * B4; buffer.writef64(C, E4 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end
	end
end

@native
local function MatrixMultiply7(A: buffer, B: buffer, C: buffer, ModQVal: number, InvQVal: number): ()
	for E = 0, 2040, 8 do
		local E2 = E + 4096; local E4 = E + 8192; local E6 = E + 12288; local B0 = buffer.readf64(B, E); local B1 = buffer.readf64(B, E + 2048); local B2 = buffer.readf64(B, E2); local B3 = buffer.readf64(B, E2 + 2048); local B4 = buffer.readf64(B, E4); local B5 = buffer.readf64(B, E4 + 2048); local B6 = buffer.readf64(B, E6); local ABase = E * 56
		local _ = buffer.readf64(A, ABase); local _ = buffer.readf64(A, ABase + 440); local _ = buffer.readf64(C, E); local _ = buffer.readf64(C, E + 2048); local _ = buffer.readf64(C, E2); local _ = buffer.readf64(C, E2 + 2048); local _ = buffer.readf64(C, E4); local _ = buffer.readf64(C, E4 + 2048); local _ = buffer.readf64(C, E6); local _ = buffer.readf64(C, E6 + 2048)
		do local Acc = (buffer.readf64(A, ABase + 0) * B0 + buffer.readf64(A, ABase + 8) * B1) + (buffer.readf64(A, ABase + 16) * B2 + buffer.readf64(A, ABase + 24) * B3) + (buffer.readf64(A, ABase + 32) * B4 + buffer.readf64(A, ABase + 40) * B5) + buffer.readf64(A, ABase + 48) * B6; buffer.writef64(C, E, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 56) * B0 + buffer.readf64(A, ABase + 64) * B1) + (buffer.readf64(A, ABase + 72) * B2 + buffer.readf64(A, ABase + 80) * B3) + (buffer.readf64(A, ABase + 88) * B4 + buffer.readf64(A, ABase + 96) * B5) + buffer.readf64(A, ABase + 104) * B6; buffer.writef64(C, E + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 112) * B0 + buffer.readf64(A, ABase + 120) * B1) + (buffer.readf64(A, ABase + 128) * B2 + buffer.readf64(A, ABase + 136) * B3) + (buffer.readf64(A, ABase + 144) * B4 + buffer.readf64(A, ABase + 152) * B5) + buffer.readf64(A, ABase + 160) * B6; buffer.writef64(C, E2, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 168) * B0 + buffer.readf64(A, ABase + 176) * B1) + (buffer.readf64(A, ABase + 184) * B2 + buffer.readf64(A, ABase + 192) * B3) + (buffer.readf64(A, ABase + 200) * B4 + buffer.readf64(A, ABase + 208) * B5) + buffer.readf64(A, ABase + 216) * B6; buffer.writef64(C, E2 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 224) * B0 + buffer.readf64(A, ABase + 232) * B1) + (buffer.readf64(A, ABase + 240) * B2 + buffer.readf64(A, ABase + 248) * B3) + (buffer.readf64(A, ABase + 256) * B4 + buffer.readf64(A, ABase + 264) * B5) + buffer.readf64(A, ABase + 272) * B6; buffer.writef64(C, E4, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 280) * B0 + buffer.readf64(A, ABase + 288) * B1) + (buffer.readf64(A, ABase + 296) * B2 + buffer.readf64(A, ABase + 304) * B3) + (buffer.readf64(A, ABase + 312) * B4 + buffer.readf64(A, ABase + 320) * B5) + buffer.readf64(A, ABase + 328) * B6; buffer.writef64(C, E4 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 336) * B0 + buffer.readf64(A, ABase + 344) * B1) + (buffer.readf64(A, ABase + 352) * B2 + buffer.readf64(A, ABase + 360) * B3) + (buffer.readf64(A, ABase + 368) * B4 + buffer.readf64(A, ABase + 376) * B5) + buffer.readf64(A, ABase + 384) * B6; buffer.writef64(C, E6, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 392) * B0 + buffer.readf64(A, ABase + 400) * B1) + (buffer.readf64(A, ABase + 408) * B2 + buffer.readf64(A, ABase + 416) * B3) + (buffer.readf64(A, ABase + 424) * B4 + buffer.readf64(A, ABase + 432) * B5) + buffer.readf64(A, ABase + 440) * B6; buffer.writef64(C, E6 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end
	end
end

@native
local function MatrixMultiplySubtract4(A: buffer, B: buffer, Challenge: buffer, T1: buffer, C: buffer, ModQVal: number, InvQVal: number): ()
	for E = 0, 2040, 8 do
		local E2 = E + 4096; local B0 = buffer.readf64(B, E); local B1 = buffer.readf64(B, E + 2048); local B2 = buffer.readf64(B, E2); local B3 = buffer.readf64(B, E2 + 2048); local Factor = buffer.readf64(Challenge, E); local ABase = E * 16; local _ = buffer.readf64(A, ABase); local _ = buffer.readf64(A, ABase + 120); local _ = buffer.readf64(T1, E); local _ = buffer.readf64(T1, E + 2048); local _ = buffer.readf64(T1, E2); local _ = buffer.readf64(T1, E2 + 2048); local _ = buffer.readf64(C, E); local _ = buffer.readf64(C, E + 2048); local _ = buffer.readf64(C, E2); local _ = buffer.readf64(C, E2 + 2048)
		do local Acc = (buffer.readf64(A, ABase + 0) * B0 + buffer.readf64(A, ABase + 8) * B1) + (buffer.readf64(A, ABase + 16) * B2 + buffer.readf64(A, ABase + 24) * B3) - Factor * buffer.readf64(T1, E); buffer.writef64(C, E, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 32) * B0 + buffer.readf64(A, ABase + 40) * B1) + (buffer.readf64(A, ABase + 48) * B2 + buffer.readf64(A, ABase + 56) * B3) - Factor * buffer.readf64(T1, E + 2048); buffer.writef64(C, E + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 64) * B0 + buffer.readf64(A, ABase + 72) * B1) + (buffer.readf64(A, ABase + 80) * B2 + buffer.readf64(A, ABase + 88) * B3) - Factor * buffer.readf64(T1, E2); buffer.writef64(C, E2, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 96) * B0 + buffer.readf64(A, ABase + 104) * B1) + (buffer.readf64(A, ABase + 112) * B2 + buffer.readf64(A, ABase + 120) * B3) - Factor * buffer.readf64(T1, E2 + 2048); buffer.writef64(C, E2 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end
	end
end

@native
local function MatrixMultiplySubtract5(A: buffer, B: buffer, Challenge: buffer, T1: buffer, C: buffer, ModQVal: number, InvQVal: number): ()
	for E = 0, 2040, 8 do
		local E2 = E + 4096; local E4 = E + 8192; local B0 = buffer.readf64(B, E); local B1 = buffer.readf64(B, E + 2048); local B2 = buffer.readf64(B, E2); local B3 = buffer.readf64(B, E2 + 2048); local B4 = buffer.readf64(B, E4); local Factor = buffer.readf64(Challenge, E); local ABase = E * 30
		local _ = buffer.readf64(A, ABase); local _ = buffer.readf64(A, ABase + 232); local _ = buffer.readf64(T1, E); local _ = buffer.readf64(T1, E + 2048); local _ = buffer.readf64(T1, E2); local _ = buffer.readf64(T1, E2 + 2048); local _ = buffer.readf64(T1, E4); local _ = buffer.readf64(T1, E4 + 2048); local _ = buffer.readf64(C, E); local _ = buffer.readf64(C, E + 2048); local _ = buffer.readf64(C, E2); local _ = buffer.readf64(C, E2 + 2048); local _ = buffer.readf64(C, E4); local _ = buffer.readf64(C, E4 + 2048)
		do local Acc = (buffer.readf64(A, ABase + 0) * B0 + buffer.readf64(A, ABase + 8) * B1) + (buffer.readf64(A, ABase + 16) * B2 + buffer.readf64(A, ABase + 24) * B3) + (buffer.readf64(A, ABase + 32) * B4 - Factor * buffer.readf64(T1, E)); buffer.writef64(C, E, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 40) * B0 + buffer.readf64(A, ABase + 48) * B1) + (buffer.readf64(A, ABase + 56) * B2 + buffer.readf64(A, ABase + 64) * B3) + (buffer.readf64(A, ABase + 72) * B4 - Factor * buffer.readf64(T1, E + 2048)); buffer.writef64(C, E + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 80) * B0 + buffer.readf64(A, ABase + 88) * B1) + (buffer.readf64(A, ABase + 96) * B2 + buffer.readf64(A, ABase + 104) * B3) + (buffer.readf64(A, ABase + 112) * B4 - Factor * buffer.readf64(T1, E2)); buffer.writef64(C, E2, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 120) * B0 + buffer.readf64(A, ABase + 128) * B1) + (buffer.readf64(A, ABase + 136) * B2 + buffer.readf64(A, ABase + 144) * B3) + (buffer.readf64(A, ABase + 152) * B4 - Factor * buffer.readf64(T1, E2 + 2048)); buffer.writef64(C, E2 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 160) * B0 + buffer.readf64(A, ABase + 168) * B1) + (buffer.readf64(A, ABase + 176) * B2 + buffer.readf64(A, ABase + 184) * B3) + (buffer.readf64(A, ABase + 192) * B4 - Factor * buffer.readf64(T1, E4)); buffer.writef64(C, E4, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 200) * B0 + buffer.readf64(A, ABase + 208) * B1) + (buffer.readf64(A, ABase + 216) * B2 + buffer.readf64(A, ABase + 224) * B3) + (buffer.readf64(A, ABase + 232) * B4 - Factor * buffer.readf64(T1, E4 + 2048)); buffer.writef64(C, E4 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end
	end
end

@native
local function MatrixMultiplySubtract7(A: buffer, B: buffer, Challenge: buffer, T1: buffer, C: buffer, ModQVal: number, InvQVal: number): ()
	for E = 0, 2040, 8 do
		local E2 = E + 4096; local E4 = E + 8192; local E6 = E + 12288; local B0 = buffer.readf64(B, E); local B1 = buffer.readf64(B, E + 2048); local B2 = buffer.readf64(B, E2); local B3 = buffer.readf64(B, E2 + 2048); local B4 = buffer.readf64(B, E4); local B5 = buffer.readf64(B, E4 + 2048); local B6 = buffer.readf64(B, E6); local Factor = buffer.readf64(Challenge, E); local ABase = E * 56
		local _ = buffer.readf64(A, ABase); local _ = buffer.readf64(A, ABase + 440); local _ = buffer.readf64(T1, E); local _ = buffer.readf64(T1, E + 2048); local _ = buffer.readf64(T1, E2); local _ = buffer.readf64(T1, E2 + 2048); local _ = buffer.readf64(T1, E4); local _ = buffer.readf64(T1, E4 + 2048); local _ = buffer.readf64(T1, E6); local _ = buffer.readf64(T1, E6 + 2048); local _ = buffer.readf64(C, E); local _ = buffer.readf64(C, E + 2048); local _ = buffer.readf64(C, E2); local _ = buffer.readf64(C, E2 + 2048); local _ = buffer.readf64(C, E4); local _ = buffer.readf64(C, E4 + 2048); local _ = buffer.readf64(C, E6); local _ = buffer.readf64(C, E6 + 2048)
		do local Acc = (buffer.readf64(A, ABase + 0) * B0 + buffer.readf64(A, ABase + 8) * B1) + (buffer.readf64(A, ABase + 16) * B2 + buffer.readf64(A, ABase + 24) * B3) + (buffer.readf64(A, ABase + 32) * B4 + buffer.readf64(A, ABase + 40) * B5) + (buffer.readf64(A, ABase + 48) * B6 - Factor * buffer.readf64(T1, E)); buffer.writef64(C, E, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 56) * B0 + buffer.readf64(A, ABase + 64) * B1) + (buffer.readf64(A, ABase + 72) * B2 + buffer.readf64(A, ABase + 80) * B3) + (buffer.readf64(A, ABase + 88) * B4 + buffer.readf64(A, ABase + 96) * B5) + (buffer.readf64(A, ABase + 104) * B6 - Factor * buffer.readf64(T1, E + 2048)); buffer.writef64(C, E + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 112) * B0 + buffer.readf64(A, ABase + 120) * B1) + (buffer.readf64(A, ABase + 128) * B2 + buffer.readf64(A, ABase + 136) * B3) + (buffer.readf64(A, ABase + 144) * B4 + buffer.readf64(A, ABase + 152) * B5) + (buffer.readf64(A, ABase + 160) * B6 - Factor * buffer.readf64(T1, E2)); buffer.writef64(C, E2, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 168) * B0 + buffer.readf64(A, ABase + 176) * B1) + (buffer.readf64(A, ABase + 184) * B2 + buffer.readf64(A, ABase + 192) * B3) + (buffer.readf64(A, ABase + 200) * B4 + buffer.readf64(A, ABase + 208) * B5) + (buffer.readf64(A, ABase + 216) * B6 - Factor * buffer.readf64(T1, E2 + 2048)); buffer.writef64(C, E2 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 224) * B0 + buffer.readf64(A, ABase + 232) * B1) + (buffer.readf64(A, ABase + 240) * B2 + buffer.readf64(A, ABase + 248) * B3) + (buffer.readf64(A, ABase + 256) * B4 + buffer.readf64(A, ABase + 264) * B5) + (buffer.readf64(A, ABase + 272) * B6 - Factor * buffer.readf64(T1, E4)); buffer.writef64(C, E4, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 280) * B0 + buffer.readf64(A, ABase + 288) * B1) + (buffer.readf64(A, ABase + 296) * B2 + buffer.readf64(A, ABase + 304) * B3) + (buffer.readf64(A, ABase + 312) * B4 + buffer.readf64(A, ABase + 320) * B5) + (buffer.readf64(A, ABase + 328) * B6 - Factor * buffer.readf64(T1, E4 + 2048)); buffer.writef64(C, E4 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 336) * B0 + buffer.readf64(A, ABase + 344) * B1) + (buffer.readf64(A, ABase + 352) * B2 + buffer.readf64(A, ABase + 360) * B3) + (buffer.readf64(A, ABase + 368) * B4 + buffer.readf64(A, ABase + 376) * B5) + (buffer.readf64(A, ABase + 384) * B6 - Factor * buffer.readf64(T1, E6)); buffer.writef64(C, E6, Acc - math.floor(Acc * InvQVal) * ModQVal) end; do local Acc = (buffer.readf64(A, ABase + 392) * B0 + buffer.readf64(A, ABase + 400) * B1) + (buffer.readf64(A, ABase + 408) * B2 + buffer.readf64(A, ABase + 416) * B3) + (buffer.readf64(A, ABase + 424) * B4 + buffer.readf64(A, ABase + 432) * B5) + (buffer.readf64(A, ABase + 440) * B6 - Factor * buffer.readf64(T1, E6 + 2048)); buffer.writef64(C, E6 + 2048, Acc - math.floor(Acc * InvQVal) * ModQVal) end
	end
end
-- stylua: ignore end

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

-- stylua: ignore start
@native
function PolyVec.Power2RoundSum(T: buffer, S2: buffer, T1: buffer, T0: buffer, K: number): ()
	for Offset = 0, K * POLY_SIZE - 16, 16 do
		local _ = buffer.readu32(T, Offset); local _ = buffer.readu32(T, Offset + 12); local _ = buffer.readu32(S2, Offset); local _ = buffer.readu32(S2, Offset + 12); local _ = buffer.readu32(T1, Offset); local _ = buffer.readu32(T1, Offset + 12); local _ = buffer.readu32(T0, Offset); local _ = buffer.readu32(T0, Offset + 12)
		do local Sum = AddModQ(buffer.readu32(T, Offset), buffer.readu32(S2, Offset)); local High = bit32.rshift(Sum + 4095, 13); buffer.writeu32(T1, Offset, High); buffer.writeu32(T0, Offset, SubtractModQ(Sum, bit32.lshift(High, 13))) end; do local Sum = AddModQ(buffer.readu32(T, Offset + 4), buffer.readu32(S2, Offset + 4)); local High = bit32.rshift(Sum + 4095, 13); buffer.writeu32(T1, Offset + 4, High); buffer.writeu32(T0, Offset + 4, SubtractModQ(Sum, bit32.lshift(High, 13))) end; do local Sum = AddModQ(buffer.readu32(T, Offset + 8), buffer.readu32(S2, Offset + 8)); local High = bit32.rshift(Sum + 4095, 13); buffer.writeu32(T1, Offset + 8, High); buffer.writeu32(T0, Offset + 8, SubtractModQ(Sum, bit32.lshift(High, 13))) end; do local Sum = AddModQ(buffer.readu32(T, Offset + 12), buffer.readu32(S2, Offset + 12)); local High = bit32.rshift(Sum + 4095, 13); buffer.writeu32(T1, Offset + 12, High); buffer.writeu32(T0, Offset + 12, SubtractModQ(Sum, bit32.lshift(High, 13))) end
	end
end

@native
function PolyVec.InfinityNormExceeds(Vec: buffer, K: number, Bound: number): boolean
	local Lower = Bound; local Upper = Q - Bound + 1; local Exceeds = 0
	for Offset = 0, K * POLY_SIZE - 64, 64 do
		local _ = buffer.readu32(Vec, Offset); local _ = buffer.readu32(Vec, Offset + 60); local LowerU = bit32.bor(Lower); local UpperU = bit32.bor(Upper); local V = buffer.readu32(Vec, Offset); local E = bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU)); V = buffer.readu32(Vec, Offset + 4); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU))); V = buffer.readu32(Vec, Offset + 8); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU))); V = buffer.readu32(Vec, Offset + 12); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU)))
		V = buffer.readu32(Vec, Offset + 16); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU))); V = buffer.readu32(Vec, Offset + 20); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU))); V = buffer.readu32(Vec, Offset + 24); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU))); V = buffer.readu32(Vec, Offset + 28); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU)))
		V = buffer.readu32(Vec, Offset + 32); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU))); V = buffer.readu32(Vec, Offset + 36); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU))); V = buffer.readu32(Vec, Offset + 40); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU))); V = buffer.readu32(Vec, Offset + 44); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU)))
		V = buffer.readu32(Vec, Offset + 48); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU))); V = buffer.readu32(Vec, Offset + 52); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU))); V = buffer.readu32(Vec, Offset + 56); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU))); V = buffer.readu32(Vec, Offset + 60); E = bit32.bor(E, bit32.bxor(bit32.bor(V - LowerU), bit32.bor(V - UpperU))); Exceeds = bit32.bor(Exceeds, E)
	end
	return bit32.btest(Exceeds, 0x80000000)
end
-- stylua: ignore end

-- stylua: ignore start
@native
function PolyVec.PackS12(S1: buffer, S2: buffer, L: number): ()
	for Offset = 0, L * POLY_SIZE - 16, 16 do
		local _ = buffer.readu32(S1, Offset); local _ = buffer.readu32(S1, Offset + 12); local _ = buffer.readu32(S2, Offset); local _ = buffer.readu32(S2, Offset + 12)
		do local U1 = buffer.readu32(S1, Offset); local U2 = buffer.readu32(S2, Offset); local C1 = bit32.bor(U1 - bit32.band(bit32.arshift(4 - U1, 31), Q)); local C2 = bit32.bor(U2 - bit32.band(bit32.arshift(4 - U2, 31), Q)); local V = bit32.bor(C1 + bit32.lshift(C2, 10)); buffer.writeu32(S2, Offset, bit32.bor(V + bit32.band(bit32.arshift(V, 31), Q))) end
		do local U1 = buffer.readu32(S1, Offset + 4); local U2 = buffer.readu32(S2, Offset + 4); local C1 = bit32.bor(U1 - bit32.band(bit32.arshift(4 - U1, 31), Q)); local C2 = bit32.bor(U2 - bit32.band(bit32.arshift(4 - U2, 31), Q)); local V = bit32.bor(C1 + bit32.lshift(C2, 10)); buffer.writeu32(S2, Offset + 4, bit32.bor(V + bit32.band(bit32.arshift(V, 31), Q))) end
		do local U1 = buffer.readu32(S1, Offset + 8); local U2 = buffer.readu32(S2, Offset + 8); local C1 = bit32.bor(U1 - bit32.band(bit32.arshift(4 - U1, 31), Q)); local C2 = bit32.bor(U2 - bit32.band(bit32.arshift(4 - U2, 31), Q)); local V = bit32.bor(C1 + bit32.lshift(C2, 10)); buffer.writeu32(S2, Offset + 8, bit32.bor(V + bit32.band(bit32.arshift(V, 31), Q))) end
		do local U1 = buffer.readu32(S1, Offset + 12); local U2 = buffer.readu32(S2, Offset + 12); local C1 = bit32.bor(U1 - bit32.band(bit32.arshift(4 - U1, 31), Q)); local C2 = bit32.bor(U2 - bit32.band(bit32.arshift(4 - U2, 31), Q)); local V = bit32.bor(C1 + bit32.lshift(C2, 10)); buffer.writeu32(S2, Offset + 12, bit32.bor(V + bit32.band(bit32.arshift(V, 31), Q))) end
	end
end
-- stylua: ignore end

-- stylua: ignore
function PolyVec.InverseNTTProductCombinedExceeds(Factor: buffer, Source: buffer, W0: buffer, R: buffer, Y: buffer, Z: buffer, L: number, K: number, BoundR: number, BoundZ: number): boolean
	return NTT.InverseNTTProductCombinedExceeds(Factor, Source, W0, R, Y, Z, L, K, BoundR, BoundZ)
end

-- stylua: ignore start
@native
local function MakeHints88Poly(R: buffer, Product: buffer, PolyOffset: number, W1Packed: buffer, W1PolyOffset: number, Hints: buffer, HintPolyOffset: number): (boolean, number)
	local Exceeds = 0; local Count = 0
	for Group = 0, 63 do
		local ROff = PolyOffset + Group * 16; local POff = Group * 16; local W1Off = W1PolyOffset + Group * 3; local _ = buffer.readu32(R, ROff); local _ = buffer.readu32(R, ROff + 12); local _ = buffer.readu32(Product, POff); local _ = buffer.readu32(Product, POff + 12); local W1 = bit32.bor(buffer.readu16(W1Packed, W1Off), bit32.lshift(buffer.readu8(W1Packed, W1Off + 2), 16)); local E = 0; local HintsWord = 0; local GroupCount = 0
		do local Ct = buffer.readu32(Product, POff); local S = bit32.bor(Ct + 95231); E = bit32.bor(S, bit32.bor(190462 - S)); local V = bit32.bor(buffer.readu32(R, ROff) + Ct); local Hint = bit32.rshift(bit32.bor(bit32.bor(95232 - V), bit32.bor(bit32.bor(V + 95231) + bit32.rshift(bit32.band(W1, 63) - 1, 31))), 31); HintsWord = Hint; GroupCount = Hint end; do local Ct = buffer.readu32(Product, POff + 4); local S = bit32.bor(Ct + 95231); E = bit32.bor(E, S, bit32.bor(190462 - S)); local V = bit32.bor(buffer.readu32(R, ROff + 4) + Ct); local Hint = bit32.rshift(bit32.bor(bit32.bor(95232 - V), bit32.bor(bit32.bor(V + 95231) + bit32.rshift(bit32.band(bit32.rshift(W1, 6), 63) - 1, 31))), 31); HintsWord = bit32.bor(HintsWord, bit32.lshift(Hint, 8)); GroupCount = bit32.bor(GroupCount + Hint) end; do local Ct = buffer.readu32(Product, POff + 8); local S = bit32.bor(Ct + 95231); E = bit32.bor(E, S, bit32.bor(190462 - S)); local V = bit32.bor(buffer.readu32(R, ROff + 8) + Ct); local Hint = bit32.rshift(bit32.bor(bit32.bor(95232 - V), bit32.bor(bit32.bor(V + 95231) + bit32.rshift(bit32.band(bit32.rshift(W1, 12), 63) - 1, 31))), 31); HintsWord = bit32.bor(HintsWord, bit32.lshift(Hint, 16)); GroupCount = bit32.bor(GroupCount + Hint) end; do local Ct = buffer.readu32(Product, POff + 12); local S = bit32.bor(Ct + 95231); Exceeds = bit32.bor(Exceeds, E, S, bit32.bor(190462 - S)); local V = bit32.bor(buffer.readu32(R, ROff + 12) + Ct); local Hint = bit32.rshift(bit32.bor(bit32.bor(95232 - V), bit32.bor(bit32.bor(V + 95231) + bit32.rshift(bit32.rshift(W1, 18) - 1, 31))), 31); HintsWord = bit32.bor(HintsWord, bit32.lshift(Hint, 24)); GroupCount = bit32.bor(GroupCount + Hint) end
		buffer.writeu32(Hints, HintPolyOffset + Group * 4, HintsWord); Count += GroupCount
	end
	return bit32.btest(Exceeds, 0x80000000), Count
end

@native
local function MakeHints32Poly(R: buffer, Product: buffer, PolyOffset: number, W1Packed: buffer, W1PolyOffset: number, Hints: buffer, HintPolyOffset: number): number
	local Count = 0
	for Group = 0, 63 do
		local ROff = PolyOffset + Group * 16; local POff = Group * 16; local _ = buffer.readu32(R, ROff); local _ = buffer.readu32(R, ROff + 12); local _ = buffer.readu32(Product, POff); local _ = buffer.readu32(Product, POff + 12); local W1 = buffer.readu16(W1Packed, W1PolyOffset + Group * 2); local HintsWord = 0; local GroupCount = 0
		do local V = bit32.bor(buffer.readu32(R, ROff) + buffer.readu32(Product, POff)); local Hint = bit32.rshift(bit32.bor(bit32.bor(261888 - V), bit32.bor(bit32.bor(V + 261887) + bit32.rshift(bit32.band(W1, 15) - 1, 31))), 31); HintsWord = Hint; GroupCount = Hint end; do local V = bit32.bor(buffer.readu32(R, ROff + 4) + buffer.readu32(Product, POff + 4)); local Hint = bit32.rshift(bit32.bor(bit32.bor(261888 - V), bit32.bor(bit32.bor(V + 261887) + bit32.rshift(bit32.band(bit32.rshift(W1, 4), 15) - 1, 31))), 31); HintsWord = bit32.bor(HintsWord, bit32.lshift(Hint, 8)); GroupCount = bit32.bor(GroupCount + Hint) end; do local V = bit32.bor(buffer.readu32(R, ROff + 8) + buffer.readu32(Product, POff + 8)); local Hint = bit32.rshift(bit32.bor(bit32.bor(261888 - V), bit32.bor(bit32.bor(V + 261887) + bit32.rshift(bit32.band(bit32.rshift(W1, 8), 15) - 1, 31))), 31); HintsWord = bit32.bor(HintsWord, bit32.lshift(Hint, 16)); GroupCount = bit32.bor(GroupCount + Hint) end; do local V = bit32.bor(buffer.readu32(R, ROff + 12) + buffer.readu32(Product, POff + 12)); local Hint = bit32.rshift(bit32.bor(bit32.bor(261888 - V), bit32.bor(bit32.bor(V + 261887) + bit32.rshift(bit32.rshift(W1, 12) - 1, 31))), 31); HintsWord = bit32.bor(HintsWord, bit32.lshift(Hint, 24)); GroupCount = bit32.bor(GroupCount + Hint) end
		buffer.writeu32(Hints, HintPolyOffset + Group * 4, HintsWord); Count += GroupCount
	end
	return Count
end
-- stylua: ignore end

-- stylua: ignore
function PolyVec.InverseNTTProductMakeHints(Factor: buffer, Source: buffer, R: buffer, Product: buffer, W1Packed: buffer, W1Offset: number, Hints: buffer, K: number, Gamma2: number, Omega: number): boolean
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
			Total += MakeHints32Poly(R, Product, I * POLY_SIZE, W1Packed, W1Offset + I * 128, Hints, I * N)
			if Total > Omega then
				return false
			end
		end
	end
	return true
end

-- stylua: ignore start
@native
function PolyVec.DecomposeEncode(W: buffer, K: number, Gamma2: number, Output: buffer, OutputOffset: number): ()
	if Gamma2 == GAMMA2_88 then
		for Group = 0, K * 64 - 1 do
			local In = Group * 16; local _ = buffer.readu32(W, In); local _ = buffer.readu32(W, In + 12); local Packed = 0
			do local D = bit32.bor(bit32.bor(buffer.readu32(W, In) + 95232) - Q); local B = bit32.bor(D + bit32.band(bit32.arshift(D, 31), Q)); local H1 = math.floor(B * INV_2G88); Packed = H1; buffer.writeu32(W, In, B - 95232 - H1 * 190464) end; do local D = bit32.bor(bit32.bor(buffer.readu32(W, In + 4) + 95232) - Q); local B = bit32.bor(D + bit32.band(bit32.arshift(D, 31), Q)); local H1 = math.floor(B * INV_2G88); Packed = bit32.bor(Packed, bit32.lshift(H1, 6)); buffer.writeu32(W, In + 4, B - 95232 - H1 * 190464) end; do local D = bit32.bor(bit32.bor(buffer.readu32(W, In + 8) + 95232) - Q); local B = bit32.bor(D + bit32.band(bit32.arshift(D, 31), Q)); local H1 = math.floor(B * INV_2G88); Packed = bit32.bor(Packed, bit32.lshift(H1, 12)); buffer.writeu32(W, In + 8, B - 95232 - H1 * 190464) end; do local D = bit32.bor(bit32.bor(buffer.readu32(W, In + 12) + 95232) - Q); local B = bit32.bor(D + bit32.band(bit32.arshift(D, 31), Q)); local H1 = math.floor(B * INV_2G88); Packed = bit32.bor(Packed, bit32.lshift(H1, 18)); buffer.writeu32(W, In + 12, B - 95232 - H1 * 190464) end
			local Out = OutputOffset + Group * 3; buffer.writeu16(Output, Out, Packed); buffer.writeu8(Output, Out + 2, bit32.rshift(Packed, 16))
		end
	else
		for Group = 0, K * 32 - 1 do
			local In = Group * 32; local _ = buffer.readu32(W, In); local _ = buffer.readu32(W, In + 28); local Packed = 0
			do local R = buffer.readu32(W, In); local U = Unmasked32(R); Packed = bit32.band(U, 15); buffer.writeu32(W, In, bit32.bor(bit32.bor(R - Center32(U)) - bit32.rshift(U, 4))) end; do local R = buffer.readu32(W, In + 4); local U = Unmasked32(R); Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 4)); buffer.writeu32(W, In + 4, bit32.bor(bit32.bor(R - Center32(U)) - bit32.rshift(U, 4))) end; do local R = buffer.readu32(W, In + 8); local U = Unmasked32(R); Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 8)); buffer.writeu32(W, In + 8, bit32.bor(bit32.bor(R - Center32(U)) - bit32.rshift(U, 4))) end; do local R = buffer.readu32(W, In + 12); local U = Unmasked32(R); Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 12)); buffer.writeu32(W, In + 12, bit32.bor(bit32.bor(R - Center32(U)) - bit32.rshift(U, 4))) end; do local R = buffer.readu32(W, In + 16); local U = Unmasked32(R); Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 16)); buffer.writeu32(W, In + 16, bit32.bor(bit32.bor(R - Center32(U)) - bit32.rshift(U, 4))) end; do local R = buffer.readu32(W, In + 20); local U = Unmasked32(R); Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 20)); buffer.writeu32(W, In + 20, bit32.bor(bit32.bor(R - Center32(U)) - bit32.rshift(U, 4))) end; do local R = buffer.readu32(W, In + 24); local U = Unmasked32(R); Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 24)); buffer.writeu32(W, In + 24, bit32.bor(bit32.bor(R - Center32(U)) - bit32.rshift(U, 4))) end; do local R = buffer.readu32(W, In + 28); local U = Unmasked32(R); Packed = bit32.bor(Packed, bit32.lshift(bit32.band(U, 15), 28)); buffer.writeu32(W, In + 28, bit32.bor(bit32.bor(R - Center32(U)) - bit32.rshift(U, 4))) end
			buffer.writeu32(Output, OutputOffset + Group * 4, Packed)
		end
	end
end

@native
function PolyVec.HighBitsEncode(W: buffer, K: number, Gamma2: number, Output: buffer, OutputOffset: number): ()
	if Gamma2 == GAMMA2_88 then
		for Group = 0, K * 64 - 1 do
			local In = Group * 16; local _ = buffer.readu32(W, In); local _ = buffer.readu32(W, In + 12)
			local D0 = bit32.bor(bit32.bor(buffer.readu32(W, In) + 95232) - Q); local H0 = math.floor(bit32.bor(D0 + bit32.band(bit32.arshift(D0, 31), Q)) * INV_2G88); local D1 = bit32.bor(bit32.bor(buffer.readu32(W, In + 4) + 95232) - Q); local H1 = math.floor(bit32.bor(D1 + bit32.band(bit32.arshift(D1, 31), Q)) * INV_2G88); local D2 = bit32.bor(bit32.bor(buffer.readu32(W, In + 8) + 95232) - Q); local H2 = math.floor(bit32.bor(D2 + bit32.band(bit32.arshift(D2, 31), Q)) * INV_2G88); local D3 = bit32.bor(bit32.bor(buffer.readu32(W, In + 12) + 95232) - Q); local H3 = math.floor(bit32.bor(D3 + bit32.band(bit32.arshift(D3, 31), Q)) * INV_2G88)
			local Packed = bit32.bor(H0, bit32.lshift(H1, 6), bit32.lshift(H2, 12), bit32.lshift(H3, 18)); local Out = OutputOffset + Group * 3; buffer.writeu16(Output, Out, Packed); buffer.writeu8(Output, Out + 2, bit32.rshift(Packed, 16))
		end
	else
		for Group = 0, K * 32 - 1 do
			local In = Group * 32; local _ = buffer.readu32(W, In); local _ = buffer.readu32(W, In + 28); local Low = bit32.bor(HighBits32(buffer.readu32(W, In)), bit32.lshift(HighBits32(buffer.readu32(W, In + 4)), 4), bit32.lshift(HighBits32(buffer.readu32(W, In + 8)), 8), bit32.lshift(HighBits32(buffer.readu32(W, In + 12)), 12)); local High = bit32.bor(bit32.lshift(HighBits32(buffer.readu32(W, In + 16)), 16), bit32.lshift(HighBits32(buffer.readu32(W, In + 20)), 20), bit32.lshift(HighBits32(buffer.readu32(W, In + 24)), 24), bit32.lshift(HighBits32(buffer.readu32(W, In + 28)), 28))
			buffer.writeu32(Output, OutputOffset + Group * 4, bit32.bor(Low, High))
		end
	end
end
-- stylua: ignore end

-- stylua: ignore
@native
function PolyVec.ApplyHintsEncode(Sig: buffer, HintOffset: number, W: buffer, K: number, Gamma2: number, Omega: number, Output: buffer, OutputOffset: number): ()
	local Idx = 0
	if Gamma2 == GAMMA2_88 then
		for I = 0, K - 1 do
			local Till = buffer.readu8(Sig, HintOffset + Omega + I)
			local PolyBase = I * 1024
			local OutPolyBase = OutputOffset + I * 192
			for SigOff = HintOffset + Idx, HintOffset + Till - 1 do
				local Pos = buffer.readu8(Sig, SigOff)
				local R = buffer.readu32(W, bit32.bor(bit32.bor(PolyBase) + bit32.lshift(Pos, 2)))
				local U = bit32.bor(math.floor((R - 1) * INV_G88))
				U = bit32.bor(U + bit32.band(bit32.arshift(U, 31), 88))
				local NewH1 = bit32.rshift(bit32.bor(bit32.bxor(U, 1) + 1), 1)
				NewH1 = bit32.band(NewH1, bit32.arshift(NewH1 - 44, 31))
				local G = bit32.rshift(Pos, 2)
				local GroupBase = bit32.bor(bit32.bor(OutPolyBase) + bit32.bor(bit32.lshift(G, 1) + G))
				local Lane = bit32.band(Pos, 3)
				local Shift = bit32.lshift(bit32.bor(bit32.lshift(Lane, 1) + Lane), 1)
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
				local R = buffer.readu32(W, bit32.bor(bit32.bor(PolyBase) + bit32.lshift(Pos, 2)))
				local NewH1 = bit32.band(bit32.rshift(bit32.bor(bit32.bxor(bit32.bor(math.floor((R - 1) * INV_G32)), 1) + 1), 1), 15)
				local ByteOff = bit32.bor(bit32.bor(OutPolyBase) + bit32.rshift(Pos, 1))
				local Shift = bit32.lshift(bit32.band(Pos, 1), 2)
				local Old = buffer.readu8(Output, ByteOff)
				-- stylua: ignore
				buffer.writeu8(Output, ByteOff, bit32.bor(bit32.band(Old, bit32.bnot(bit32.lshift(15, Shift))), bit32.lshift(NewH1, Shift)))
			end
			Idx = Till
		end
	end
end

return table.freeze(PolyVec)
