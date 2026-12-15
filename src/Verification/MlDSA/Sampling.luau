--[=[
	Cryptographic sampling functions for ML-DSA

	Implements ExpandA (matrix sampling), ExpandS (secret polynomial sampling),
	ExpandMask (masking vector sampling), and SampleInBall (challenge polynomial)
	directly over the Keccak permutation.

	Example usage:
		local A = Sampling.ExpandA(Rho, 0, 4, 4)
		Sampling.SampleInBall(Seed, 0, 32, Poly, 39)
--]=]

--!strict
--!optimize 2

local SHA3 = require("../../Hashing/SHA3")
local BitPack = require("./BitPack")
local ZeroState = SHA3.ZeroState_Internal
local Permute = SHA3.Permute_Internal
local Extract = SHA3.Extract_Internal

local N = 256
local Q = 8380417
local POLY_SIZE = N * 4

local STATE: buffer = buffer.create(200)
local SEED: buffer = buffer.create(64)
local MASK_SEED: buffer = buffer.create(64)
local EXPAND_A_CHUNK: buffer = buffer.create(172)
local EXPAND_MASK_SQUEEZE: buffer = buffer.create(672)
local SAMPLE_BALL_SQUEEZE: buffer = buffer.create(136)

local COMP_MASK: buffer = buffer.create(17 * 4)
buffer.writeu32(COMP_MASK, 1 * 4, 0xFFFFFFFF)
buffer.writeu32(COMP_MASK, 2 * 4, 0xFFFFFFFF)
buffer.writeu32(COMP_MASK, 8 * 4, 0xFFFFFFFF)
buffer.writeu32(COMP_MASK, 12 * 4, 0xFFFFFFFF)

local MATRIX_CACHE_RHO: buffer = buffer.create(32)
local MATRIX_CACHE_DIMENSIONS = 0
local MATRIX_CACHE_VALUE: buffer? = nil
local MATRIX_CACHE_RHO_2: buffer = buffer.create(32)
local MATRIX_CACHE_DIMENSIONS_2 = 0
local MATRIX_CACHE_VALUE_2: buffer? = nil

@native
local function InterleaveSeed(Src: buffer, SrcOffset: number, Lanes: number, Dst: buffer, DstHalfOffset: number): ()
	for Lane = 0, Lanes - 1 do
		local Lo = buffer.readu32(Src, SrcOffset + Lane * 8)
		local Hi = buffer.readu32(Src, SrcOffset + Lane * 8 + 4)
		local T: number
		T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222)
		Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1))
		T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C)
		Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2))
		T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0)
		Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4))
		T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00)
		Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8))
		T = bit32.band(bit32.bxor(bit32.rshift(Hi, 1), Hi), 0x22222222)
		Hi = bit32.bxor(Hi, T, bit32.lshift(T, 1))
		T = bit32.band(bit32.bxor(bit32.rshift(Hi, 2), Hi), 0x0C0C0C0C)
		Hi = bit32.bxor(Hi, T, bit32.lshift(T, 2))
		T = bit32.band(bit32.bxor(bit32.rshift(Hi, 4), Hi), 0x00F000F0)
		Hi = bit32.bxor(Hi, T, bit32.lshift(T, 4))
		T = bit32.band(bit32.bxor(bit32.rshift(Hi, 8), Hi), 0x0000FF00)
		Hi = bit32.bxor(Hi, T, bit32.lshift(T, 8))
		buffer.writeu32(Dst, Lane * 4, bit32.bor(bit32.band(Lo, 0xFFFF), bit32.lshift(Hi, 16)))
		buffer.writeu32(Dst, DstHalfOffset + Lane * 4, bit32.bor(bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000)))
	end
	buffer.writeu32(Dst, 4, bit32.bnot(buffer.readu32(Dst, 4)))
	buffer.writeu32(Dst, DstHalfOffset + 4, bit32.bnot(buffer.readu32(Dst, DstHalfOffset + 4)))
	buffer.writeu32(Dst, 8, bit32.bnot(buffer.readu32(Dst, 8)))
	buffer.writeu32(Dst, DstHalfOffset + 8, bit32.bnot(buffer.readu32(Dst, DstHalfOffset + 8)))
end

@native
local function ZeroTailFrom20(State: buffer): ()
	buffer.writef64(State, 20, 0)
	buffer.writeu32(State, 28, 0)
	buffer.writeu32(State, 32, 0xFFFFFFFF)
	buffer.writef64(State, 36, 0)
	buffer.writeu32(State, 44, 0)
	buffer.writeu32(State, 48, 0xFFFFFFFF)
	buffer.writef64(State, 52, 0)
	buffer.writef64(State, 60, 0)
	buffer.writeu32(State, 68, 0xFFFFFFFF)
	buffer.writef64(State, 72, 0)
	buffer.writeu32(State, 80, 0xFFFFFFFF)
	buffer.writef64(State, 84, 0)
	buffer.writef64(State, 92, 0)
	buffer.writef64(State, 120, 0)
	buffer.writeu32(State, 128, 0)
	buffer.writeu32(State, 132, 0xFFFFFFFF)
	buffer.writef64(State, 136, 0)
	buffer.writeu32(State, 144, 0)
	buffer.writeu32(State, 148, 0xFFFFFFFF)
	buffer.writef64(State, 152, 0)
	buffer.writef64(State, 160, 0)
	buffer.writeu32(State, 168, 0xFFFFFFFF)
	buffer.writef64(State, 172, 0)
	buffer.writeu32(State, 180, 0x7FFFFFFF)
	buffer.writef64(State, 184, 0)
	buffer.writef64(State, 192, 0)
end

@native
local function ZeroTailFrom36(State: buffer): ()
	buffer.writef64(State, 36, 0)
	buffer.writeu32(State, 44, 0)
	buffer.writeu32(State, 48, 0xFFFFFFFF)
	buffer.writef64(State, 52, 0)
	buffer.writef64(State, 60, 0)
	buffer.writeu32(State, 68, 0xFFFFFFFF)
	buffer.writef64(State, 72, 0)
	buffer.writeu32(State, 80, 0xFFFFFFFF)
	buffer.writef64(State, 84, 0)
	buffer.writef64(State, 92, 0)
	buffer.writef64(State, 136, 0)
	buffer.writeu32(State, 144, 0)
	buffer.writeu32(State, 148, 0xFFFFFFFF)
	buffer.writef64(State, 152, 0)
	buffer.writeu32(State, 160, 0)
	buffer.writeu32(State, 164, 0x80000000)
	buffer.writeu32(State, 168, 0xFFFFFFFF)
	buffer.writef64(State, 172, 0)
	buffer.writeu32(State, 180, 0xFFFFFFFF)
	buffer.writef64(State, 184, 0)
	buffer.writef64(State, 192, 0)
end

@native
local function SeedMatches(Cached: buffer, Rho: buffer, RhoOffset: number): boolean
	if buffer.readu32(Cached, 0) ~= buffer.readu32(Rho, RhoOffset) then
		return false
	end
	local D0 = bit32.bor(
		bit32.bxor(buffer.readu32(Cached, 4), buffer.readu32(Rho, RhoOffset + 4)),
		bit32.bxor(buffer.readu32(Cached, 8), buffer.readu32(Rho, RhoOffset + 8)),
		bit32.bxor(buffer.readu32(Cached, 12), buffer.readu32(Rho, RhoOffset + 12))
	)
	local D1 = bit32.bor(
		bit32.bxor(buffer.readu32(Cached, 16), buffer.readu32(Rho, RhoOffset + 16)),
		bit32.bxor(buffer.readu32(Cached, 20), buffer.readu32(Rho, RhoOffset + 20)),
		bit32.bxor(buffer.readu32(Cached, 24), buffer.readu32(Rho, RhoOffset + 24)),
		bit32.bxor(buffer.readu32(Cached, 28), buffer.readu32(Rho, RhoOffset + 28))
	)
	return bit32.bor(D0, D1) == 0
end

local Sampling = {}

local function FinishExpandAPoly(
	State: buffer,
	Chunk: buffer,
	Mat: buffer,
	Out: number,
	Last: number,
	Stride: number
): ()
	local Modulus = Q
	local Offset = 96
	while Out < Last and Offset < 126 do
		local Candidate = bit32.band(buffer.readu32(Chunk, Offset), 0x7FFFFF)
		if Candidate < Modulus then
			buffer.writef64(Mat, Out, Candidate)
			Out += Stride
		end
		Offset += 3
	end
	if Out < Last then
		Extract(State, Chunk, 0, 168)
		while Out < Last and Offset < 168 do
			local Candidate = bit32.band(buffer.readu32(Chunk, Offset), 0x7FFFFF)
			if Candidate < Modulus then
				buffer.writef64(Mat, Out, Candidate)
				Out += Stride
			end
			Offset += 3
		end
		while Out < Last do
			Permute(State)
			Extract(State, Chunk, 0, 168)
			for TailOffset = 0, 165, 3 do
				if Out >= Last then
					break
				end
				local Candidate = bit32.band(buffer.readu32(Chunk, TailOffset), 0x7FFFFF)
				if Candidate < Modulus then
					buffer.writef64(Mat, Out, Candidate)
					Out += Stride
				end
			end
		end
	end
end

@native
local function ExpandACore(Rho: buffer, RhoOffset: number, K: number, L: number, Mat: buffer): ()
	local State = STATE
	local Seed = SEED
	local Chunk = EXPAND_A_CHUNK
	local Modulus = Q
	local Stride = K * L * 8
	local PolySpan = N * Stride

	InterleaveSeed(Rho, RhoOffset, 4, Seed, 32)

	for I = 0, K - 1 do
		local IA = bit32.bor(0x700, bit32.lshift(bit32.band(I, 1), 4), bit32.lshift(bit32.band(I, 4), 3))
		local IB = bit32.bor(0x300, bit32.lshift(bit32.band(I, 2), 3))
		for J = 0, L - 1 do
			buffer.writef64(State, 0, buffer.readf64(Seed, 0))
			buffer.writef64(State, 8, buffer.readf64(Seed, 8))
			buffer.writef64(State, 100, buffer.readf64(Seed, 32))
			buffer.writef64(State, 108, buffer.readf64(Seed, 40))
			buffer.writeu32(State, 16, bit32.bor(IA, bit32.band(J, 1), bit32.rshift(bit32.band(J, 4), 1)))
			buffer.writeu32(State, 116, bit32.bor(IB, bit32.band(bit32.rshift(J, 1), 1)))
			ZeroTailFrom20(State)

			local Out = (I * L + J) * 8
			local Last = Out + PolySpan
			for Block = 1, 5 do
				Permute(State)
				local EndOffset = 144
				if Block < 5 then
					Extract(State, Chunk, 0, 168)
				else
					Extract(State, Chunk, 0, 128)
					EndOffset = 72
				end
				for Offset = 0, EndOffset, 24 do
					local StrideU = bit32.bor(Stride, 0)
					local P = bit32.bor(Out, 0)
					do
						local Candidate = bit32.band(buffer.readu32(Chunk, Offset), 0x7FFFFF)
						buffer.writef64(Mat, P, Candidate)
						P = bit32.bor(P + bit32.band(bit32.arshift(Candidate - Modulus, 31), StrideU), 0)
					end
					do
						local Candidate = bit32.band(buffer.readu32(Chunk, Offset + 3), 0x7FFFFF)
						buffer.writef64(Mat, P, Candidate)
						P = bit32.bor(P + bit32.band(bit32.arshift(Candidate - Modulus, 31), StrideU), 0)
					end
					do
						local Candidate = bit32.band(buffer.readu32(Chunk, Offset + 6), 0x7FFFFF)
						buffer.writef64(Mat, P, Candidate)
						P = bit32.bor(P + bit32.band(bit32.arshift(Candidate - Modulus, 31), StrideU), 0)
					end
					do
						local Candidate = bit32.band(buffer.readu32(Chunk, Offset + 9), 0x7FFFFF)
						buffer.writef64(Mat, P, Candidate)
						P = bit32.bor(P + bit32.band(bit32.arshift(Candidate - Modulus, 31), StrideU), 0)
					end
					do
						local Candidate = bit32.band(buffer.readu32(Chunk, Offset + 12), 0x7FFFFF)
						buffer.writef64(Mat, P, Candidate)
						P = bit32.bor(P + bit32.band(bit32.arshift(Candidate - Modulus, 31), StrideU), 0)
					end
					do
						local Candidate = bit32.band(buffer.readu32(Chunk, Offset + 15), 0x7FFFFF)
						buffer.writef64(Mat, P, Candidate)
						P = bit32.bor(P + bit32.band(bit32.arshift(Candidate - Modulus, 31), StrideU), 0)
					end
					do
						local Candidate = bit32.band(buffer.readu32(Chunk, Offset + 18), 0x7FFFFF)
						buffer.writef64(Mat, P, Candidate)
						P = bit32.bor(P + bit32.band(bit32.arshift(Candidate - Modulus, 31), StrideU), 0)
					end
					do
						local Candidate = bit32.band(buffer.readu32(Chunk, Offset + 21), 0x7FFFFF)
						buffer.writef64(Mat, P, Candidate)
						P = bit32.bor(P + bit32.band(bit32.arshift(Candidate - Modulus, 31), StrideU), 0)
					end
					Out = P
				end
			end
			if Out < Last then
				FinishExpandAPoly(State, Chunk, Mat, Out, Last, Stride)
			end
		end
	end
end

function Sampling.ExpandA(Rho: buffer, RhoOffset: number, K: number, L: number): buffer
	local Dimensions = K * 16 + L
	local Cached = MATRIX_CACHE_VALUE
	if Cached and MATRIX_CACHE_DIMENSIONS == Dimensions and SeedMatches(MATRIX_CACHE_RHO, Rho, RhoOffset) then
		return Cached
	end
	local Cached2 = MATRIX_CACHE_VALUE_2
	if Cached2 and MATRIX_CACHE_DIMENSIONS_2 == Dimensions and SeedMatches(MATRIX_CACHE_RHO_2, Rho, RhoOffset) then
		MATRIX_CACHE_RHO, MATRIX_CACHE_RHO_2 = MATRIX_CACHE_RHO_2, MATRIX_CACHE_RHO
		MATRIX_CACHE_DIMENSIONS, MATRIX_CACHE_DIMENSIONS_2 = MATRIX_CACHE_DIMENSIONS_2, MATRIX_CACHE_DIMENSIONS
		MATRIX_CACHE_VALUE, MATRIX_CACHE_VALUE_2 = Cached2, Cached
		return Cached2
	end

	local Needed = K * L * (POLY_SIZE * 2)
	local Mat: buffer
	if Cached and MATRIX_CACHE_DIMENSIONS ~= 0 then
		if Cached2 and buffer.len(Cached2) >= Needed then
			Mat = Cached2
		else
			Mat = buffer.create(Needed)
		end
	elseif Cached and buffer.len(Cached) >= Needed then
		Mat = Cached
	else
		Mat = buffer.create(Needed)
	end

	ExpandACore(Rho, RhoOffset, K, L, Mat)

	if Cached and MATRIX_CACHE_DIMENSIONS ~= 0 then
		MATRIX_CACHE_RHO, MATRIX_CACHE_RHO_2 = MATRIX_CACHE_RHO_2, MATRIX_CACHE_RHO
		MATRIX_CACHE_DIMENSIONS_2 = MATRIX_CACHE_DIMENSIONS
		MATRIX_CACHE_VALUE_2 = Cached
	end
	buffer.copy(MATRIX_CACHE_RHO, 0, Rho, RhoOffset, 32)
	MATRIX_CACHE_DIMENSIONS = Dimensions
	MATRIX_CACHE_VALUE = Mat

	return Mat
end

-- SampleS2FromState and SampleS4FromState write up to 15 extra u32s (60 bytes)
-- past BaseOffset + POLY_SIZE on the final lane; callers allocate +64 bytes slack.
-- stylua: ignore start
@native
local function SampleS2FromState(State: buffer, Poly: buffer, BaseOffset: number): ()
	local Comp = COMP_MASK
	local Modulus = Q
	local Out = BaseOffset
	local Last = BaseOffset + POLY_SIZE
	while true do
		Permute(State)
		for Off = 0, 64, 4 do
			local Mask = buffer.readu32(Comp, Off)
			local A = bit32.bxor(buffer.readu32(State, Off), Mask)
			local B = bit32.bxor(buffer.readu32(State, Off + 100), Mask)
			local Even = bit32.bor(
				bit32.bor(bit32.band(A, 0x11111111), bit32.lshift(bit32.band(B, 0x11111111), 1)),
				bit32.bor(bit32.lshift(bit32.band(A, 0x22222222), 1), bit32.lshift(bit32.band(B, 0x22222222), 2))
			)
			local Odd = bit32.bor(
				bit32.bor(bit32.rshift(bit32.band(A, 0x44444444), 2), bit32.rshift(bit32.band(B, 0x44444444), 1)),
				bit32.bor(bit32.rshift(bit32.band(A, 0x88888888), 1), bit32.band(B, 0x88888888))
			)
			local P = bit32.bor(Out, 0)
			do local N = bit32.band(Even, 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(Odd, 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Even, 4), 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Odd, 4), 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Even, 8), 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Odd, 8), 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Even, 12), 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Odd, 12), 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Even, 16), 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Odd, 16), 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Even, 20), 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Odd, 20), 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Even, 24), 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Odd, 24), 15); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.rshift(Even, 28); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			do local N = bit32.rshift(Odd, 28); local Q5 = bit32.band(bit32.rrotate(0xEAA55400, bit32.lshift(N, 1)), 3); local V = bit32.bor(bit32.bor(bit32.bor(bit32.lshift(Q5, 2) + Q5, 0) + 2, 0) - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 15, 31), 2), 0) end
			Out = P
			if P >= Last then
				return
			end
		end
	end
end

@native
local function SampleS4FromState(State: buffer, Poly: buffer, BaseOffset: number): ()
	local Comp = COMP_MASK
	local Modulus = Q
	local Out = BaseOffset
	local Last = BaseOffset + POLY_SIZE
	while true do
		Permute(State)
		for Off = 0, 64, 4 do
			local Mask = buffer.readu32(Comp, Off)
			local A = bit32.bxor(buffer.readu32(State, Off), Mask)
			local B = bit32.bxor(buffer.readu32(State, Off + 100), Mask)
			local Even = bit32.bor(
				bit32.bor(bit32.band(A, 0x11111111), bit32.lshift(bit32.band(B, 0x11111111), 1)),
				bit32.bor(bit32.lshift(bit32.band(A, 0x22222222), 1), bit32.lshift(bit32.band(B, 0x22222222), 2))
			)
			local Odd = bit32.bor(
				bit32.bor(bit32.rshift(bit32.band(A, 0x44444444), 2), bit32.rshift(bit32.band(B, 0x44444444), 1)),
				bit32.bor(bit32.rshift(bit32.band(A, 0x88888888), 1), bit32.band(B, 0x88888888))
			)
			local P = bit32.bor(Out, 0)
			do local N = bit32.band(Even, 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(Odd, 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Even, 4), 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Odd, 4), 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Even, 8), 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Odd, 8), 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Even, 12), 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Odd, 12), 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Even, 16), 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Odd, 16), 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Even, 20), 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Odd, 20), 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Even, 24), 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.band(bit32.rshift(Odd, 24), 15); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.rshift(Even, 28); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			do local N = bit32.rshift(Odd, 28); local V = bit32.bor(4 - N, 0); buffer.writeu32(Poly, P, bit32.bor(bit32.band(bit32.arshift(V, 31), Modulus) + V, 0)); P = bit32.bor(P + bit32.lshift(bit32.rshift(N - 9, 31), 2), 0) end
			Out = P
			if P >= Last then
				return
			end
		end
	end
end
-- stylua: ignore end

@native
local function InitSeed64State(Seed: buffer, State: buffer, Nonce: number): ()
	local Lo = bit32.bor(Nonce, 0x1F0000)
	local T: number
	T = bit32.band(bit32.bxor(bit32.rshift(Lo, 1), Lo), 0x22222222)
	Lo = bit32.bxor(Lo, T, bit32.lshift(T, 1))
	T = bit32.band(bit32.bxor(bit32.rshift(Lo, 2), Lo), 0x0C0C0C0C)
	Lo = bit32.bxor(Lo, T, bit32.lshift(T, 2))
	T = bit32.band(bit32.bxor(bit32.rshift(Lo, 4), Lo), 0x00F000F0)
	Lo = bit32.bxor(Lo, T, bit32.lshift(T, 4))
	T = bit32.band(bit32.bxor(bit32.rshift(Lo, 8), Lo), 0x0000FF00)
	Lo = bit32.bxor(Lo, T, bit32.lshift(T, 8))

	buffer.writef64(State, 0, buffer.readf64(Seed, 0))
	buffer.writef64(State, 8, buffer.readf64(Seed, 8))
	buffer.writef64(State, 16, buffer.readf64(Seed, 16))
	buffer.writef64(State, 24, buffer.readf64(Seed, 24))
	buffer.writef64(State, 100, buffer.readf64(Seed, 32))
	buffer.writef64(State, 108, buffer.readf64(Seed, 40))
	buffer.writef64(State, 116, buffer.readf64(Seed, 48))
	buffer.writef64(State, 124, buffer.readf64(Seed, 56))
	buffer.writeu32(State, 32, bit32.bnot(bit32.band(Lo, 0xFFFF)))
	buffer.writeu32(State, 132, bit32.bnot(bit32.rshift(Lo, 16)))
	ZeroTailFrom36(State)
end

function Sampling.ExpandSPair(
	RhoPrime: buffer,
	RhoPrimeOffset: number,
	S1: buffer,
	S2: buffer,
	Eta: number,
	L: number,
	K: number
): ()
	local State = STATE
	local Seed = SEED
	local Sampler = if Eta == 2 then SampleS2FromState else SampleS4FromState

	InterleaveSeed(RhoPrime, RhoPrimeOffset, 8, Seed, 32)
	for I = 0, L - 1 do
		InitSeed64State(Seed, State, I)
		Sampler(State, S1, I * POLY_SIZE)
	end
	for I = 0, K - 1 do
		InitSeed64State(Seed, State, L + I)
		Sampler(State, S2, I * POLY_SIZE)
	end
end

function Sampling.PrepareMaskSeed(Seed: buffer): ()
	InterleaveSeed(Seed, 0, 8, MASK_SEED, 32)
end

@native
function Sampling.ExpandMaskPrepared(Nonce: number, Vec: buffer, Gamma1: number, L: number): ()
	local Bits = if Gamma1 == 131072 then 18 else 20
	local TailBytes = if Gamma1 == 131072 then 32 else 128
	local State = STATE
	local SeedBuf = MASK_SEED
	local Squeeze = EXPAND_MASK_SQUEEZE

	for I = 0, L - 1 do
		InitSeed64State(SeedBuf, State, Nonce + I)
		for OutOffset = 0, 408, 136 do
			Permute(State)
			Extract(State, Squeeze, OutOffset, 136)
		end
		Permute(State)
		Extract(State, Squeeze, 544, TailBytes)
		BitPack.DecodeCentered(Squeeze, 0, N, Gamma1, Bits, Vec, I * POLY_SIZE)
	end
end

@native
function Sampling.SampleInBall(Seed: buffer, SeedOffset: number, SeedLength: number, Poly: buffer, Tau: number): ()
	buffer.fill(Poly, 0, 0, POLY_SIZE)

	local State = STATE
	local Lanes = SeedLength // 8
	ZeroState(State)
	InterleaveSeed(Seed, SeedOffset, Lanes, State, 100)
	local DomainOffset = Lanes * 4
	buffer.writeu32(State, DomainOffset, bit32.bxor(buffer.readu32(State, DomainOffset), 7))
	buffer.writeu32(State, DomainOffset + 100, bit32.bxor(buffer.readu32(State, DomainOffset + 100), 3))
	buffer.writeu32(State, 164, 0x80000000)

	local Squeeze = SAMPLE_BALL_SQUEEZE
	Permute(State)
	Extract(State, Squeeze, 0, 136)

	local TauBits = buffer.readu32(Squeeze, 0)
	local TauBitsHigh = buffer.readu32(Squeeze, 4)
	local From = N - Tau
	local Mid = From + 32
	local I = From
	local ModulusMinus1 = Q - 1
	local ByteOffset = 8

	while true do
		while I < N and ByteOffset < 136 do
			local J = buffer.readu8(Squeeze, ByteOffset)
			ByteOffset += 1
			if J <= I then
				local S = bit32.band(TauBits, 1)
				TauBits = bit32.rshift(TauBits, 1)
				buffer.writeu32(Poly, I * 4, buffer.readu32(Poly, J * 4))
				buffer.writeu32(Poly, J * 4, if S == 0 then 1 else ModulusMinus1)
				I += 1
				if I == Mid then
					TauBits = TauBitsHigh
				end
			end
		end
		if I >= N then
			break
		end
		Permute(State)
		Extract(State, Squeeze, 0, 136)
		ByteOffset = 0
	end
end

function Sampling.ClearCaches(): ()
	buffer.fill(STATE, 0, 0)
	buffer.fill(SEED, 0, 0)
	buffer.fill(MASK_SEED, 0, 0)
	buffer.fill(EXPAND_A_CHUNK, 0, 0)
	buffer.fill(EXPAND_MASK_SQUEEZE, 0, 0)
	buffer.fill(SAMPLE_BALL_SQUEEZE, 0, 0)
	buffer.fill(MATRIX_CACHE_RHO, 0, 0)
	MATRIX_CACHE_DIMENSIONS = 0
	MATRIX_CACHE_VALUE = nil
	buffer.fill(MATRIX_CACHE_RHO_2, 0, 0)
	MATRIX_CACHE_DIMENSIONS_2 = 0
	MATRIX_CACHE_VALUE_2 = nil
end

return table.freeze(Sampling)
