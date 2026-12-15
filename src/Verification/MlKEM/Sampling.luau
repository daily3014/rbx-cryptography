--[=[
	ML-KEM Sampling Module

	Provides cryptographic sampling functions for ML-KEM:
	- SampleNttFromState: Rejection sampling for uniform polynomials in NTT domain
	- SamplePolyCbd2/3FromState: Direct-from-Keccak-state SWAR CBD writing signed f64
		(in SHA3's bit-interleaved state, bit 2k of lane L is bit k of A at State[L*4]
		and bit 2k+1 is bit k of B at State[100+L*4], so CBD2 computes all 16
		coefficients per lane without de-interleaving)
	- GenerateMatrix: Generates k x k transposed [coeff][i][j] f64 matrix A from rho
	- GenerateKeyGenVectors / GenerateEncryptVectors: Fused noise vector sampling
--]=]

--!strict
--!optimize 2

local SHA3 = require("../../Hashing/SHA3")
local Permute = SHA3.Permute_Internal
local Extract = SHA3.Extract_Internal

local STATE: buffer = buffer.create(200)
local SEED_BUF: buffer = buffer.create(32)
local WORK_CHUNK: buffer = buffer.create(196)

local COMP_MASK: buffer = buffer.create(17 * 4)
buffer.writeu32(COMP_MASK, 1 * 4, 0xFFFFFFFF)
buffer.writeu32(COMP_MASK, 2 * 4, 0xFFFFFFFF)
buffer.writeu32(COMP_MASK, 8 * 4, 0xFFFFFFFF)
buffer.writeu32(COMP_MASK, 12 * 4, 0xFFFFFFFF)

local MATRIX_CACHE_RHO: buffer = buffer.create(32)
local MATRIX_CACHE_K = 0
local MATRIX_CACHE_VALUE: buffer? = nil
local MATRIX_CACHE_RHO_2: buffer = buffer.create(32)
local MATRIX_CACHE_K_2 = 0
local MATRIX_CACHE_VALUE_2: buffer? = nil

@native
local function InterleaveSeed32(Src: buffer, SrcOffset: number, Dst: buffer): ()
	for Lane = 0, 3 do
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
		buffer.writeu32(Dst, 16 + Lane * 4, bit32.bor(bit32.rshift(Lo, 16), bit32.band(Hi, 0xFFFF0000)))
	end
	buffer.writeu32(Dst, 4, bit32.bnot(buffer.readu32(Dst, 4)))
	buffer.writeu32(Dst, 20, bit32.bnot(buffer.readu32(Dst, 20)))
	buffer.writeu32(Dst, 8, bit32.bnot(buffer.readu32(Dst, 8)))
	buffer.writeu32(Dst, 24, bit32.bnot(buffer.readu32(Dst, 24)))
end

-- stylua: ignore start
@native
local function ZeroTailState(State: buffer, Lane16Odd: number, Lane20Odd: number): ()
	buffer.writef64(State, 20, 0); buffer.writeu32(State, 28, 0); buffer.writeu32(State, 32, 0xFFFFFFFF); buffer.writef64(State, 36, 0)
	buffer.writeu32(State, 44, 0); buffer.writeu32(State, 48, 0xFFFFFFFF); buffer.writef64(State, 52, 0); buffer.writef64(State, 60, 0)
	buffer.writeu32(State, 68, 0xFFFFFFFF); buffer.writef64(State, 72, 0); buffer.writeu32(State, 80, 0xFFFFFFFF); buffer.writef64(State, 84, 0); buffer.writef64(State, 92, 0)
	buffer.writef64(State, 120, 0); buffer.writeu32(State, 128, 0); buffer.writeu32(State, 132, 0xFFFFFFFF); buffer.writef64(State, 136, 0)
	buffer.writeu32(State, 144, 0); buffer.writeu32(State, 148, 0xFFFFFFFF); buffer.writef64(State, 152, 0); buffer.writeu32(State, 160, 0); buffer.writeu32(State, 164, Lane16Odd)
	buffer.writeu32(State, 168, 0xFFFFFFFF); buffer.writef64(State, 172, 0); buffer.writeu32(State, 180, Lane20Odd); buffer.writef64(State, 184, 0); buffer.writef64(State, 192, 0)
end
-- stylua: ignore end

@native
local function SamplePolyCbd2FromState(State: buffer, Poly: buffer, BaseOffset: number): ()
	local Comp = COMP_MASK
	for Lane = 0, 15 do
		local Mask = buffer.readu32(Comp, Lane * 4)
		local A = bit32.bxor(buffer.readu32(State, Lane * 4), Mask)
		local B = bit32.bxor(buffer.readu32(State, 100 + Lane * 4), Mask)
		local Sa = bit32.bor(bit32.band(A, 0x55555555) + bit32.band(B, 0x55555555), 0)
		local Sb = bit32.bor(bit32.band(bit32.rshift(A, 1), 0x55555555) + bit32.band(bit32.rshift(B, 1), 0x55555555), 0)
		local De = bit32.bor(bit32.bor(bit32.band(Sa, 0x33333333) + 0x22222222, 0) - bit32.band(Sb, 0x33333333), 0)
		local Do = bit32.bor(
			bit32.bor(bit32.band(bit32.rshift(Sa, 2), 0x33333333) + 0x22222222, 0)
				- bit32.band(bit32.rshift(Sb, 2), 0x33333333),
			0
		)
		local Out = BaseOffset + Lane * 128
		local _ = buffer.readf64(Poly, Out)
		local _ = buffer.readf64(Poly, Out + 120)
		buffer.writef64(Poly, Out + 0, bit32.band(De, 7) - 2)
		buffer.writef64(Poly, Out + 8, bit32.band(Do, 7) - 2)
		buffer.writef64(Poly, Out + 16, bit32.band(bit32.rshift(De, 4), 7) - 2)
		buffer.writef64(Poly, Out + 24, bit32.band(bit32.rshift(Do, 4), 7) - 2)
		buffer.writef64(Poly, Out + 32, bit32.band(bit32.rshift(De, 8), 7) - 2)
		buffer.writef64(Poly, Out + 40, bit32.band(bit32.rshift(Do, 8), 7) - 2)
		buffer.writef64(Poly, Out + 48, bit32.band(bit32.rshift(De, 12), 7) - 2)
		buffer.writef64(Poly, Out + 56, bit32.band(bit32.rshift(Do, 12), 7) - 2)
		buffer.writef64(Poly, Out + 64, bit32.band(bit32.rshift(De, 16), 7) - 2)
		buffer.writef64(Poly, Out + 72, bit32.band(bit32.rshift(Do, 16), 7) - 2)
		buffer.writef64(Poly, Out + 80, bit32.band(bit32.rshift(De, 20), 7) - 2)
		buffer.writef64(Poly, Out + 88, bit32.band(bit32.rshift(Do, 20), 7) - 2)
		buffer.writef64(Poly, Out + 96, bit32.band(bit32.rshift(De, 24), 7) - 2)
		buffer.writef64(Poly, Out + 104, bit32.band(bit32.rshift(Do, 24), 7) - 2)
		buffer.writef64(Poly, Out + 112, bit32.rshift(De, 28) - 2)
		buffer.writef64(Poly, Out + 120, bit32.rshift(Do, 28) - 2)
	end
end

-- stylua: ignore start
@native
local function SamplePolyCbd3FromState(State: buffer, Poly: buffer, BaseOffset: number): ()
	local Comp = COMP_MASK
	local Lanes = WORK_CHUNK
	for Lane = 0, 16 do
		local Off = Lane * 4
		local Mask = buffer.readu32(Comp, Off)
		buffer.writeu32(Lanes, Off, bit32.bxor(buffer.readu32(State, Off), Mask))
		buffer.writeu32(Lanes, 96 + Off, bit32.bxor(buffer.readu32(State, 100 + Off), Mask))
	end
	Permute(State)
	for Lane = 0, 6 do
		local Off = Lane * 4
		local Mask = buffer.readu32(Comp, Off)
		buffer.writeu32(Lanes, 68 + Off, bit32.bxor(buffer.readu32(State, Off), Mask))
		buffer.writeu32(Lanes, 164 + Off, bit32.bxor(buffer.readu32(State, 100 + Off), Mask))
	end
	for Group = 0, 15 do
		local In = Group * 6
		local Out = BaseOffset + Group * 128
		local _ = buffer.readf64(Poly, Out)
		local _ = buffer.readf64(Poly, Out + 120)
		do
			local E = bit32.band(buffer.readu32(Lanes, In), 0xFFFFFF)
			local O = bit32.band(buffer.readu32(Lanes, 96 + In), 0xFFFFFF)
			local Sa = bit32.bor(bit32.bor(bit32.band(E, 0x249249) + bit32.band(O, 0x249249), 0) + bit32.band(bit32.rshift(E, 1), 0x249249), 0)
			local Sb = bit32.bor(bit32.bor(bit32.band(bit32.rshift(O, 1), 0x249249) + bit32.band(bit32.rshift(E, 2), 0x249249), 0) + bit32.band(bit32.rshift(O, 2), 0x249249), 0)
			local De = bit32.bor(bit32.bor(bit32.band(Sa, 0x1C71C7) + 0x0C30C3, 0) - bit32.band(Sb, 0x1C71C7), 0)
			local Do = bit32.bor(bit32.bor(bit32.band(bit32.rshift(Sa, 3), 0x1C71C7) + 0x0C30C3, 0) - bit32.band(bit32.rshift(Sb, 3), 0x1C71C7), 0)
			buffer.writef64(Poly, Out + 0, bit32.band(De, 7) - 3)
			buffer.writef64(Poly, Out + 8, bit32.band(Do, 7) - 3)
			buffer.writef64(Poly, Out + 16, bit32.band(bit32.rshift(De, 6), 7) - 3)
			buffer.writef64(Poly, Out + 24, bit32.band(bit32.rshift(Do, 6), 7) - 3)
			buffer.writef64(Poly, Out + 32, bit32.band(bit32.rshift(De, 12), 7) - 3)
			buffer.writef64(Poly, Out + 40, bit32.band(bit32.rshift(Do, 12), 7) - 3)
			buffer.writef64(Poly, Out + 48, bit32.rshift(De, 18) - 3)
			buffer.writef64(Poly, Out + 56, bit32.rshift(Do, 18) - 3)
		end
		do
			local E = bit32.band(buffer.readu32(Lanes, In + 3), 0xFFFFFF)
			local O = bit32.band(buffer.readu32(Lanes, 99 + In), 0xFFFFFF)
			local Sa = bit32.bor(bit32.bor(bit32.band(E, 0x249249) + bit32.band(O, 0x249249), 0) + bit32.band(bit32.rshift(E, 1), 0x249249), 0)
			local Sb = bit32.bor(bit32.bor(bit32.band(bit32.rshift(O, 1), 0x249249) + bit32.band(bit32.rshift(E, 2), 0x249249), 0) + bit32.band(bit32.rshift(O, 2), 0x249249), 0)
			local De = bit32.bor(bit32.bor(bit32.band(Sa, 0x1C71C7) + 0x0C30C3, 0) - bit32.band(Sb, 0x1C71C7), 0)
			local Do = bit32.bor(bit32.bor(bit32.band(bit32.rshift(Sa, 3), 0x1C71C7) + 0x0C30C3, 0) - bit32.band(bit32.rshift(Sb, 3), 0x1C71C7), 0)
			buffer.writef64(Poly, Out + 64, bit32.band(De, 7) - 3)
			buffer.writef64(Poly, Out + 72, bit32.band(Do, 7) - 3)
			buffer.writef64(Poly, Out + 80, bit32.band(bit32.rshift(De, 6), 7) - 3)
			buffer.writef64(Poly, Out + 88, bit32.band(bit32.rshift(Do, 6), 7) - 3)
			buffer.writef64(Poly, Out + 96, bit32.band(bit32.rshift(De, 12), 7) - 3)
			buffer.writef64(Poly, Out + 104, bit32.band(bit32.rshift(Do, 12), 7) - 3)
			buffer.writef64(Poly, Out + 112, bit32.rshift(De, 18) - 3)
			buffer.writef64(Poly, Out + 120, bit32.rshift(Do, 18) - 3)
		end
	end
end
-- stylua: ignore end

@native
local function SampleNttFromState(State: buffer, Mat: buffer, PolyBase: number, Stride: number): ()
	local Chunk = WORK_CHUNK
	local Out = PolyBase
	local Last = PolyBase + 256 * Stride
	while true do
		Permute(State)
		Extract(State, Chunk, 0, 168)
		local OutInt = bit32.bor(Out, 0)
		local S = bit32.bor(Stride, 0)
		for Offset = 0, 144, 24 do
			local P = bit32.bor(OutInt, 0)
			do
				local W = buffer.readu32(Chunk, Offset + 0)
				local D1, D2 = bit32.band(W, 0xFFF), bit32.band(bit32.rshift(W, 12), 0xFFF)
				buffer.writef64(Mat, P, D1)
				P = bit32.bor(P + bit32.band(bit32.arshift(D1 - 3329, 31), S), 0)
				buffer.writef64(Mat, P, D2)
				P = bit32.bor(P + bit32.band(bit32.arshift(D2 - 3329, 31), S), 0)
			end
			do
				local W = buffer.readu32(Chunk, Offset + 3)
				local D1, D2 = bit32.band(W, 0xFFF), bit32.band(bit32.rshift(W, 12), 0xFFF)
				buffer.writef64(Mat, P, D1)
				P = bit32.bor(P + bit32.band(bit32.arshift(D1 - 3329, 31), S), 0)
				buffer.writef64(Mat, P, D2)
				P = bit32.bor(P + bit32.band(bit32.arshift(D2 - 3329, 31), S), 0)
			end
			do
				local W = buffer.readu32(Chunk, Offset + 6)
				local D1, D2 = bit32.band(W, 0xFFF), bit32.band(bit32.rshift(W, 12), 0xFFF)
				buffer.writef64(Mat, P, D1)
				P = bit32.bor(P + bit32.band(bit32.arshift(D1 - 3329, 31), S), 0)
				buffer.writef64(Mat, P, D2)
				P = bit32.bor(P + bit32.band(bit32.arshift(D2 - 3329, 31), S), 0)
			end
			do
				local W = buffer.readu32(Chunk, Offset + 9)
				local D1, D2 = bit32.band(W, 0xFFF), bit32.band(bit32.rshift(W, 12), 0xFFF)
				buffer.writef64(Mat, P, D1)
				P = bit32.bor(P + bit32.band(bit32.arshift(D1 - 3329, 31), S), 0)
				buffer.writef64(Mat, P, D2)
				P = bit32.bor(P + bit32.band(bit32.arshift(D2 - 3329, 31), S), 0)
			end
			do
				local W = buffer.readu32(Chunk, Offset + 12)
				local D1, D2 = bit32.band(W, 0xFFF), bit32.band(bit32.rshift(W, 12), 0xFFF)
				buffer.writef64(Mat, P, D1)
				P = bit32.bor(P + bit32.band(bit32.arshift(D1 - 3329, 31), S), 0)
				buffer.writef64(Mat, P, D2)
				P = bit32.bor(P + bit32.band(bit32.arshift(D2 - 3329, 31), S), 0)
			end
			do
				local W = buffer.readu32(Chunk, Offset + 15)
				local D1, D2 = bit32.band(W, 0xFFF), bit32.band(bit32.rshift(W, 12), 0xFFF)
				buffer.writef64(Mat, P, D1)
				P = bit32.bor(P + bit32.band(bit32.arshift(D1 - 3329, 31), S), 0)
				buffer.writef64(Mat, P, D2)
				P = bit32.bor(P + bit32.band(bit32.arshift(D2 - 3329, 31), S), 0)
			end
			do
				local W = buffer.readu32(Chunk, Offset + 18)
				local D1, D2 = bit32.band(W, 0xFFF), bit32.band(bit32.rshift(W, 12), 0xFFF)
				buffer.writef64(Mat, P, D1)
				P = bit32.bor(P + bit32.band(bit32.arshift(D1 - 3329, 31), S), 0)
				buffer.writef64(Mat, P, D2)
				P = bit32.bor(P + bit32.band(bit32.arshift(D2 - 3329, 31), S), 0)
			end
			do
				local W = buffer.readu32(Chunk, Offset + 21)
				local D1, D2 = bit32.band(W, 0xFFF), bit32.band(bit32.rshift(W, 12), 0xFFF)
				buffer.writef64(Mat, P, D1)
				P = bit32.bor(P + bit32.band(bit32.arshift(D1 - 3329, 31), S), 0)
				buffer.writef64(Mat, P, D2)
				P = bit32.bor(P + bit32.band(bit32.arshift(D2 - 3329, 31), S), 0)
			end
			OutInt = P
			if P >= Last then
				return
			end
		end
		Out = OutInt
	end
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

-- stylua: ignore start
@native
local function GenerateMatrixCore(K: number, Rho: buffer, RhoOffset: number, Matrix: buffer, Stride: number): ()
	local State = STATE
	local SeedBuf = SEED_BUF
	InterleaveSeed32(Rho, RhoOffset, SeedBuf)

	for I = 0, K - 1 do
		local IA = bit32.bor(0x700, bit32.lshift(bit32.band(I, 1), 4))
		local IB = bit32.bor(0x300, bit32.lshift(bit32.rshift(I, 1), 4))
		for J = 0, K - 1 do
			buffer.writef64(State, 0, buffer.readf64(SeedBuf, 0)); buffer.writef64(State, 100, buffer.readf64(SeedBuf, 16))
			buffer.writef64(State, 8, buffer.readf64(SeedBuf, 8)); buffer.writef64(State, 108, buffer.readf64(SeedBuf, 24))
			buffer.writeu32(State, 16, bit32.bor(IA, bit32.band(J, 1)))
			buffer.writeu32(State, 116, bit32.bor(IB, bit32.rshift(J, 1)))
			ZeroTailState(State, 0, 0x7FFFFFFF)
			SampleNttFromState(State, Matrix, (I * K + J) * 8, Stride)
		end
	end
end

local function GenerateMatrix(K: number, Rho: buffer, RhoOffset: number): buffer
	local Cached = MATRIX_CACHE_VALUE
	if Cached and MATRIX_CACHE_K == K and SeedMatches(MATRIX_CACHE_RHO, Rho, RhoOffset) then
		return Cached
	end
	local Cached2 = MATRIX_CACHE_VALUE_2
	if Cached2 and MATRIX_CACHE_K_2 == K and SeedMatches(MATRIX_CACHE_RHO_2, Rho, RhoOffset) then
		MATRIX_CACHE_RHO, MATRIX_CACHE_RHO_2 = MATRIX_CACHE_RHO_2, MATRIX_CACHE_RHO
		MATRIX_CACHE_K, MATRIX_CACHE_K_2 = MATRIX_CACHE_K_2, MATRIX_CACHE_K
		MATRIX_CACHE_VALUE, MATRIX_CACHE_VALUE_2 = Cached2, Cached
		return Cached2
	end

	local Stride = K * K * 8
	local Needed = 272 * Stride
	local Matrix: buffer
	if Cached and MATRIX_CACHE_K ~= 0 then
		if Cached2 and buffer.len(Cached2) >= Needed then
			Matrix = Cached2
		else
			Matrix = buffer.create(Needed)
		end
	elseif Cached and buffer.len(Cached) >= Needed then
		Matrix = Cached
	else
		Matrix = buffer.create(Needed)
	end

	GenerateMatrixCore(K, Rho, RhoOffset, Matrix, Stride)

	if Cached and MATRIX_CACHE_K ~= 0 then
		MATRIX_CACHE_RHO, MATRIX_CACHE_RHO_2 = MATRIX_CACHE_RHO_2, MATRIX_CACHE_RHO
		MATRIX_CACHE_K_2 = MATRIX_CACHE_K
		MATRIX_CACHE_VALUE_2 = Cached
	end
	local CacheRho = MATRIX_CACHE_RHO
	buffer.writef64(CacheRho, 0, buffer.readf64(Rho, RhoOffset))
	buffer.writef64(CacheRho, 8, buffer.readf64(Rho, RhoOffset + 8))
	buffer.writef64(CacheRho, 16, buffer.readf64(Rho, RhoOffset + 16))
	buffer.writef64(CacheRho, 24, buffer.readf64(Rho, RhoOffset + 24))
	MATRIX_CACHE_K = K
	MATRIX_CACHE_VALUE = Matrix

	return Matrix
end

@native
local function GenerateVectorWithSeed(K: number, Eta: number, Nonce: number, Output: buffer): ()
	local State = STATE
	local SeedBuf = SEED_BUF
	local RA0, RA1 = buffer.readu32(SeedBuf, 0), buffer.readu32(SeedBuf, 4)
	local RA2, RA3 = buffer.readu32(SeedBuf, 8), buffer.readu32(SeedBuf, 12)
	local RB0, RB1 = buffer.readu32(SeedBuf, 16), buffer.readu32(SeedBuf, 20)
	local RB2, RB3 = buffer.readu32(SeedBuf, 24), buffer.readu32(SeedBuf, 28)

	for I = 0, K - 1 do
		local NonceBits = Nonce + I
		local T = bit32.band(bit32.bxor(bit32.rshift(NonceBits, 1), NonceBits), 0x22)
		NonceBits = bit32.bxor(NonceBits, T, bit32.lshift(T, 1))
		T = bit32.band(bit32.bxor(bit32.rshift(NonceBits, 2), NonceBits), 0x0C)
		NonceBits = bit32.bxor(NonceBits, T, bit32.lshift(T, 2))

		buffer.writeu32(State, 0, RA0); buffer.writeu32(State, 100, RB0)
		buffer.writeu32(State, 4, RA1); buffer.writeu32(State, 104, RB1)
		buffer.writeu32(State, 8, RA2); buffer.writeu32(State, 108, RB2)
		buffer.writeu32(State, 12, RA3); buffer.writeu32(State, 112, RB3)
		buffer.writeu32(State, 16, bit32.bor(0x70, bit32.band(NonceBits, 0xF)))
		buffer.writeu32(State, 116, bit32.bor(0x30, bit32.rshift(NonceBits, 4)))
		ZeroTailState(State, 0x80000000, 0xFFFFFFFF)

		Permute(State)
		if Eta == 2 then
			SamplePolyCbd2FromState(State, Output, I * 2048)
		else
			SamplePolyCbd3FromState(State, Output, I * 2048)
		end
	end
end
-- stylua: ignore end

local Sampling = {
	GenerateMatrix = GenerateMatrix,
}

function Sampling.GenerateKeyGenVectors(
	K: number,
	Eta1: number,
	Seed: buffer,
	SeedOffset: number,
	S: buffer,
	E: buffer
): ()
	InterleaveSeed32(Seed, SeedOffset, SEED_BUF)
	GenerateVectorWithSeed(K, Eta1, 0, S)
	GenerateVectorWithSeed(K, Eta1, K, E)
end

function Sampling.GenerateEncryptVectors(
	K: number,
	Eta1: number,
	Eta2: number,
	Seed: buffer,
	SeedOffset: number,
	R: buffer,
	E1: buffer,
	E2: buffer
): ()
	InterleaveSeed32(Seed, SeedOffset, SEED_BUF)
	GenerateVectorWithSeed(K, Eta1, 0, R)
	GenerateVectorWithSeed(K, Eta2, K, E1)
	GenerateVectorWithSeed(1, Eta2, 2 * K, E2)
end

function Sampling.ClearCaches(): ()
	buffer.fill(STATE, 0, 0)
	buffer.fill(SEED_BUF, 0, 0)
	buffer.fill(WORK_CHUNK, 0, 0)
	buffer.fill(MATRIX_CACHE_RHO, 0, 0)
	MATRIX_CACHE_K = 0
	buffer.fill(MATRIX_CACHE_RHO_2, 0, 0)
	MATRIX_CACHE_K_2 = 0
	MATRIX_CACHE_VALUE_2 = nil
end

return table.freeze(Sampling)
