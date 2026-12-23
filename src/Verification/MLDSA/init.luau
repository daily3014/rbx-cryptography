--!strict
--!optimize 2

--[=[
	ML-DSA (FIPS 204) Digital Signature Algorithm

	Post-quantum digital signature scheme (MLDSA44, MLDSA65, MLDSA87).
	Signing exits early per polynomial on rejection and is not constant-time.

	Trust boundary:
		NewVerifier treats PublicKey as untrusted network input (returns nil on
		wrong type or length). NewSigner throws on wrong type or length and
		returns nil if S1/S2 coefficients are out of range per FIPS 204.

	Example usage:
		local Pk, Sk = MLDSA65.GenerateKeys()
		local Signer = MLDSA65.NewSigner(Sk)
		local Verifier = MLDSA65.NewVerifier(Pk)
		local Sig = Signer and Signer.Sign(Message)
		local Valid = Sig ~= nil and Verifier ~= nil and Verifier.Verify(Message, Sig)
--]=]

local Lazy = require("../Lazy")
local Caches = require("../Caches")
local SHA3 = require("../Hashing/SHA3/Keccak")
local NTT = require("@self/NTT")
local PolyVec = require("@self/PolyVec")
local BitPack = require("@self/BitPack")
local Sampling = require("@self/Sampling")
local CtCompareMask = require("../Utilities/Functions").CtCompareMask

export type Signer = {
	read Sign: (Message: buffer, Context: buffer?, Output: buffer?) -> buffer?,
	read SignDeterministic: (Message: buffer, Context: buffer?, Output: buffer?) -> buffer?,
	read SignWithRandom: (Message: buffer, Random: buffer, Context: buffer?, Output: buffer?) -> buffer?,
	read SignPreFormatted: (MPrime: buffer, Random: buffer, Output: buffer?) -> buffer?,
	read SignPreHashed: (Mu: buffer, Random: buffer, Output: buffer?) -> buffer?,
	read Clear: () -> (),
}

export type Verifier = {
	read Verify: (Message: buffer, Signature: buffer, Context: buffer?) -> boolean,
	read Clear: () -> (),
}

type Scratch = {
	MaxK: number,
	MaxL: number,
	Y: buffer,
	YHat: buffer,
	W: buffer,
	R: buffer,
	Product: buffer,
	C: buffer,
	Hints: buffer,
	CTilda: buffer,
	ChallengeInput: buffer,
}

local KEYGEN_SEED_BYTE_LEN = 32
local RND_BYTE_LEN = 32
local MU_BYTE_LEN = 64
local Q_BIT_WIDTH = 23
local N = 256
local Q = 8380417
local POLY_SIZE = N * 4
local POLY_F64_SIZE = N * 8

local SEED_HASH_INPUT: buffer = buffer.create(34)
local SEED_HASH: buffer = buffer.create(128)
local RHO_PRIME_INPUT: buffer = buffer.create(128)
local RHO_PRIME: buffer = buffer.create(64)
local MU_OUT: buffer = buffer.create(64)
local MU_PREFIX: buffer = buffer.create(321)
local EMPTY_CONTEXT: buffer = buffer.create(0)
local ZERO_RND: buffer = buffer.create(RND_BYTE_LEN)

local SCRATCH: Scratch? = nil
local KEYGEN_A: buffer? = nil

local function BitWidth(Value: number): number
	return 32 - bit32.countlz(Value)
end

local function PubKeyLen(K: number, D: number): number
	return 32 + K * 32 * (Q_BIT_WIDTH - D)
end

local function SecKeyLen(K: number, L: number, Eta: number, D: number): number
	return 128 + 32 * (BitWidth(2 * Eta) * (K + L) + K * D)
end

local function SigLen(K: number, L: number, Gamma1: number, Omega: number, Lambda: number): number
	return math.floor((2 * Lambda) / 8) + 32 * L * BitWidth(Gamma1) + Omega + K
end

local function ZeroScratch(Work: Scratch): ()
	buffer.fill(Work.Y, 0, 0)
	buffer.fill(Work.YHat, 0, 0)
	buffer.fill(Work.W, 0, 0)
	buffer.fill(Work.R, 0, 0)
	buffer.fill(Work.Product, 0, 0)
	buffer.fill(Work.C, 0, 0)
	buffer.fill(Work.Hints, 0, 0)
	buffer.fill(Work.CTilda, 0, 0)
	buffer.fill(Work.ChallengeInput, 0, 0)
end

local function ScratchFor(K: number, L: number, W1Bw: number, CTildaSize: number): Scratch
	local Existing = SCRATCH
	local ChallengeLen = 64 + K * W1Bw * 32
	-- stylua: ignore
	if Existing and Existing.MaxK >= K and Existing.MaxL >= L and buffer.len(Existing.CTilda) >= CTildaSize and buffer.len(Existing.ChallengeInput) >= ChallengeLen then
		return Existing
	end
	if Existing then
		ZeroScratch(Existing)
	end

	local VectorL = L * POLY_SIZE
	local VectorK = K * POLY_SIZE
	local VectorLF64 = L * POLY_F64_SIZE
	local VectorKF64 = K * POLY_F64_SIZE
	local Created: Scratch = {
		MaxK = K,
		MaxL = L,
		Y = buffer.create(VectorL + 64),
		YHat = buffer.create(VectorLF64),
		W = buffer.create(VectorKF64),
		R = buffer.create(VectorK),
		Product = buffer.create(VectorK + 64),
		C = buffer.create(POLY_F64_SIZE),
		Hints = buffer.create(K * N),
		CTilda = buffer.create(CTildaSize),
		ChallengeInput = buffer.create(ChallengeLen),
	}
	SCRATCH = Created
	return Created
end

-- stylua: ignore
local function HashMessageInto(Tr: buffer, TrOffset: number, Ctx: buffer, Msg: buffer, Output: buffer, OutputOffset: number): ()
	local ContextLength: number = buffer.len(Ctx)
	local MsgLength: number = buffer.len(Msg)
	local Prefix = MU_PREFIX
	buffer.copy(Prefix, 0, Tr, TrOffset, 64)
	buffer.writeu8(Prefix, 64, 0)
	buffer.writeu8(Prefix, 65, ContextLength)
	buffer.copy(Prefix, 66, Ctx, 0, ContextLength)
	SHA3.SHAKE256_TwoPart_Into(Prefix, 0, 66 + ContextLength, Msg, 0, MsgLength, Output, OutputOffset, 64)
end

-- stylua: ignore
local function Keygen(Seed: buffer, PubKey: buffer, SecKey: buffer, K: number, L: number, D: number, Eta: number, W1Bw: number, CTildaSize: number, PubKeyByteLen: number): ()
	local EtaBw = BitWidth(2 * Eta)
	local S1Offset = 128
	local S2Offset = S1Offset + L * EtaBw * 32
	local T0Offset = S2Offset + K * EtaBw * 32

	buffer.copy(SEED_HASH_INPUT, 0, Seed, 0, 32)
	buffer.writeu8(SEED_HASH_INPUT, 32, K)
	buffer.writeu8(SEED_HASH_INPUT, 33, L)
	SHA3.SHAKE256_Into(SEED_HASH_INPUT, 0, 34, SEED_HASH, 0, 128)

	local A = Sampling.ExpandA(SEED_HASH, 0, K, L, KEYGEN_A)
	KEYGEN_A = A
	local Work = ScratchFor(K, L, W1Bw, CTildaSize)
	local S1 = Work.Y
	local S1Hat = Work.YHat
	local S2 = Work.Product
	local T = Work.W
	local T1 = Work.R
	local T0 = T

	Sampling.ExpandSPair(SEED_HASH, 32, S1, S2, Eta, L, K)

	PolyVec.ForwardNTTInto(S1, S1Hat, L)
	PolyVec.MatrixMultiply(A, S1Hat, T, L)
	PolyVec.InverseNTT(T, K)
	PolyVec.Power2RoundSum(T, S2, T1, T0, K)

	buffer.copy(PubKey, 0, SEED_HASH, 0, 32)
	BitPack.EncodeT1(T1, 0, K * N, PubKey, 32)

	buffer.copy(SecKey, 0, SEED_HASH, 0, 32)
	buffer.copy(SecKey, 32, SEED_HASH, 96, 32)
	SHA3.SHAKE256_Into(PubKey, 0, PubKeyByteLen, SecKey, 64, 64)
	BitPack.EncodeCentered(S1, 0, L * N, Eta, EtaBw, SecKey, S1Offset)
	BitPack.EncodeCentered(S2, 0, K * N, Eta, EtaBw, SecKey, S2Offset)
	BitPack.EncodeCentered(T0, 0, K * N, bit32.lshift(1, D - 1), D, SecKey, T0Offset)
end

-- stylua: ignore
local function SignMuPrepared(Mu: buffer, Rnd: buffer, KSeed: buffer, S12: buffer, T0: buffer, MatrixA: buffer, Sig: buffer, K: number, L: number, Gamma1: number, Gamma2: number, Tau: number, Beta: number, Omega: number, W1Bw: number, CTildaSize: number, Gamma1Bw: number): boolean
	buffer.copy(RHO_PRIME_INPUT, 0, KSeed, 0, 32)
	buffer.copy(RHO_PRIME_INPUT, 32, Rnd, 0, 32)
	buffer.copy(RHO_PRIME_INPUT, 64, Mu, 0, 64)
	SHA3.SHAKE256_Into(RHO_PRIME_INPUT, 0, 128, RHO_PRIME, 0, 64)

	local Work = ScratchFor(K, L, W1Bw, CTildaSize)
	local Y = Work.Y
	local YHat = Work.YHat
	local W = Work.W
	local Z = YHat
	local R = Work.R
	local Product = Work.Product
	local C = Work.C
	local Hints = Work.Hints
	local CTilda = Work.CTilda
	local ChallengeInput = Work.ChallengeInput
	local W1Len = K * W1Bw * 32

	local HasSigned = false
	local Kappa = 0
	buffer.copy(ChallengeInput, 0, Mu, 0, 64)
	Sampling.PrepareMaskSeed(RHO_PRIME)

	while not HasSigned do
		if Kappa + L > 65536 then
			return false
		end

		Sampling.ExpandMaskPrepared(Kappa, Y, Gamma1, L)
		PolyVec.ForwardNTTInto(Y, YHat, L)
		PolyVec.MatrixMultiply(MatrixA, YHat, W, L)
		PolyVec.InverseNTT(W, K)

		PolyVec.DecomposeEncode(W, K, Gamma2, ChallengeInput, 64)
		SHA3.SHAKE256_Into(ChallengeInput, 0, 64 + W1Len, CTilda, 0, CTildaSize)

		Sampling.SampleInBall(CTilda, 0, CTildaSize, C, Tau)
		NTT.ForwardNTTVec(C, C, 1)

		local Rejected = PolyVec.InverseNTTProductCombinedExceeds(C, S12, W, R, Y, Z, L, K, Gamma2 - Beta, Gamma1 - Beta)

		if not Rejected then
			HasSigned = PolyVec.InverseNTTProductMakeHints(C, T0, R, Product, ChallengeInput, 64, Hints, K, Gamma2, Omega)
		end

		Kappa += L
	end

	local ZOffset = CTildaSize
	local HintOffset = ZOffset + 32 * L * Gamma1Bw

	buffer.copy(Sig, 0, CTilda, 0, CTildaSize)
	BitPack.EncodeCentered(Z, 0, L * N, Gamma1, Gamma1Bw, Sig, ZOffset)
	BitPack.EncodeHintBits(Hints, Sig, HintOffset, K, Omega)

	return HasSigned
end

-- stylua: ignore
local function VerifyPrepared(Msg: buffer, Ctx: buffer, Sig: buffer, T1: buffer, Tr: buffer, MatrixA: buffer, K: number, L: number, Gamma1: number, Gamma2: number, Tau: number, Beta: number, Omega: number, W1Bw: number, CTildaSize: number, Gamma1Bw: number, SigByteLen: number): boolean
	if typeof(Msg) ~= "buffer" or typeof(Sig) ~= "buffer" then
		return false
	end
	if buffer.len(Ctx) > 255 or buffer.len(Sig) ~= SigByteLen then
		return false
	end

	local ZOffset = CTildaSize
	local HintOffset = ZOffset + 32 * L * Gamma1Bw

	local Work = ScratchFor(K, L, W1Bw, CTildaSize)
	if BitPack.ValidateHintBits(Sig, HintOffset, K, Omega) then
		return false
	end

	local Z = Work.YHat
	BitPack.DecodeCentered(Sig, ZOffset, L * N, Gamma1, Gamma1Bw, Z, 0)
	if PolyVec.InfinityNormExceeds(Z, L, Gamma1 - Beta) then
		return false
	end

	local ChallengeInput = Work.ChallengeInput
	HashMessageInto(Tr, 0, Ctx, Msg, ChallengeInput, 0)

	local C = Work.C
	Sampling.SampleInBall(Sig, 0, CTildaSize, C, Tau)
	NTT.ForwardNTTVec(C, C, 1)

	local W = Work.W
	PolyVec.ForwardNTT(Z, L)
	PolyVec.MatrixMultiplySubtract(MatrixA, Z, C, T1, W, L)
	PolyVec.InverseNTT(W, K)

	PolyVec.HighBitsEncode(W, K, Gamma2, ChallengeInput, 64)
	PolyVec.ApplyHintsEncode(Sig, HintOffset, W, K, Gamma2, Omega, ChallengeInput, 64)
	local CTilda = Work.CTilda
	SHA3.SHAKE256_Into(ChallengeInput, 0, 64 + K * W1Bw * 32, CTilda, 0, CTildaSize)

	return CtCompareMask(Sig, CTilda, CTildaSize) ~= 0
end

local function ClearCaches(): ()
	buffer.fill(SEED_HASH_INPUT, 0, 0)
	buffer.fill(SEED_HASH, 0, 0)
	buffer.fill(RHO_PRIME_INPUT, 0, 0)
	buffer.fill(RHO_PRIME, 0, 0)
	buffer.fill(MU_OUT, 0, 0)
	buffer.fill(MU_PREFIX, 0, 0)

	local Work = SCRATCH
	if Work then
		ZeroScratch(Work)
		SCRATCH = nil
	end
	if KEYGEN_A then
		buffer.fill(KEYGEN_A, 0, 0)
		KEYGEN_A = nil
	end

	NTT.ClearCaches()
	Sampling.ClearCaches()
end

-- stylua: ignore
local function MakeScheme(K: number, L: number, D: number, Eta: number, Gamma1: number, Gamma2: number, Tau: number, Beta: number, Omega: number, Lambda: number)
	local PubKeyByteLen = PubKeyLen(K, D)
	local SecKeyByteLen = SecKeyLen(K, L, Eta, D)
	local SigByteLen = SigLen(K, L, Gamma1, Omega, Lambda)
	local W1Bw = BitWidth(math.floor((Q - 1) / bit32.lshift(Gamma2, 1)) - 1)
	local CTildaSize = math.floor((2 * Lambda) / 8)
	local Gamma1Bw = BitWidth(Gamma1)
	local EtaBw = BitWidth(2 * Eta)
	local S1Offset = 128
	local S2Offset = S1Offset + L * EtaBw * 32
	local T0Offset = S2Offset + K * EtaBw * 32

	local Scheme = {}

	local Dependencies = Lazy.Private(Scheme, {
		CSPRNG = function()
			return require("../Utilities/CSPRNG")
		end,
	})

	Scheme.D = D
	Scheme.Tau = Tau
	Scheme.Gamma1 = Gamma1
	Scheme.Gamma2 = Gamma2
	Scheme.K = K
	Scheme.L = L
	Scheme.Eta = Eta
	Scheme.Beta = Beta
	Scheme.Omega = Omega
	Scheme.Lambda = Lambda

	Scheme.SeedSize = KEYGEN_SEED_BYTE_LEN
	Scheme.RandomSize = RND_BYTE_LEN
	Scheme.PublicKeySize = PubKeyByteLen
	Scheme.SecretKeySize = SecKeyByteLen
	Scheme.SignatureSize = SigByteLen

	Scheme.KeyGen = function(Seed: buffer, PublicKey: buffer?, SecretKey: buffer?): (buffer, buffer)
		if typeof(Seed) ~= "buffer" then
			error(`Seed must be a buffer, got {typeof(Seed)}`, 2)
		end
		if PublicKey ~= nil and typeof(PublicKey) ~= "buffer" then
			error(`PublicKey must be a buffer or nil, got {typeof(PublicKey)}`, 2)
		end
		if SecretKey ~= nil and typeof(SecretKey) ~= "buffer" then
			error(`SecretKey must be a buffer or nil, got {typeof(SecretKey)}`, 2)
		end
		if buffer.len(Seed) ~= KEYGEN_SEED_BYTE_LEN then
			error(`Seed must be exactly {KEYGEN_SEED_BYTE_LEN} bytes long, got {buffer.len(Seed)} bytes`, 2)
		end
		if PublicKey ~= nil and buffer.len(PublicKey) ~= PubKeyByteLen then
			error(`PublicKey must be exactly {PubKeyByteLen} bytes long, got {buffer.len(PublicKey)} bytes`, 2)
		end
		if SecretKey ~= nil and buffer.len(SecretKey) ~= SecKeyByteLen then
			error(`SecretKey must be exactly {SecKeyByteLen} bytes long, got {buffer.len(SecretKey)} bytes`, 2)
		end

		local PubBuf = PublicKey or buffer.create(PubKeyByteLen)
		local SecBuf = SecretKey or buffer.create(SecKeyByteLen)
		Keygen(Seed, PubBuf, SecBuf, K, L, D, Eta, W1Bw, CTildaSize, PubKeyByteLen)
		return PubBuf, SecBuf
	end

	Scheme.GenerateKeys = function(): (buffer, buffer)
		local Seed = Dependencies.CSPRNG.RandomBytes(KEYGEN_SEED_BYTE_LEN)
		local PubKey = buffer.create(PubKeyByteLen)
		local SecKey = buffer.create(SecKeyByteLen)
		Keygen(Seed, PubKey, SecKey, K, L, D, Eta, W1Bw, CTildaSize, PubKeyByteLen)
		return PubKey, SecKey
	end

	Scheme.NewSigner = function(SecretKey: buffer): Signer?
		if typeof(SecretKey) ~= "buffer" then
			error(`SecretKey must be a buffer, got {typeof(SecretKey)}`, 2)
		end
		if buffer.len(SecretKey) ~= SecKeyByteLen then
			error(`SecretKey must be exactly {SecKeyByteLen} bytes long, got {buffer.len(SecretKey)} bytes`, 2)
		end

		if not BitPack.IsCenteredInRange(SecretKey, S1Offset, L * N, Eta, EtaBw) then
			return nil
		end
		if not BitPack.IsCenteredInRange(SecretKey, S2Offset, K * N, Eta, EtaBw) then
			return nil
		end

		local KSeed = buffer.create(32)
		buffer.copy(KSeed, 0, SecretKey, 32, 32)
		local Tr = buffer.create(64)
		buffer.copy(Tr, 0, SecretKey, 64, 64)

		local S12 = buffer.create(K * POLY_F64_SIZE)
		local T0 = buffer.create(K * POLY_F64_SIZE)
		BitPack.DecodeCentered(SecretKey, S1Offset, L * N, Eta, EtaBw, T0, 0)
		BitPack.DecodeCentered(SecretKey, S2Offset, K * N, Eta, EtaBw, S12, 0)
		PolyVec.PackS12(T0, S12, L)
		PolyVec.ForwardNTT(S12, K)
		BitPack.DecodeCentered(SecretKey, T0Offset, K * N, bit32.lshift(1, D - 1), D, T0, 0)
		PolyVec.ForwardNTT(T0, K)

		local MatrixA = Sampling.ExpandA(SecretKey, 0, K, L)
		local Cleared = false

		return table.freeze({
			Sign = function(Message: buffer, Context: buffer?, Output: buffer?): buffer?
				if Cleared then
					error("ML-DSA signer has been cleared", 2)
				end
				if typeof(Message) ~= "buffer" then
					error(`Message must be a buffer, got {typeof(Message)}`, 2)
				end
				if Context ~= nil and typeof(Context) ~= "buffer" then
					error(`Context must be a buffer or nil, got {typeof(Context)}`, 2)
				end
				if Output ~= nil and typeof(Output) ~= "buffer" then
					error(`Output must be a buffer or nil, got {typeof(Output)}`, 2)
				end
				if Output ~= nil and buffer.len(Output) ~= SigByteLen then
					error(`Output must be exactly {SigByteLen} bytes long, got {buffer.len(Output)} bytes`, 2)
				end

				local Ctx = Context or EMPTY_CONTEXT
				if buffer.len(Ctx) > 255 then
					return nil
				end

				local Rnd = Dependencies.CSPRNG.RandomBytes(RND_BYTE_LEN)
				local Target = Output or buffer.create(SigByteLen)
				HashMessageInto(Tr, 0, Ctx, Message, MU_OUT, 0)
				-- stylua: ignore
				if SignMuPrepared(MU_OUT, Rnd, KSeed, S12, T0, MatrixA, Target, K, L, Gamma1, Gamma2, Tau, Beta, Omega, W1Bw, CTildaSize, Gamma1Bw) then
					return Target
				end
				return nil
			end,

			SignDeterministic = function(Message: buffer, Context: buffer?, Output: buffer?): buffer?
				if Cleared then
					error("ML-DSA signer has been cleared", 2)
				end
				if typeof(Message) ~= "buffer" then
					error(`Message must be a buffer, got {typeof(Message)}`, 2)
				end
				if Context ~= nil and typeof(Context) ~= "buffer" then
					error(`Context must be a buffer or nil, got {typeof(Context)}`, 2)
				end
				if Output ~= nil and typeof(Output) ~= "buffer" then
					error(`Output must be a buffer or nil, got {typeof(Output)}`, 2)
				end
				if Output ~= nil and buffer.len(Output) ~= SigByteLen then
					error(`Output must be exactly {SigByteLen} bytes long, got {buffer.len(Output)} bytes`, 2)
				end

				local Ctx = Context or EMPTY_CONTEXT
				if buffer.len(Ctx) > 255 then
					return nil
				end

				local Target = Output or buffer.create(SigByteLen)
				HashMessageInto(Tr, 0, Ctx, Message, MU_OUT, 0)
				-- stylua: ignore
				if SignMuPrepared(MU_OUT, ZERO_RND, KSeed, S12, T0, MatrixA, Target, K, L, Gamma1, Gamma2, Tau, Beta, Omega, W1Bw, CTildaSize, Gamma1Bw) then
					return Target
				end
				return nil
			end,

			SignWithRandom = function(Message: buffer, Random: buffer, Context: buffer?, Output: buffer?): buffer?
				if Cleared then
					error("ML-DSA signer has been cleared", 2)
				end
				if typeof(Message) ~= "buffer" then
					error(`Message must be a buffer, got {typeof(Message)}`, 2)
				end
				if typeof(Random) ~= "buffer" or buffer.len(Random) ~= RND_BYTE_LEN then
					error(`Random must be a {RND_BYTE_LEN}-byte buffer`, 2)
				end
				if Context ~= nil and typeof(Context) ~= "buffer" then
					error(`Context must be a buffer or nil, got {typeof(Context)}`, 2)
				end
				if Output ~= nil and typeof(Output) ~= "buffer" then
					error(`Output must be a buffer or nil, got {typeof(Output)}`, 2)
				end
				if Output ~= nil and buffer.len(Output) ~= SigByteLen then
					error(`Output must be exactly {SigByteLen} bytes long, got {buffer.len(Output)} bytes`, 2)
				end

				local Ctx = Context or EMPTY_CONTEXT
				if buffer.len(Ctx) > 255 then
					return nil
				end

				local Target = Output or buffer.create(SigByteLen)
				HashMessageInto(Tr, 0, Ctx, Message, MU_OUT, 0)
				-- stylua: ignore
				if SignMuPrepared(MU_OUT, Random, KSeed, S12, T0, MatrixA, Target, K, L, Gamma1, Gamma2, Tau, Beta, Omega, W1Bw, CTildaSize, Gamma1Bw) then
					return Target
				end
				return nil
			end,

			SignPreFormatted = function(MPrime: buffer, Random: buffer, Output: buffer?): buffer?
				if Cleared then
					error("ML-DSA signer has been cleared", 2)
				end
				if typeof(MPrime) ~= "buffer" then
					error(`MPrime must be a buffer, got {typeof(MPrime)}`, 2)
				end
				if typeof(Random) ~= "buffer" or buffer.len(Random) ~= RND_BYTE_LEN then
					error(`Random must be a {RND_BYTE_LEN}-byte buffer`, 2)
				end
				if Output ~= nil and typeof(Output) ~= "buffer" then
					error(`Output must be a buffer or nil, got {typeof(Output)}`, 2)
				end
				if Output ~= nil and buffer.len(Output) ~= SigByteLen then
					error(`Output must be exactly {SigByteLen} bytes long, got {buffer.len(Output)} bytes`, 2)
				end

				local Target = Output or buffer.create(SigByteLen)
				SHA3.SHAKE256_TwoPart_Into(Tr, 0, 64, MPrime, 0, buffer.len(MPrime), MU_OUT, 0, 64)
				-- stylua: ignore
				if SignMuPrepared(MU_OUT, Random, KSeed, S12, T0, MatrixA, Target, K, L, Gamma1, Gamma2, Tau, Beta, Omega, W1Bw, CTildaSize, Gamma1Bw) then
					return Target
				end
				return nil
			end,

			SignPreHashed = function(Mu: buffer, Random: buffer, Output: buffer?): buffer?
				if Cleared then
					error("ML-DSA signer has been cleared", 2)
				end
				if typeof(Mu) ~= "buffer" or buffer.len(Mu) ~= MU_BYTE_LEN then
					error(`Mu must be a {MU_BYTE_LEN}-byte buffer`, 2)
				end
				if typeof(Random) ~= "buffer" or buffer.len(Random) ~= RND_BYTE_LEN then
					error(`Random must be a {RND_BYTE_LEN}-byte buffer`, 2)
				end
				if Output ~= nil and typeof(Output) ~= "buffer" then
					error(`Output must be a buffer or nil, got {typeof(Output)}`, 2)
				end
				if Output ~= nil and buffer.len(Output) ~= SigByteLen then
					error(`Output must be exactly {SigByteLen} bytes long, got {buffer.len(Output)} bytes`, 2)
				end

				local Target = Output or buffer.create(SigByteLen)
				-- stylua: ignore
				if SignMuPrepared(Mu, Random, KSeed, S12, T0, MatrixA, Target, K, L, Gamma1, Gamma2, Tau, Beta, Omega, W1Bw, CTildaSize, Gamma1Bw) then
					return Target
				end
				return nil
			end,

			Clear = function(): ()
				buffer.fill(KSeed, 0, 0)
				buffer.fill(Tr, 0, 0)
				buffer.fill(S12, 0, 0)
				buffer.fill(T0, 0, 0)
				buffer.fill(MatrixA, 0, 0)
				Cleared = true
			end,
		})
	end

	Scheme.NewVerifier = function(PublicKey: buffer): Verifier?
		if typeof(PublicKey) ~= "buffer" or buffer.len(PublicKey) ~= PubKeyByteLen then
			return nil
		end

		local T1 = buffer.create(K * POLY_F64_SIZE)
		BitPack.DecodeT1(PublicKey, 32, K * N, T1, 0)
		PolyVec.ForwardNTT(T1, K)
		local Tr = buffer.create(64)
		SHA3.SHAKE256_Into(PublicKey, 0, PubKeyByteLen, Tr, 0, 64)
		local MatrixA = Sampling.ExpandA(PublicKey, 0, K, L)
		local Cleared = false

		return table.freeze({
			Verify = function(Message: buffer, Signature: buffer, Context: buffer?): boolean
				if Cleared then
					error("ML-DSA verifier has been cleared", 2)
				end
				if Context ~= nil and typeof(Context) ~= "buffer" then
					error(`Context must be a buffer or nil, got {typeof(Context)}`, 2)
				end
				-- stylua: ignore
				return VerifyPrepared(Message, Context or EMPTY_CONTEXT, Signature, T1, Tr, MatrixA, K, L, Gamma1, Gamma2, Tau, Beta, Omega, W1Bw, CTildaSize, Gamma1Bw, SigByteLen)
			end,

			Clear = function(): ()
				buffer.fill(T1, 0, 0)
				buffer.fill(Tr, 0, 0)
				buffer.fill(MatrixA, 0, 0)
				Cleared = true
			end,
		})
	end

	return table.freeze(Scheme)
end

local Mldsa = table.freeze({
	MLDSA44 = MakeScheme(4, 4, 13, 2, 131072, 95232, 39, 78, 80, 128),
	MLDSA65 = MakeScheme(6, 5, 13, 4, 524288, 261888, 49, 196, 55, 192),
	MLDSA87 = MakeScheme(8, 7, 13, 2, 524288, 261888, 60, 120, 75, 256),
})

Caches.Register(ClearCaches)

return Mldsa
