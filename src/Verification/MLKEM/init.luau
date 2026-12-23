--!strict
--!optimize 2

--[=[
	ML-KEM (FIPS 203) Key Encapsulation Mechanism

	Post-quantum CCA-secure KEM (MLKEM512, MLKEM768, MLKEM1024).

	Trust boundary:
		NewEncapsulationKey treats PublicKey as untrusted network input (returns
		nil on wrong type, wrong length, or non-canonical Decode12).
		NewDecapsulationKey validates local SecretKey and throws on misuse or
		corrupted H(ek) hash.

	Example usage:
		local Pk, Sk = MLKEM768.GenerateKeys()
		local Encap = MLKEM768.NewEncapsulationKey(Pk)
		local Decap = MLKEM768.NewDecapsulationKey(Sk)
		local Ct, SharedA = Encap.Encapsulate()
		local SharedB = Decap.Decapsulate(Ct)
--]=]

local Lazy = require("../Lazy")
local Caches = require("../Caches")
local Pke = require("@self/PKE")
local Packing = require("@self/Packing")
local Sampling = require("@self/Sampling")
local SHA3 = require("../Hashing/SHA3/Keccak")

export type EncapsulationKey = {
	read Encapsulate: () -> (buffer, buffer),
	read EncapsulateWithSeed: (Seed: buffer) -> (buffer, buffer),
	read Clear: () -> (),
}

export type DecapsulationKey = {
	read Decapsulate: (Ciphertext: buffer) -> buffer?,
	read Clear: () -> (),
}

local POLY_SIZE = 2048
local SEED_SIZE = 32
local SHARED_SECRET_SIZE = 32

local G_INPUT: buffer = buffer.create(64)
local G_OUTPUT: buffer = buffer.create(64)
local DECAP_MESSAGE: buffer = buffer.create(32)
local DECAP_REJECTION: buffer = buffer.create(32)
local VALIDATE_HASH: buffer = buffer.create(32)

local DECAP_CIPHERTEXT: buffer? = nil
local VALIDATE_VECTOR: buffer? = nil
local KEYGEN_T: buffer? = nil
local KEYGEN_S: buffer? = nil

-- stylua: ignore
@native
local function CtDiff32(Source: buffer, SourceOffset: number, Checked: buffer, CheckedOffset: number, Length: number): number
	local D0, D1, D2, D3 = 0, 0, 0, 0
	for Index = 0, Length - 32, 32 do
		local At = SourceOffset + Index
		local CheckedAt = CheckedOffset + Index
		-- stylua: ignore
		D0 = bit32.bor(D0, bit32.bxor(buffer.readu32(Source, At + 0), buffer.readu32(Checked, CheckedAt + 0)), bit32.bxor(buffer.readu32(Source, At + 16), buffer.readu32(Checked, CheckedAt + 16)))
		-- stylua: ignore
		D1 = bit32.bor(D1, bit32.bxor(buffer.readu32(Source, At + 4), buffer.readu32(Checked, CheckedAt + 4)), bit32.bxor(buffer.readu32(Source, At + 20), buffer.readu32(Checked, CheckedAt + 20)))
		-- stylua: ignore
		D2 = bit32.bor(D2, bit32.bxor(buffer.readu32(Source, At + 8), buffer.readu32(Checked, CheckedAt + 8)), bit32.bxor(buffer.readu32(Source, At + 24), buffer.readu32(Checked, CheckedAt + 24)))
		-- stylua: ignore
		D3 = bit32.bor(D3, bit32.bxor(buffer.readu32(Source, At + 12), buffer.readu32(Checked, CheckedAt + 12)), bit32.bxor(buffer.readu32(Source, At + 28), buffer.readu32(Checked, CheckedAt + 28)))
	end
	return bit32.bor(D0, D1, D2, D3)
end

@native
local function CtSelect32(Diff: number, Out: buffer, TrueBuf: buffer, FalseBuf: buffer): ()
	local Mask = bit32.bnot(bit32.arshift(bit32.bor(Diff, 0 - Diff), 31))
	local _ = buffer.readu32(FalseBuf, 0)
	local _ = buffer.readu32(FalseBuf, 28)
	local _ = buffer.readu32(TrueBuf, 0)
	local _ = buffer.readu32(TrueBuf, 28)
	local _ = buffer.readu32(Out, 0)
	local _ = buffer.readu32(Out, 28)
	-- stylua: ignore start
	do local F = buffer.readu32(FalseBuf, 0); buffer.writeu32(Out, 0, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 0), F), Mask))) end
	do local F = buffer.readu32(FalseBuf, 4); buffer.writeu32(Out, 4, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 4), F), Mask))) end
	do local F = buffer.readu32(FalseBuf, 8); buffer.writeu32(Out, 8, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 8), F), Mask))) end
	do local F = buffer.readu32(FalseBuf, 12); buffer.writeu32(Out, 12, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 12), F), Mask))) end
	do local F = buffer.readu32(FalseBuf, 16); buffer.writeu32(Out, 16, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 16), F), Mask))) end
	do local F = buffer.readu32(FalseBuf, 20); buffer.writeu32(Out, 20, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 20), F), Mask))) end
	do local F = buffer.readu32(FalseBuf, 24); buffer.writeu32(Out, 24, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 24), F), Mask))) end
	do local F = buffer.readu32(FalseBuf, 28); buffer.writeu32(Out, 28, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 28), F), Mask))) end
	-- stylua: ignore end
end

local function KeyGen(K: number, Eta1: number, D: buffer, Z: buffer): (buffer, buffer)
	local PkeSecretKeyLength = K * 384
	local PublicKeyLength = PkeSecretKeyLength + 32
	local PublicKey = buffer.create(PublicKeyLength)
	local SecretKey = buffer.create(PkeSecretKeyLength + PublicKeyLength + 64)

	local T = KEYGEN_T
	if not T then
		T = buffer.create(4 * POLY_SIZE)
		KEYGEN_T = T
	end
	local S = KEYGEN_S
	if not S then
		S = buffer.create(4 * POLY_SIZE)
		KEYGEN_S = S
	end

	Pke.KeyGen(K, Eta1, D, PublicKey, SecretKey, T :: buffer, S :: buffer)

	local HashOffset = PkeSecretKeyLength + PublicKeyLength
	buffer.copy(SecretKey, PkeSecretKeyLength, PublicKey, 0, PublicKeyLength)
	SHA3.SHA3_256_Into(PublicKey, 0, PublicKeyLength, SecretKey, HashOffset)
	buffer.copy(SecretKey, HashOffset + 32, Z, 0, 32)

	return PublicKey, SecretKey
end

local function ValidateDecapsulationKey(K: number, SecretKey: buffer): boolean
	local PkeSecretKeyLength = K * 384
	local PublicKeyLength = PkeSecretKeyLength + 32

	if typeof(SecretKey) ~= "buffer" or buffer.len(SecretKey) ~= PkeSecretKeyLength + PublicKeyLength + 64 then
		return false
	end

	local ValidateVector = VALIDATE_VECTOR
	if not ValidateVector then
		ValidateVector = buffer.create(4 * POLY_SIZE)
		VALIDATE_VECTOR = ValidateVector
	end

	if not Packing.Decode12(SecretKey, PkeSecretKeyLength, K * 256, ValidateVector :: buffer) then
		return false
	end
	if not Packing.Decode12(SecretKey, 0, K * 256, ValidateVector :: buffer) then
		return false
	end

	SHA3.SHA3_256_Into(SecretKey, PkeSecretKeyLength, PublicKeyLength, VALIDATE_HASH, 0)
	return CtDiff32(SecretKey, PkeSecretKeyLength + PublicKeyLength, VALIDATE_HASH, 0, 32) == 0
end

local function ClearCaches(): ()
	buffer.fill(G_INPUT, 0, 0)
	buffer.fill(G_OUTPUT, 0, 0)
	buffer.fill(DECAP_MESSAGE, 0, 0)
	buffer.fill(DECAP_REJECTION, 0, 0)
	buffer.fill(VALIDATE_HASH, 0, 0)
	if DECAP_CIPHERTEXT then
		buffer.fill(DECAP_CIPHERTEXT, 0, 0)
	end
	if VALIDATE_VECTOR then
		buffer.fill(VALIDATE_VECTOR, 0, 0)
	end
	if KEYGEN_T then
		buffer.fill(KEYGEN_T, 0, 0)
	end
	if KEYGEN_S then
		buffer.fill(KEYGEN_S, 0, 0)
	end

	Pke.ClearCaches()
	Sampling.ClearCaches()
end

local function MakeScheme(K: number, Eta1: number, Eta2: number, Du: number, Dv: number)
	local PkeSecretKeyLength = K * 384
	local PublicKeyLength = PkeSecretKeyLength + 32
	local SecretKeyLength = PkeSecretKeyLength + PublicKeyLength + 64
	local CiphertextLength = 32 * (K * Du + Dv)

	local Scheme = {}

	local Dependencies = Lazy.Private(Scheme, {
		CSPRNG = function()
			return require("../Utilities/CSPRNG")
		end,
	})

	Scheme.SeedSize = SEED_SIZE
	Scheme.PublicKeySize = PublicKeyLength
	Scheme.SecretKeySize = SecretKeyLength
	Scheme.CiphertextSize = CiphertextLength
	Scheme.SharedSecretSize = SHARED_SECRET_SIZE

	Scheme.KeyGen = function(D: buffer, Z: buffer): (buffer, buffer)
		if typeof(D) ~= "buffer" then
			error(`D must be a buffer, got {typeof(D)}`, 2)
		end
		if typeof(Z) ~= "buffer" then
			error(`Z must be a buffer, got {typeof(Z)}`, 2)
		end
		if buffer.len(D) ~= SEED_SIZE then
			error(`D must be exactly {SEED_SIZE} bytes long, got {buffer.len(D)} bytes`, 2)
		end
		if buffer.len(Z) ~= SEED_SIZE then
			error(`Z must be exactly {SEED_SIZE} bytes long, got {buffer.len(Z)} bytes`, 2)
		end
		return KeyGen(K, Eta1, D, Z)
	end

	Scheme.GenerateKeys = function(): (buffer, buffer)
		local Csprng = Dependencies.CSPRNG
		return KeyGen(K, Eta1, Csprng.RandomBytes(SEED_SIZE), Csprng.RandomBytes(SEED_SIZE))
	end

	Scheme.ValidateDecapsulationKey = function(SecretKey: buffer): boolean
		return ValidateDecapsulationKey(K, SecretKey)
	end

	Scheme.NewEncapsulationKey = function(PublicKey: buffer): EncapsulationKey?
		if typeof(PublicKey) ~= "buffer" or buffer.len(PublicKey) ~= PublicKeyLength then
			return nil
		end

		local ScratchVector = VALIDATE_VECTOR
		if not ScratchVector then
			ScratchVector = buffer.create(4 * POLY_SIZE)
			VALIDATE_VECTOR = ScratchVector
		end
		if not Packing.Decode12(PublicKey, 0, K * 256, ScratchVector :: buffer) then
			return nil
		end

		local VectorT = buffer.create(K * POLY_SIZE)
		buffer.copy(VectorT, 0, ScratchVector :: buffer, 0, K * POLY_SIZE)

		local Hash = buffer.create(32)
		SHA3.SHA3_256_Into(PublicKey, 0, PublicKeyLength, Hash, 0)
		local MatrixA: buffer? = Sampling.GenerateMatrix(K, PublicKey, K * 384)

		local function EncapsulateSeed(Seed: buffer, Matrix: buffer): (buffer, buffer)
			local GInput = G_INPUT
			local GOutput = G_OUTPUT
			buffer.copy(GInput, 0, Seed, 0, 32)
			buffer.copy(GInput, 32, Hash, 0, 32)
			SHA3.SHA3_512_Into(GInput, 0, 64, GOutput, 0)

			local Ciphertext = buffer.create(CiphertextLength)
			Pke.Encrypt(K, Eta1, Eta2, Du, Dv, VectorT, Matrix, Seed, GOutput, 32, Ciphertext)

			local SharedSecret = buffer.create(SHARED_SECRET_SIZE)
			buffer.copy(SharedSecret, 0, GOutput, 0, SHARED_SECRET_SIZE)
			return Ciphertext, SharedSecret
		end

		return table.freeze({
			Encapsulate = function(): (buffer, buffer)
				local Matrix = MatrixA
				if not Matrix then
					error("ML-KEM encapsulation key has been cleared", 2)
				end
				return EncapsulateSeed(Dependencies.CSPRNG.RandomBytes(SEED_SIZE), Matrix)
			end,

			EncapsulateWithSeed = function(Seed: buffer): (buffer, buffer)
				local Matrix = MatrixA
				if not Matrix then
					error("ML-KEM encapsulation key has been cleared", 2)
				end
				if typeof(Seed) ~= "buffer" then
					error(`Seed must be a buffer, got {typeof(Seed)}`, 2)
				end
				if buffer.len(Seed) ~= SEED_SIZE then
					error(`Seed must be exactly {SEED_SIZE} bytes long, got {buffer.len(Seed)} bytes`, 2)
				end
				return EncapsulateSeed(Seed, Matrix)
			end,

			Clear = function(): ()
				if not MatrixA then
					return
				end
				buffer.fill(VectorT, 0, 0)
				buffer.fill(Hash, 0, 0)
				MatrixA = nil
			end,
		})
	end

	Scheme.NewDecapsulationKey = function(SecretKey: buffer): DecapsulationKey
		if typeof(SecretKey) ~= "buffer" then
			error(`SecretKey must be a buffer, got {typeof(SecretKey)}`, 2)
		end
		if buffer.len(SecretKey) ~= SecretKeyLength then
			error(`SecretKey must be exactly {SecretKeyLength} bytes long, got {buffer.len(SecretKey)} bytes`, 2)
		end

		local HashOffset = PkeSecretKeyLength + PublicKeyLength
		local ZOffset = HashOffset + 32

		local ComputedHash = buffer.create(32)
		SHA3.SHA3_256_Into(SecretKey, PkeSecretKeyLength, PublicKeyLength, ComputedHash, 0)
		if CtDiff32(SecretKey, HashOffset, ComputedHash, 0, 32) ~= 0 then
			buffer.fill(ComputedHash, 0, 0)
			error("Invalid secret key, the hash it stores does not match its public key", 2)
		end

		local VectorS = buffer.create(K * POLY_SIZE)
		local VectorT = buffer.create(K * POLY_SIZE)
		local SecretValid = Packing.Decode12(SecretKey, 0, K * 256, VectorS)
		local PublicValid = Packing.Decode12(SecretKey, PkeSecretKeyLength, K * 256, VectorT)
		local RejectZ = buffer.create(32)
		buffer.copy(RejectZ, 0, SecretKey, ZOffset, 32)
		local MatrixA: buffer? = Sampling.GenerateMatrix(K, SecretKey, PkeSecretKeyLength + K * 384)

		return table.freeze({
			Decapsulate = function(Ciphertext: buffer): buffer?
				local Matrix = MatrixA
				if not Matrix then
					error("ML-KEM decapsulation key has been cleared", 2)
				end
				if typeof(Ciphertext) ~= "buffer" or buffer.len(Ciphertext) ~= CiphertextLength then
					return nil
				end

				local RejectionSecret = DECAP_REJECTION
				SHA3.SHAKE256_TwoPart_Into(RejectZ, 0, 32, Ciphertext, 0, CiphertextLength, RejectionSecret, 0, 32)

				local GOutput = G_OUTPUT
				local CiphertextDiff = 1

				if SecretValid then
					local MPrime = DECAP_MESSAGE
					Pke.Decrypt(K, Du, Dv, VectorS, Ciphertext, MPrime)

					local GInput = G_INPUT
					buffer.copy(GInput, 0, MPrime, 0, 32)
					buffer.copy(GInput, 32, ComputedHash, 0, 32)
					SHA3.SHA3_512_Into(GInput, 0, 64, GOutput, 0)

					if PublicValid then
						local CiphertextPrime: buffer
						if DECAP_CIPHERTEXT and buffer.len(DECAP_CIPHERTEXT) >= CiphertextLength then
							CiphertextPrime = DECAP_CIPHERTEXT
						else
							CiphertextPrime = buffer.create(CiphertextLength)
							DECAP_CIPHERTEXT = CiphertextPrime
						end
						Pke.Encrypt(K, Eta1, Eta2, Du, Dv, VectorT, Matrix, MPrime, GOutput, 32, CiphertextPrime)
						CiphertextDiff = CtDiff32(Ciphertext, 0, CiphertextPrime, 0, CiphertextLength)
					end
				end

				local SharedSecret = buffer.create(SHARED_SECRET_SIZE)
				CtSelect32(CiphertextDiff, SharedSecret, GOutput, RejectionSecret)
				return SharedSecret
			end,

			Clear = function(): ()
				if not MatrixA then
					return
				end
				buffer.fill(VectorS, 0, 0)
				buffer.fill(VectorT, 0, 0)
				buffer.fill(ComputedHash, 0, 0)
				buffer.fill(RejectZ, 0, 0)
				MatrixA = nil
			end,
		})
	end

	return table.freeze(Scheme)
end

local MLKEM512 = MakeScheme(2, 3, 2, 10, 4)
local MLKEM768 = MakeScheme(3, 2, 2, 10, 4)
local MLKEM1024 = MakeScheme(4, 2, 2, 11, 5)

local MlKem = table.freeze({
	MLKEM512 = MLKEM512,
	MLKEM768 = MLKEM768,
	MLKEM1024 = MLKEM1024,
})

Caches.Register(ClearCaches)

return MlKem
