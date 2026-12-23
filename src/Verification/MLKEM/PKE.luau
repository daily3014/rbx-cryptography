--[=[
	ML-KEM Public Key Encryption Module

	K-PKE (CPA-secure public key encryption) implementation for ML-KEM.
	Provides key generation, encryption, and decryption operations
	as specified in NIST FIPS 203.
--]=]

--!strict
--!optimize 2

local Ntt = require("./NTT")
local Sampling = require("./Sampling")
local Packing = require("./Packing")
local SHA3 = require("../../Hashing/SHA3/Keccak")

local NttVec = Ntt.NttVec
local InttVec = Ntt.InttVec

local N = 256
local POLY_SIZE = 2048
local VECTOR_SIZE = 4 * POLY_SIZE

local KEYGEN_G_INPUT: buffer = buffer.create(33)
local KEYGEN_RHO_SIGMA: buffer = buffer.create(64)

local WORK_R: buffer = buffer.create(VECTOR_SIZE)
local WORK_E1: buffer = buffer.create(VECTOR_SIZE)
local WORK_U: buffer = buffer.create(VECTOR_SIZE)
local WORK_E2: buffer = buffer.create(POLY_SIZE)
local WORK_V: buffer = buffer.create(POLY_SIZE)
local KEYGEN_A: buffer? = nil

@native
local function Copy32(Dest: buffer, DestOffset: number, Src: buffer, SrcOffset: number): ()
	buffer.writef64(Dest, DestOffset, buffer.readf64(Src, SrcOffset))
	buffer.writef64(Dest, DestOffset + 8, buffer.readf64(Src, SrcOffset + 8))
	buffer.writef64(Dest, DestOffset + 16, buffer.readf64(Src, SrcOffset + 16))
	buffer.writef64(Dest, DestOffset + 24, buffer.readf64(Src, SrcOffset + 24))
end

local Pke = {}

-- stylua: ignore
function Pke.KeyGen(K: number, Eta1: number, Seed: buffer, PublicKey: buffer, SecretKey: buffer, T: buffer, S: buffer): ()
	local GInput = KEYGEN_G_INPUT
	Copy32(GInput, 0, Seed, 0)
	buffer.writeu8(GInput, 32, K)

	local RhoSigma = KEYGEN_RHO_SIGMA
	SHA3.SHA3_512_Into(GInput, 0, 33, RhoSigma, 0)

	local A = Sampling.GenerateMatrix(K, RhoSigma, 0, KEYGEN_A)
	KEYGEN_A = A
	Sampling.GenerateKeyGenVectors(K, Eta1, RhoSigma, 32, S, T)

	NttVec(S, K)
	NttVec(T, K)
	Ntt.MatrixAccumulate(A, S, T, K)

	local Coefficients = K * N
	local RhoOffset = Coefficients * 3 / 2
	Packing.Encode12(T, Coefficients, PublicKey, 0)
	Copy32(PublicKey, RhoOffset, RhoSigma, 0)
	Packing.Encode12(S, Coefficients, SecretKey, 0)
end

-- stylua: ignore
function Pke.Encrypt(K: number, Eta1: number, Eta2: number, Du: number, Dv: number, T: buffer, MatrixA: buffer, Message: buffer, Randomness: buffer, RandomnessOffset: number, Ciphertext: buffer): ()
	local Coefficients = K * N
	local R = WORK_R
	local E1 = WORK_E1
	local E2 = WORK_E2
	Sampling.GenerateEncryptVectors(K, Eta1, Eta2, Randomness, RandomnessOffset, R, E1, E2)

	NttVec(R, K)

	local U = WORK_U
	local V = WORK_V
	Ntt.MatrixMulAndDot(MatrixA, T, R, U, V, K)

	InttVec(U, K)
	Packing.EncodeU(U, E1, Coefficients, Du, Ciphertext)

	InttVec(V, 1)
	Packing.EncodeV(V, E2, Message, Dv, Ciphertext, Coefficients * Du / 8)
end

function Pke.Decrypt(K: number, Du: number, Dv: number, S: buffer, Ciphertext: buffer, Message: buffer): ()
	local Coefficients = K * N
	local U = WORK_U
	Packing.DecodeU(Ciphertext, Coefficients, Du, U)
	NttVec(U, K)

	local Product = WORK_V
	Ntt.DotMul(S, U, K, Product)
	InttVec(Product, 1)
	Packing.DecodeMessage(Ciphertext, Coefficients * Du / 8, Dv, Product, Message)
end

function Pke.ClearCaches(): ()
	buffer.fill(KEYGEN_G_INPUT, 0, 0)
	buffer.fill(KEYGEN_RHO_SIGMA, 0, 0)
	buffer.fill(WORK_R, 0, 0)
	buffer.fill(WORK_E1, 0, 0)
	buffer.fill(WORK_U, 0, 0)
	buffer.fill(WORK_E2, 0, 0)
	buffer.fill(WORK_V, 0, 0)
	if KEYGEN_A then
		buffer.fill(KEYGEN_A, 0, 0)
	end
	Ntt.ClearCaches()
end

return table.freeze(Pke)
