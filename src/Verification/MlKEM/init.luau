--[=[
	ML-KEM Main Module (Key Encapsulation Mechanism)

	The complete ML-KEM post quantum key encapsulation.
	Key generation, encapsulation, and decapsulation operations with
	CCA security using the Fujisaki Okamoto transform.

	Example usage:
		local D = CSPRNG.RandomBytes(32)
		local Z = CSPRNG.RandomBytes(32)
		local PublicKey, SecretKey = MlKem.MLKEM_1024.KeyGen(D, Z)
		
		local Ciphertext, SharedSecret = MlKem.MLKEM_1024.Encapsulate(PublicKey)

		local RecoveredSecret = MlKem.MLKEM_1024.Decapsulate(Ciphertext, SecretKey)
--]=]

--!strict
--!optimize 2

local Lazy = require("../Lazy")
local Caches = require("../Caches")
local Pke = require("@self/PKE")
local Packing = require("@self/Packing")
local Sampling = require("@self/Sampling")
local SHA3 = require("../Hashing/SHA3")
local Functions = require("../Utilities/Functions")
local CtCompare = Functions.CtCompare

type PublicKeyCache = {
	Hashed: buffer,
	T: buffer,
	IsFilled: boolean,
	IsValid: boolean,
}

type SecretKeyCache = {
	Encoded: buffer,
	S: buffer,
	IsFilled: boolean,
	IsValid: boolean,
}

local POLY_SIZE = 2048

local G_INPUT: buffer = buffer.create(64)
local G_OUTPUT: buffer = buffer.create(64)
local DECAP_MESSAGE: buffer = buffer.create(32)
local DECAP_REJECTION: buffer = buffer.create(32)

local DECAP_CIPHERTEXT: buffer? = nil
local VALIDATE_VECTOR: buffer? = nil

local MAX_CACHED_KEYS = 8
local PUBLIC_KEYS: { [number]: { PublicKeyCache } } = {}
local SECRET_KEYS: { [number]: { SecretKeyCache } } = {}

local function PromoteSlot<T>(Cache: { T }, Index: number, Slot: T): ()
	for Position = Index, 2, -1 do
		Cache[Position] = Cache[Position - 1]
	end
	Cache[1] = Slot
end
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
	do
		local F = buffer.readu32(FalseBuf, 0)
		buffer.writeu32(Out, 0, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 0), F), Mask)))
	end
	do
		local F = buffer.readu32(FalseBuf, 4)
		buffer.writeu32(Out, 4, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 4), F), Mask)))
	end
	do
		local F = buffer.readu32(FalseBuf, 8)
		buffer.writeu32(Out, 8, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 8), F), Mask)))
	end
	do
		local F = buffer.readu32(FalseBuf, 12)
		buffer.writeu32(Out, 12, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 12), F), Mask)))
	end
	do
		local F = buffer.readu32(FalseBuf, 16)
		buffer.writeu32(Out, 16, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 16), F), Mask)))
	end
	do
		local F = buffer.readu32(FalseBuf, 20)
		buffer.writeu32(Out, 20, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 20), F), Mask)))
	end
	do
		local F = buffer.readu32(FalseBuf, 24)
		buffer.writeu32(Out, 24, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 24), F), Mask)))
	end
	do
		local F = buffer.readu32(FalseBuf, 28)
		buffer.writeu32(Out, 28, bit32.bxor(F, bit32.band(bit32.bxor(buffer.readu32(TrueBuf, 28), F), Mask)))
	end
end

local function CheckEncapParams(K: number, Eta1: number, Eta2: number, Du: number, Dv: number): boolean
	return ((K == 2) and (Eta1 == 3) and (Eta2 == 2) and (Du == 10) and (Dv == 4))
		or ((K == 3) and (Eta1 == 2) and (Eta2 == 2) and (Du == 10) and (Dv == 4))
		or ((K == 4) and (Eta1 == 2) and (Eta2 == 2) and (Du == 11) and (Dv == 5))
end

local function PublicKeyList(K: number): { PublicKeyCache }
	local List = PUBLIC_KEYS[K]
	if not List then
		List = {}
		PUBLIC_KEYS[K] = List
	end
	return List
end

local function SecretKeyList(K: number): { SecretKeyCache }
	local List = SECRET_KEYS[K]
	if not List then
		List = {}
		SECRET_KEYS[K] = List
	end
	return List
end

local function PublicKeySlot(K: number, PublicKeyLength: number): PublicKeyCache
	local List = PublicKeyList(K)
	local Count = #List
	local Slot: PublicKeyCache
	local TargetIndex: number
	if Count >= MAX_CACHED_KEYS then
		Slot = List[Count]
		TargetIndex = Count
	else
		Slot = {
			Hashed = buffer.create(PublicKeyLength + 32),
			T = buffer.create(K * POLY_SIZE),
			IsFilled = false,
			IsValid = false,
		}
		TargetIndex = Count + 1
	end

	Slot.IsFilled = false
	PromoteSlot(List, TargetIndex, Slot)
	return Slot
end

local function SecretKeySlot(K: number): SecretKeyCache
	local List = SecretKeyList(K)
	local Count = #List
	local Slot: SecretKeyCache
	local TargetIndex: number
	if Count >= MAX_CACHED_KEYS then
		Slot = List[Count]
		TargetIndex = Count
	else
		Slot = {
			Encoded = buffer.create(K * 384),
			S = buffer.create(K * POLY_SIZE),
			IsFilled = false,
			IsValid = false,
		}
		TargetIndex = Count + 1
	end

	Slot.IsFilled = false
	PromoteSlot(List, TargetIndex, Slot)
	return Slot
end

local function KnownPublicKey(K: number, Source: buffer, SourceOffset: number, PublicKeyLength: number): PublicKeyCache
	local List = PublicKeyList(K)
	local TailOff = PublicKeyLength - 4
	local TailWord = buffer.readu32(Source, SourceOffset + TailOff)
	local First = List[1]
	-- stylua: ignore
	if First and First.IsFilled and TailWord == buffer.readu32(First.Hashed, TailOff) and CtDiff32(Source, SourceOffset, First.Hashed, 0, PublicKeyLength) == 0 then
		return First
	end
	for Index = 2, #List do
		local Slot = List[Index]
		-- stylua: ignore
		if Slot.IsFilled and TailWord == buffer.readu32(Slot.Hashed, TailOff) and CtDiff32(Source, SourceOffset, Slot.Hashed, 0, PublicKeyLength) == 0 then
			PromoteSlot(List, Index, Slot)
			return Slot
		end
	end

	local Slot = PublicKeySlot(K, PublicKeyLength)
	local Hashed = Slot.Hashed
	buffer.copy(Hashed, 0, Source, SourceOffset, PublicKeyLength)
	SHA3.SHA3_256_Into(Source, SourceOffset, PublicKeyLength, Hashed, PublicKeyLength)
	Slot.IsValid = Packing.Decode12(Source, SourceOffset, K * 256, Slot.T)
	Slot.IsFilled = true

	return Slot
end

local function KnownSecretKey(K: number, SecretKey: buffer): SecretKeyCache
	local EncodedLength = K * 384
	local List = SecretKeyList(K)
	local First = List[1]
	if First and First.IsFilled and CtDiff32(SecretKey, 0, First.Encoded, 0, EncodedLength) == 0 then
		return First
	end
	for Index = 2, #List do
		local Slot = List[Index]
		if Slot.IsFilled and CtDiff32(SecretKey, 0, Slot.Encoded, 0, EncodedLength) == 0 then
			PromoteSlot(List, Index, Slot)
			return Slot
		end
	end

	local Slot = SecretKeySlot(K)
	buffer.copy(Slot.Encoded, 0, SecretKey, 0, EncodedLength)
	Slot.IsValid = Packing.Decode12(SecretKey, 0, K * 256, Slot.S)
	Slot.IsFilled = true

	return Slot
end

local function KeyGen(K: number, Eta1: number, D: buffer, Z: buffer): (buffer, buffer)
	local PkeSecretKeyLength = K * 384
	local PublicKeyLength = PkeSecretKeyLength + 32
	local PublicKey = buffer.create(PublicKeyLength)
	local SecretKey = buffer.create(PkeSecretKeyLength + PublicKeyLength + 64)
	local Public = PublicKeySlot(K, PublicKeyLength)
	local Secret = SecretKeySlot(K)
	Pke.KeyGen(K, Eta1, D, PublicKey, SecretKey, Public.T, Secret.S)

	local Hashed = Public.Hashed
	buffer.copy(Hashed, 0, PublicKey, 0, PublicKeyLength)
	SHA3.SHA3_256_Into(PublicKey, 0, PublicKeyLength, Hashed, PublicKeyLength)

	local HashOffset = PkeSecretKeyLength + PublicKeyLength
	buffer.copy(SecretKey, PkeSecretKeyLength, Hashed, 0, PublicKeyLength + 32)
	buffer.copy(SecretKey, HashOffset + 32, Z, 0, 32)
	buffer.copy(Secret.Encoded, 0, SecretKey, 0, PkeSecretKeyLength)

	Public.IsValid = true
	Public.IsFilled = true
	Secret.IsValid = true
	Secret.IsFilled = true

	return PublicKey, SecretKey
end

-- stylua: ignore
local function Encapsulate(Message: buffer, K: number, Eta1: number, Eta2: number, Du: number, Dv: number, PublicKey: buffer): (buffer?, buffer?)
	local PublicKeyLength = K * 384 + 32
	if typeof(PublicKey) ~= "buffer" or buffer.len(PublicKey) ~= PublicKeyLength then
		return nil, nil
	end

	local Known = KnownPublicKey(K, PublicKey, 0, PublicKeyLength)
	if not Known.IsValid then
		return nil, nil
	end

	local GInput = G_INPUT
	local GOutput = G_OUTPUT
	buffer.copy(GInput, 0, Message, 0, 32)
	buffer.copy(GInput, 32, Known.Hashed, PublicKeyLength, 32)
	SHA3.SHA3_512_Into(GInput, 0, 64, GOutput, 0)

	local Ciphertext = buffer.create(32 * (K * Du + Dv))
	Pke.Encrypt(K, Eta1, Eta2, Du, Dv, Known.T, PublicKey, K * 384, Message, GOutput, 32, Ciphertext)

	local SharedSecret = buffer.create(32)
	buffer.copy(SharedSecret, 0, GOutput, 0, 32)

	return Ciphertext, SharedSecret
end

-- stylua: ignore
local function Decapsulate(Ciphertext: buffer, K: number, Eta1: number, Eta2: number, Du: number, Dv: number, SecretKey: buffer): (buffer?, boolean)
	local PublicKeyOffset = K * 384
	local PublicKeyLength = PublicKeyOffset + 32
	local HashOffset = PublicKeyOffset + PublicKeyLength
	local ZOffset = HashOffset + 32

	local Known = KnownPublicKey(K, SecretKey, PublicKeyOffset, PublicKeyLength)
	if CtDiff32(SecretKey, HashOffset, Known.Hashed, PublicKeyLength, 32) ~= 0 then
		return nil, true
	end

	local CiphertextLength = 32 * (K * Du + Dv)
	if typeof(Ciphertext) ~= "buffer" or buffer.len(Ciphertext) ~= CiphertextLength then
		return nil, false
	end

	local RejectionSecret = DECAP_REJECTION
	SHA3.SHAKE256_TwoPart_Into(SecretKey, ZOffset, 32, Ciphertext, 0, CiphertextLength, RejectionSecret, 0, 32)

	local GOutput = G_OUTPUT
	local CiphertextDiff = 1

	local MPrime = DECAP_MESSAGE
	local Secret = KnownSecretKey(K, SecretKey)
	if Secret.IsValid then
		Pke.Decrypt(K, Du, Dv, Secret.S, Ciphertext, MPrime)

		local GInput = G_INPUT
		buffer.copy(GInput, 0, MPrime, 0, 32)
		buffer.copy(GInput, 32, SecretKey, HashOffset, 32)
		SHA3.SHA3_512_Into(GInput, 0, 64, GOutput, 0)

		if Known.IsValid then
			local CiphertextPrime: buffer
			if DECAP_CIPHERTEXT and buffer.len(DECAP_CIPHERTEXT) >= CiphertextLength then
				CiphertextPrime = DECAP_CIPHERTEXT
			else
				CiphertextPrime = buffer.create(CiphertextLength)
				DECAP_CIPHERTEXT = CiphertextPrime
			end
			-- stylua: ignore
			Pke.Encrypt(K, Eta1, Eta2, Du, Dv, Known.T, SecretKey, PublicKeyOffset + K * 384, MPrime, GOutput, 32, CiphertextPrime)
			CiphertextDiff = CtDiff32(Ciphertext, 0, CiphertextPrime, 0, CiphertextLength)
		end
	end

	local SharedSecret = buffer.create(32)
	CtSelect32(CiphertextDiff, SharedSecret, GOutput, RejectionSecret)

	return SharedSecret, false
end

local function ClearCaches(): ()
	for _, List in SECRET_KEYS do
		for _, Slot in List do
			buffer.fill(Slot.Encoded, 0, 0)
			buffer.fill(Slot.S, 0, 0)
			Slot.IsFilled = false
		end
		table.clear(List)
	end

	for _, List in PUBLIC_KEYS do
		for _, Slot in List do
			Slot.IsFilled = false
		end
		table.clear(List)
	end

	buffer.fill(G_INPUT, 0, 0)
	buffer.fill(G_OUTPUT, 0, 0)
	buffer.fill(DECAP_MESSAGE, 0, 0)
	buffer.fill(DECAP_REJECTION, 0, 0)
	if DECAP_CIPHERTEXT then
		buffer.fill(DECAP_CIPHERTEXT, 0, 0)
	end
	if VALIDATE_VECTOR then
		buffer.fill(VALIDATE_VECTOR, 0, 0)
	end

	Pke.ClearCaches()
	Sampling.ClearCaches()
	SHA3.ClearCaches()
end

local function ValidateDecapsulationKey(K: number, SecretKey: buffer): boolean
	local PkeSecretKeyLength = K * 384
	local PublicKeyLength = PkeSecretKeyLength + 32

	if typeof(SecretKey) ~= "buffer" or buffer.len(SecretKey) ~= PkeSecretKeyLength + PublicKeyLength + 64 then
		return false
	end

	local ValidateVector: buffer
	if VALIDATE_VECTOR then
		ValidateVector = VALIDATE_VECTOR
	else
		ValidateVector = buffer.create(4 * POLY_SIZE)
		VALIDATE_VECTOR = ValidateVector
	end

	local Known = KnownPublicKey(K, SecretKey, PkeSecretKeyLength, PublicKeyLength)
	if not (Known.IsValid and Packing.Decode12(SecretKey, 0, K * 256, ValidateVector)) then
		return false
	end

	return CtDiff32(SecretKey, PkeSecretKeyLength + PublicKeyLength, Known.Hashed, PublicKeyLength, 32) == 0
end

local Dependencies = Lazy.Attach({}, {
	CSPRNG = function()
		return require("../Utilities/CSPRNG")
	end,
})

local function MakeScheme(K: number, Eta1: number, Eta2: number, Du: number, Dv: number)
	local Scheme = {
		KeyGen = function(D: buffer, Z: buffer): (buffer, buffer)
			if typeof(D) ~= "buffer" then
				error(`D must be a buffer, got {typeof(D)}`, 2)
			end
			if typeof(Z) ~= "buffer" then
				error(`Z must be a buffer, got {typeof(Z)}`, 2)
			end
			if buffer.len(D) ~= 32 then
				error(`D must be exactly 32 bytes long, got {buffer.len(D)} bytes`, 2)
			end
			if buffer.len(Z) ~= 32 then
				error(`Z must be exactly 32 bytes long, got {buffer.len(Z)} bytes`, 2)
			end

			return KeyGen(K, Eta1, D, Z)
		end,

		Encapsulate = function(PublicKey: buffer): (buffer?, buffer?)
			return Encapsulate(Dependencies.CSPRNG.RandomBytes(32), K, Eta1, Eta2, Du, Dv, PublicKey)
		end,

		Encapsulate_Internal = function(Message: buffer, PublicKey: buffer): (buffer?, buffer?)
			if typeof(Message) ~= "buffer" then
				error(`Message must be a buffer, got {typeof(Message)}`, 2)
			end
			if buffer.len(Message) ~= 32 then
				error(`Message must be exactly 32 bytes long, got {buffer.len(Message)} bytes`, 2)
			end

			return Encapsulate(Message, K, Eta1, Eta2, Du, Dv, PublicKey)
		end,

		Decapsulate = function(Ciphertext: buffer, SecretKey: buffer): buffer?
			if typeof(SecretKey) ~= "buffer" then
				error(`SecretKey must be a buffer, got {typeof(SecretKey)}`, 2)
			end
			if buffer.len(SecretKey) ~= K * 768 + 96 then
				error(`SecretKey must be exactly {K * 768 + 96} bytes long, got {buffer.len(SecretKey)} bytes`, 2)
			end

			local SharedSecret, InvalidHash = Decapsulate(Ciphertext, K, Eta1, Eta2, Du, Dv, SecretKey)
			if InvalidHash then
				error("Invalid secret key, the hash it stores does not match its public key", 2)
			end
			return SharedSecret
		end,

		GenerateKeys = function(): (buffer, buffer)
			local Csprng = Dependencies.CSPRNG
			return KeyGen(K, Eta1, Csprng.RandomBytes(32), Csprng.RandomBytes(32))
		end,

		ValidateDecapsulationKey = function(SecretKey: buffer): boolean
			return ValidateDecapsulationKey(K, SecretKey)
		end,
	}

	return table.freeze(Scheme)
end

local ML_KEM_512 = MakeScheme(2, 3, 2, 10, 4)
local ML_KEM_768 = MakeScheme(3, 2, 2, 10, 4)
local ML_KEM_1024 = MakeScheme(4, 2, 2, 11, 5)

local MlKem = Lazy.Attach({
	KeyGen = function(K: number, Eta1: number, D: buffer, Z: buffer): (buffer, buffer)
		if not (((K == 2) and (Eta1 == 3)) or ((K == 3) and (Eta1 == 2)) or ((K == 4) and (Eta1 == 2))) then
			error("Invalid keygen parameters", 2)
		end
		if typeof(D) ~= "buffer" then
			error(`D must be a buffer, got {typeof(D)}`, 2)
		end
		if typeof(Z) ~= "buffer" then
			error(`Z must be a buffer, got {typeof(Z)}`, 2)
		end
		if buffer.len(D) ~= 32 then
			error(`D must be exactly 32 bytes long, got {buffer.len(D)} bytes`, 2)
		end
		if buffer.len(Z) ~= 32 then
			error(`Z must be exactly 32 bytes long, got {buffer.len(Z)} bytes`, 2)
		end

		return KeyGen(K, Eta1, D, Z)
	end,

	-- stylua: ignore
	Encapsulate_Internal = function(Message: buffer, K: number, Eta1: number, Eta2: number, Du: number, Dv: number, PublicKey: buffer): (buffer?, buffer?)
		if not CheckEncapParams(K, Eta1, Eta2, Du, Dv) then
			error("Invalid encapsulation parameters", 2)
		end
		if typeof(Message) ~= "buffer" then
			error(`Message must be a buffer, got {typeof(Message)}`, 2)
		end
		if buffer.len(Message) ~= 32 then
			error(`Message must be exactly 32 bytes long, got {buffer.len(Message)} bytes`, 2)
		end

		return Encapsulate(Message, K, Eta1, Eta2, Du, Dv, PublicKey)
	end,

	-- stylua: ignore
	Decapsulate = function(Ciphertext: buffer, K: number, Eta1: number, Eta2: number, Du: number, Dv: number, SecretKey: buffer): buffer?
		if not CheckEncapParams(K, Eta1, Eta2, Du, Dv) then
			error("Invalid decapsulation parameters", 2)
		end
		if typeof(SecretKey) ~= "buffer" then
			error(`SecretKey must be a buffer, got {typeof(SecretKey)}`, 2)
		end
		if buffer.len(SecretKey) ~= K * 768 + 96 then
			error(`SecretKey must be exactly {K * 768 + 96} bytes long, got {buffer.len(SecretKey)} bytes`, 2)
		end

		local SharedSecret, InvalidHash = Decapsulate(Ciphertext, K, Eta1, Eta2, Du, Dv, SecretKey)
		if InvalidHash then
			error("Invalid secret key, the hash it stores does not match its public key", 2)
		end
		return SharedSecret
	end,

	SecretsEqual = CtCompare,
	ClearCaches = ClearCaches,

	ValidateDecapsulationKey = function(K: number, SecretKey: buffer): boolean
		if K ~= 2 and K ~= 3 and K ~= 4 then
			error("Invalid K parameter", 2)
		end

		return ValidateDecapsulationKey(K, SecretKey)
	end,

	ML_KEM_512 = ML_KEM_512,
	ML_KEM_768 = ML_KEM_768,
	ML_KEM_1024 = ML_KEM_1024,
	MLKEM_512 = ML_KEM_512,
	MLKEM_768 = ML_KEM_768,
	MLKEM_1024 = ML_KEM_1024,
}, {
	CSPRNG = function()
		return Dependencies.CSPRNG
	end,
})

Caches.Register(ClearCaches)

return MlKem
