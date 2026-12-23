--!strict
--!optimize 2

--[=[
	Cryptography library: Ed25519 (RFC 8032 / ZIP-215)

	Sizes:
		SecretKeySize: 32 bytes
		PublicKeySize: 32 bytes
		SignatureSize: 64 bytes

	Trust boundary:
		NewSigner validates local SecretKey (and optional PublicKey) and throws
		on misuse. NewVerifier treats PublicKey as untrusted network input and
		returns nil on wrong type, wrong length, small-order, or invalid point.

	Ownership & lazy upgrade:
		Signer owns its expanded scalar, nonce prefix, and derived public key.
		Verifier owns its decoded point and upgrades to Comb6x4Table lazily on
		the 2nd Verify call (1st call uses 4-point wNAF for zero 1-shot overhead).
		VerifyBatch accepts a single Verifier or array of Verifiers, combines
		checks via Pippenger MSM with 128-bit CSPRNG weights, and bisects on
		failure so one bad signature never rejects valid signatures in the batch.

	Example usage:
		local Pk = Ed25519.PublicKey(Sk)
		local Signer = Ed25519.NewSigner(Sk, Pk)
		local Sig = Signer.Sign(Message)
		local Verifier = Ed25519.NewVerifier(Pk)
		local Valid = Verifier ~= nil and Verifier.Verify(Message, Sig)
--]=]

local FieldQuadratic = require("@self/FieldQuadratic")
local SHA512Internal = require("../Hashing/SHA2/Internal/SHA512")
local SHA512Digest = SHA512Internal.Digest
local SHA512_IV = SHA512Internal.IV_512
local Edwards25519 = require("@self/Edwards25519")
local ScalarSplit = require("@self/ScalarSplit")
local Caches = require("../Caches")
local Lazy = require("../Lazy")

local ED25519_SECRET_KEY_SIZE = 32
local ED25519_PUBLIC_KEY_SIZE = 32
local ED25519_SIGNATURE_SIZE = 64
local POINT_SIZE = 384
local SCALAR_LIMB_SIZE = 96
local BATCH_MSM_MIN = 16
local MAX_BATCH_CHUNK = 128
local MAX_BOTH_BAD_SPLITS = 1
local ERROR_STACK_SLOTS = 12

export type Signer = {
	read Sign: (Message: buffer) -> buffer,
	read PublicKey: () -> buffer,
	read Clear: () -> (),
}

export type Verifier = {
	read Verify: (Message: buffer, Signature: buffer) -> boolean,
	read Clear: () -> (),
}

type VerifierState = {
	PublicKey: buffer,
	Point: buffer,
	WnafTable: buffer?,
	CombTable: buffer?,
	Warmed: boolean,
	Cleared: boolean,
}

type BatchScratch = {
	DecodedR: buffer,
	Challenges: buffer,
	Points: buffer,
	Scalars: buffer,
	GroupSums: buffer,
	ErrorStack: buffer,
}

type BatchChunk = {
	Scratch: BatchScratch,
	OriginalIndices: { number },
	States: { VerifierState },
	Messages: { buffer },
	Signatures: { buffer },
	Weights: buffer,
	Results: { boolean },
	CandidateCount: number,
	FailedSplits: number,
}

local SPLIT_HALVES: buffer = buffer.create(144)
local SCALAR_BYTES: buffer = buffer.create(32)
local CHALLENGE_BYTES: buffer = buffer.create(32)
local SCALAR_A: buffer = buffer.create(SCALAR_LIMB_SIZE)
local SCALAR_B: buffer = buffer.create(SCALAR_LIMB_SIZE)
local SCALAR_Z: buffer = buffer.create(SCALAR_LIMB_SIZE)
local SCALAR_SUM_B: buffer = buffer.create(SCALAR_LIMB_SIZE)
local SCALAR_TMP: buffer = buffer.create(SCALAR_LIMB_SIZE)
local SCALAR_ACCUMULATOR: buffer = buffer.create(SCALAR_LIMB_SIZE)
local Z_BYTES32: buffer = buffer.create(32)
local POINT_A: buffer = buffer.create(POINT_SIZE)
local VERIFY_B_SCALARS: buffer = buffer.create(40)
local VERIFY_R_TABLE: buffer = buffer.create(4 * POINT_SIZE)
local BATCH_SCRATCH: BatchScratch? = nil

local HASH_IN_SIZE = 4096
local HASH_IN_SCRATCH: buffer = buffer.create(HASH_IN_SIZE)
local HASH_OUT_SCRATCH: buffer = buffer.create(64)

-- stylua: ignore
local SMALL_ORDER: buffer = buffer.fromstring("\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x26\xE8\x95\x8F\xC2\xB2\x27\xB0\x45\xC3\xF4\x89\xF2\xEF\x98\xF0\xD5\xDF\xAC\x05\xD3\xC6\x33\x39\xB1\x38\x02\x88\x6D\x53\xFC\x05\xC7\x17\x6A\x70\x3D\x4D\xD8\x4F\xBA\x3C\x0B\x76\x0D\x10\x67\x0F\x2A\x20\x53\xFA\x2C\x39\xCC\xC6\x4E\xC7\xFD\x77\x92\xAC\x03\x7A\xEC\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x7F")

local VerifierStates: { [Verifier]: VerifierState } = setmetatable({} :: { [Verifier]: VerifierState }, { __mode = "k" })

local Ed25519 = {}

local Dependencies = Lazy.Private(Ed25519, {
	CSPRNG = function()
		return require("../Utilities/CSPRNG")
	end,
})

@native
local function CopyBytes(Dst: buffer, DstOff: number, Src: buffer, SrcOff: number, Len: number): ()
	if Len <= 256 then
		local I = 0
		local Limit = Len - 8
		while I <= Limit do
			buffer.writef64(Dst, DstOff + I, buffer.readf64(Src, SrcOff + I))
			I += 8
		end
		while I < Len do
			buffer.writeu8(Dst, DstOff + I, buffer.readu8(Src, SrcOff + I))
			I += 1
		end
	else
		buffer.copy(Dst, DstOff, Src, SrcOff, Len)
	end
end

@native
local function Hash2(A: buffer, AOff: number, ALen: number, B: buffer, BLen: number): buffer
	local Total = ALen + BLen
	local Buf = if Total <= HASH_IN_SIZE then HASH_IN_SCRATCH else buffer.create(Total)
	buffer.writef64(Buf, 0, buffer.readf64(A, AOff))
	buffer.writef64(Buf, 8, buffer.readf64(A, AOff + 8))
	buffer.writef64(Buf, 16, buffer.readf64(A, AOff + 16))
	buffer.writef64(Buf, 24, buffer.readf64(A, AOff + 24))
	if BLen > 0 then
		CopyBytes(Buf, ALen, B, 0, BLen)
	end
	return SHA512Digest(Buf, SHA512_IV, 64, nil, HASH_OUT_SCRATCH, Total)
end

@native
local function Hash3(A: buffer, AOff: number, B: buffer, C: buffer, CLen: number): buffer
	local Total = 64 + CLen
	local Buf = if Total <= HASH_IN_SIZE then HASH_IN_SCRATCH else buffer.create(Total)
	buffer.writef64(Buf, 0, buffer.readf64(A, AOff))
	buffer.writef64(Buf, 8, buffer.readf64(A, AOff + 8))
	buffer.writef64(Buf, 16, buffer.readf64(A, AOff + 16))
	buffer.writef64(Buf, 24, buffer.readf64(A, AOff + 24))
	buffer.writef64(Buf, 32, buffer.readf64(B, 0))
	buffer.writef64(Buf, 40, buffer.readf64(B, 8))
	buffer.writef64(Buf, 48, buffer.readf64(B, 16))
	buffer.writef64(Buf, 56, buffer.readf64(B, 24))
	if CLen > 0 then
		CopyBytes(Buf, 64, C, 0, CLen)
	end
	return SHA512Digest(Buf, SHA512_IV, 64, nil, HASH_OUT_SCRATCH, Total)
end

@native
local function Differs(BytesA: buffer, OffsetA: number, BytesB: buffer, OffsetB: number): number
	-- stylua: ignore
	return bit32.bor(bit32.bor( bit32.bxor(buffer.readu32(BytesA, OffsetA), buffer.readu32(BytesB, OffsetB)), bit32.bxor(buffer.readu32(BytesA, OffsetA + 4), buffer.readu32(BytesB, OffsetB + 4)), bit32.bxor(buffer.readu32(BytesA, OffsetA + 8), buffer.readu32(BytesB, OffsetB + 8)), bit32.bxor(buffer.readu32(BytesA, OffsetA + 12), buffer.readu32(BytesB, OffsetB + 12))), bit32.bor( bit32.bxor(buffer.readu32(BytesA, OffsetA + 16), buffer.readu32(BytesB, OffsetB + 16)), bit32.bxor(buffer.readu32(BytesA, OffsetA + 20), buffer.readu32(BytesB, OffsetB + 20)), bit32.bxor(buffer.readu32(BytesA, OffsetA + 24), buffer.readu32(BytesB, OffsetB + 24)), bit32.bxor(buffer.readu32(BytesA, OffsetA + 28), buffer.readu32(BytesB, OffsetB + 28))))
end

@native
local function IsSmallOrder(Encoded: buffer): boolean
	local Table = SMALL_ORDER
	local Word0, Word1, Word2, Word3 =
		buffer.readu32(Encoded, 0), buffer.readu32(Encoded, 4), buffer.readu32(Encoded, 8), buffer.readu32(Encoded, 12)
	local Word4, Word5, Word6, Word7 =
		buffer.readu32(Encoded, 16),
		buffer.readu32(Encoded, 20),
		buffer.readu32(Encoded, 24),
		bit32.band(buffer.readu32(Encoded, 28), 0x7FFFFFFF)

	for Offset = 0, 128, 32 do
		-- stylua: ignore
		local Difference = bit32.bor(bit32.bor( bit32.bxor(Word7, buffer.readu32(Table, Offset + 28)), bit32.bxor(Word0, buffer.readu32(Table, Offset)), bit32.bxor(Word1, buffer.readu32(Table, Offset + 4)), bit32.bxor(Word2, buffer.readu32(Table, Offset + 8))), bit32.bor( bit32.bxor(Word3, buffer.readu32(Table, Offset + 12)), bit32.bxor(Word4, buffer.readu32(Table, Offset + 16)), bit32.bxor(Word5, buffer.readu32(Table, Offset + 20)), bit32.bxor(Word6, buffer.readu32(Table, Offset + 24))))
		if Difference == 0 then
			return true
		end
	end

	return false
end

local function DerivePublicKey(SecretKey: buffer): buffer
	if SecretKey == nil then
		error("SecretKey cannot be nil", 2)
	end
	if typeof(SecretKey) ~= "buffer" then
		error(`SecretKey must be a buffer, got {typeof(SecretKey)}`, 2)
	end
	local SecretKeyLength: number = buffer.len(SecretKey)
	if SecretKeyLength ~= ED25519_SECRET_KEY_SIZE then
		error(`SecretKey must be exactly {ED25519_SECRET_KEY_SIZE} bytes long, got {SecretKeyLength} bytes`, 2)
	end

	local Hash = SHA512Digest(SecretKey, SHA512_IV, 64, nil, HASH_OUT_SCRATCH)
	buffer.writeu8(Hash, 0, bit32.band(buffer.readu8(Hash, 0), 0xF8))
	buffer.writeu8(Hash, 31, bit32.bor(bit32.band(buffer.readu8(Hash, 31), 0x7F), 0x40))

	local Out = buffer.create(ED25519_PUBLIC_KEY_SIZE)
	Edwards25519.MulGBytesEncodeInto(Hash, Out)
	return Out
end

local function NewSigner(SecretKey: buffer, PublicKey: buffer?): Signer
	if SecretKey == nil then
		error("SecretKey cannot be nil", 2)
	end
	if typeof(SecretKey) ~= "buffer" then
		error(`SecretKey must be a buffer, got {typeof(SecretKey)}`, 2)
	end
	local SecretKeyLength: number = buffer.len(SecretKey)
	if SecretKeyLength ~= ED25519_SECRET_KEY_SIZE then
		error(`SecretKey must be exactly {ED25519_SECRET_KEY_SIZE} bytes long, got {SecretKeyLength} bytes`, 2)
	end
	if PublicKey ~= nil then
		if typeof(PublicKey) ~= "buffer" then
			error(`PublicKey must be a buffer, got {typeof(PublicKey)}`, 2)
		end
		if buffer.len(PublicKey) ~= ED25519_PUBLIC_KEY_SIZE then
			error(`PublicKey must be exactly {ED25519_PUBLIC_KEY_SIZE} bytes long, got {buffer.len(PublicKey)} bytes`, 2)
		end
	end

	local Hash = SHA512Digest(SecretKey, SHA512_IV, 64, nil, HASH_OUT_SCRATCH)
	buffer.copy(SCALAR_BYTES, 0, Hash, 0, 32)
	buffer.writeu8(SCALAR_BYTES, 0, bit32.band(buffer.readu8(SCALAR_BYTES, 0), 0xF8))
	buffer.writeu8(SCALAR_BYTES, 31, bit32.bor(bit32.band(buffer.readu8(SCALAR_BYTES, 31), 0x7F), 0x40))

	local ScalarX = buffer.create(96)
	FieldQuadratic.Decode(SCALAR_BYTES, ScalarX)
	local Prefix = buffer.create(32)
	buffer.copy(Prefix, 0, Hash, 32, 32)

	local DerivedPublic = buffer.create(ED25519_PUBLIC_KEY_SIZE)
	Edwards25519.MulGBytesEncodeInto(SCALAR_BYTES, DerivedPublic)
	if PublicKey ~= nil and Differs(PublicKey, 0, DerivedPublic, 0) ~= 0 then
		buffer.fill(ScalarX, 0, 0)
		buffer.fill(Prefix, 0, 0)
		buffer.fill(DerivedPublic, 0, 0)
		error("PublicKey is not the public key of SecretKey", 2)
	end

	local Cleared = false

	return table.freeze({
		Sign = function(Message: buffer): buffer
			if Cleared then
				error("Ed25519 signer has been cleared", 2)
			end
			if Message == nil then
				error("Message cannot be nil", 2)
			end
			if typeof(Message) ~= "buffer" then
				error(`Message must be a buffer, got {typeof(Message)}`, 2)
			end

			local MsgLen: number = buffer.len(Message)
			local NonceHash = Hash2(Prefix, 0, 32, Message, MsgLen)
			FieldQuadratic.DecodeWideIntoAndBytes(NonceHash, SCALAR_A, SCALAR_BYTES)

			local Signature = buffer.create(ED25519_SIGNATURE_SIZE)
			Edwards25519.MulGBytesEncodeInto(SCALAR_BYTES, Signature)

			local ChallengeHash = Hash3(Signature, 0, DerivedPublic, Message, MsgLen)
			FieldQuadratic.DecodeWide(ChallengeHash, SCALAR_B)
			FieldQuadratic.Mul(ScalarX, SCALAR_B, SCALAR_B)
			FieldQuadratic.Add(SCALAR_A, SCALAR_B, SCALAR_A)
			FieldQuadratic.EncodeIntoAt(SCALAR_A, Signature, 32)
			return Signature
		end,

		PublicKey = function(): buffer
			if Cleared then
				error("Ed25519 signer has been cleared", 2)
			end
			local Copy = buffer.create(ED25519_PUBLIC_KEY_SIZE)
			buffer.copy(Copy, 0, DerivedPublic, 0, ED25519_PUBLIC_KEY_SIZE)
			return Copy
		end,

		Clear = function(): ()
			buffer.fill(ScalarX, 0, 0)
			buffer.fill(Prefix, 0, 0)
			buffer.fill(DerivedPublic, 0, 0)
			Cleared = true
		end,
	})
end

local function VerifyOne(State: VerifierState, Message: buffer, Signature: buffer): boolean
	if typeof(Message) ~= "buffer" or typeof(Signature) ~= "buffer" then
		return false
	end
	if buffer.len(Signature) ~= ED25519_SIGNATURE_SIZE then
		return false
	end
	if bit32.btest(buffer.readu8(Signature, 63), 0xE0) then
		return false
	end
	if not FieldQuadratic.IsValidScalarAt(Signature, 32) then
		return false
	end
	if not Edwards25519.IsCanonicalY(Signature) then
		return false
	end

	if State.Warmed then
		local CombTable = State.CombTable
		if not CombTable then
			CombTable = Edwards25519.Comb6x4Table(State.Point)
			State.CombTable = CombTable
			if State.WnafTable then
				buffer.fill(State.WnafTable, 0, 0)
				State.WnafTable = nil
			end
		end
		local ChallengeHash = Hash3(Signature, 0, State.PublicKey, Message, buffer.len(Message))
		FieldQuadratic.DecodeWideToBytes(ChallengeHash, CHALLENGE_BYTES)
		return Edwards25519.VerifyCheckWithComb(Signature, CHALLENGE_BYTES, CombTable :: buffer, Signature, POINT_A, 32)
	end

	if not Edwards25519.DecodeInto(Signature, POINT_A) then
		return false
	end

	local WnafTable = State.WnafTable
	if not WnafTable then
		WnafTable = Edwards25519.WindowedNAFTable(State.Point, 4)
		State.WnafTable = WnafTable
	end

	local ChallengeHash = Hash3(Signature, 0, State.PublicKey, Message, buffer.len(Message))
	FieldQuadratic.DecodeWide(ChallengeHash, SCALAR_A)

	local Halves = SPLIT_HALVES
	local Negative = ScalarSplit.Split(SCALAR_A, Halves)
	FieldQuadratic.MulHalfBytesAt(Halves, 48, Signature, 32, VERIFY_B_SCALARS)
	Edwards25519.WindowedNAFTable(POINT_A, 4, VERIFY_R_TABLE)
	-- stylua: ignore
	local Valid = Edwards25519.VerifyCheckWithTables(VERIFY_R_TABLE, 4, 120, WnafTable :: buffer, 4, 96, Halves, Negative, VERIFY_B_SCALARS)
	if Valid then
		State.Warmed = true
	end
	return Valid
end

local function NewVerifier(PublicKey: buffer): Verifier?
	if typeof(PublicKey) ~= "buffer" or buffer.len(PublicKey) ~= ED25519_PUBLIC_KEY_SIZE then
		return nil
	end
	if IsSmallOrder(PublicKey) then
		return nil
	end
	if not Edwards25519.DecodeInto(PublicKey, POINT_A) then
		return nil
	end

	local StoredKey = buffer.create(ED25519_PUBLIC_KEY_SIZE)
	buffer.copy(StoredKey, 0, PublicKey, 0, ED25519_PUBLIC_KEY_SIZE)
	local Point = buffer.create(POINT_SIZE)
	buffer.copy(Point, 0, POINT_A, 0, POINT_SIZE)

	local State: VerifierState = {
		PublicKey = StoredKey,
		Point = Point,
		WnafTable = nil,
		CombTable = nil,
		Warmed = false,
		Cleared = false,
	}

	local Handle: Verifier = table.freeze({
		Verify = function(Message: buffer, Signature: buffer): boolean
			if State.Cleared then
				error("Ed25519 verifier has been cleared", 2)
			end
			return VerifyOne(State, Message, Signature)
		end,

		Clear = function(): ()
			buffer.fill(State.PublicKey, 0, 0)
			buffer.fill(State.Point, 0, 0)
			if State.WnafTable then
				buffer.fill(State.WnafTable, 0, 0)
				State.WnafTable = nil
			end
			if State.CombTable then
				buffer.fill(State.CombTable, 0, 0)
				State.CombTable = nil
			end
			State.Cleared = true
		end,
	})

	VerifierStates[Handle] = State
	return Handle
end

local function AcquireBatchScratch(): BatchScratch
	local Scratch = BATCH_SCRATCH
	if Scratch then
		return Scratch
	end
	local Created: BatchScratch = {
		DecodedR = buffer.create(MAX_BATCH_CHUNK * POINT_SIZE),
		Challenges = buffer.create(MAX_BATCH_CHUNK * SCALAR_LIMB_SIZE),
		Points = buffer.create(2 * MAX_BATCH_CHUNK * POINT_SIZE),
		Scalars = buffer.create(2 * MAX_BATCH_CHUNK * 32),
		GroupSums = buffer.create(MAX_BATCH_CHUNK * SCALAR_LIMB_SIZE),
		ErrorStack = buffer.create(ERROR_STACK_SLOTS * POINT_SIZE),
	}
	BATCH_SCRATCH = Created
	return Created
end

local function CheckBatchRange(Chunk: BatchChunk, StartSlot: number, EndSlot: number, ErrorSlot: number): boolean
	local Scratch = Chunk.Scratch
	local Points = Scratch.Points
	local Scalars = Scratch.Scalars
	local GroupSums = Scratch.GroupSums
	local DecodedR = Scratch.DecodedR
	local Challenges = Scratch.Challenges
	local States = Chunk.States
	local Signatures = Chunk.Signatures
	local Weights = Chunk.Weights

	local SignatureCount = EndSlot - StartSlot + 1
	local UniqueStates: { VerifierState } = {}
	local GroupByState: { [VerifierState]: number } = {}

	for Slot = StartSlot, EndSlot do
		local State = States[Slot]
		if not GroupByState[State] then
			local GroupIndex = #UniqueStates + 1
			GroupByState[State] = GroupIndex
			UniqueStates[GroupIndex] = State
			buffer.fill(GroupSums, (GroupIndex - 1) * SCALAR_LIMB_SIZE, 0, SCALAR_LIMB_SIZE)
		end
	end

	local PublicKeyCount = #UniqueStates
	buffer.fill(SCALAR_SUM_B, 0, 0)
	buffer.fill(Z_BYTES32, 0, 0)

	for Offset = 0, SignatureCount - 1 do
		local Slot = StartSlot + Offset
		local Signature = Signatures[Slot]

		buffer.copy(Z_BYTES32, 0, Weights, (Slot - 1) * 16, 16)
		buffer.writeu8(Z_BYTES32, 0, bit32.bor(buffer.readu8(Z_BYTES32, 0), 1))
		buffer.copy(Scalars, Offset * 32, Z_BYTES32, 0, 16)
		buffer.copy(Points, Offset * POINT_SIZE, DecodedR, (Slot - 1) * POINT_SIZE, POINT_SIZE)

		FieldQuadratic.Decode(Z_BYTES32, SCALAR_Z)

		buffer.copy(SCALAR_BYTES, 0, Signature, 32, 32)
		FieldQuadratic.Decode(SCALAR_BYTES, SCALAR_A)
		FieldQuadratic.Mul(SCALAR_Z, SCALAR_A, SCALAR_TMP)
		FieldQuadratic.Add(SCALAR_SUM_B, SCALAR_TMP, SCALAR_SUM_B)

		buffer.copy(SCALAR_A, 0, Challenges, (Slot - 1) * SCALAR_LIMB_SIZE, SCALAR_LIMB_SIZE)
		FieldQuadratic.Mul(SCALAR_Z, SCALAR_A, SCALAR_TMP)

		local GroupOffset = (GroupByState[States[Slot]] - 1) * SCALAR_LIMB_SIZE
		buffer.copy(SCALAR_ACCUMULATOR, 0, GroupSums, GroupOffset, SCALAR_LIMB_SIZE)
		FieldQuadratic.Add(SCALAR_ACCUMULATOR, SCALAR_TMP, SCALAR_ACCUMULATOR)
		buffer.copy(GroupSums, GroupOffset, SCALAR_ACCUMULATOR, 0, SCALAR_LIMB_SIZE)
	end

	for GroupIndex = 1, PublicKeyCount do
		local PointSlot = SignatureCount + GroupIndex - 1
		buffer.copy(Points, PointSlot * POINT_SIZE, UniqueStates[GroupIndex].Point, 0, POINT_SIZE)
		buffer.copy(SCALAR_ACCUMULATOR, 0, GroupSums, (GroupIndex - 1) * SCALAR_LIMB_SIZE, SCALAR_LIMB_SIZE)
		FieldQuadratic.EncodeIntoAt(SCALAR_ACCUMULATOR, Scalars, PointSlot * 32)
	end

	FieldQuadratic.EncodeInto(SCALAR_SUM_B, SCALAR_BYTES)
	return Edwards25519.BatchVerifyCheck(
		SCALAR_BYTES,
		Points,
		Scalars,
		SignatureCount,
		PublicKeyCount,
		Scratch.ErrorStack,
		ErrorSlot * POINT_SIZE
	)
end

local function MarkBatchRangeValid(Chunk: BatchChunk, StartSlot: number, EndSlot: number): ()
	local OriginalIndices = Chunk.OriginalIndices
	local Results = Chunk.Results
	for Slot = StartSlot, EndSlot do
		Results[OriginalIndices[Slot]] = true
	end
end

local function VerifyBatchRangeIndividually(Chunk: BatchChunk, StartSlot: number, EndSlot: number): boolean
	local OriginalIndices = Chunk.OriginalIndices
	local States = Chunk.States
	local Messages = Chunk.Messages
	local Signatures = Chunk.Signatures
	local Results = Chunk.Results
	local AllValid = true

	for Slot = StartSlot, EndSlot do
		local Valid = VerifyOne(States[Slot], Messages[Slot], Signatures[Slot])
		Results[OriginalIndices[Slot]] = Valid
		if not Valid then
			AllValid = false
		end
	end
	return AllValid
end

local function BisectKnownBadRange(
	Chunk: BatchChunk,
	StartSlot: number,
	EndSlot: number,
	ParentErrorSlot: number,
	Depth: number
): boolean
	local Length = EndSlot - StartSlot + 1
	if Length <= BATCH_MSM_MIN or Chunk.FailedSplits >= MAX_BOTH_BAD_SPLITS then
		return VerifyBatchRangeIndividually(Chunk, StartSlot, EndSlot)
	end

	local Middle = StartSlot + math.floor((Length - 1) / 2)
	local LeftErrorSlot = Depth * 2 + 1
	local LeftValid = CheckBatchRange(Chunk, StartSlot, Middle, LeftErrorSlot)
	if LeftValid then
		MarkBatchRangeValid(Chunk, StartSlot, Middle)
		return BisectKnownBadRange(Chunk, Middle + 1, EndSlot, ParentErrorSlot, Depth + 1)
	end

	local RightErrorSlot = Depth * 2 + 2
	local RightValid = Edwards25519.SubtractBatchError(
		Chunk.Scratch.ErrorStack,
		ParentErrorSlot * POINT_SIZE,
		LeftErrorSlot * POINT_SIZE,
		RightErrorSlot * POINT_SIZE
	)
	if RightValid then
		MarkBatchRangeValid(Chunk, Middle + 1, EndSlot)
		return BisectKnownBadRange(Chunk, StartSlot, Middle, LeftErrorSlot, Depth + 1)
	end

	Chunk.FailedSplits += 1
	local LeftResult = BisectKnownBadRange(Chunk, StartSlot, Middle, LeftErrorSlot, Depth + 1)
	local RightResult = BisectKnownBadRange(Chunk, Middle + 1, EndSlot, RightErrorSlot, Depth + 1)
	return LeftResult and RightResult
end

local function ResolveBatchRange(Chunk: BatchChunk, StartSlot: number, EndSlot: number): boolean
	local Length = EndSlot - StartSlot + 1
	if Length <= BATCH_MSM_MIN then
		return VerifyBatchRangeIndividually(Chunk, StartSlot, EndSlot)
	end

	if CheckBatchRange(Chunk, StartSlot, EndSlot, 0) then
		MarkBatchRangeValid(Chunk, StartSlot, EndSlot)
		return true
	end

	return BisectKnownBadRange(Chunk, StartSlot, EndSlot, 0, 0)
end

local function CollectBatchChunk(
	Scratch: BatchScratch,
	States: { VerifierState },
	Messages: { buffer },
	Signatures: { buffer },
	Results: { boolean },
	ChunkStart: number,
	ChunkEnd: number
): (BatchChunk?, boolean)
	local DecodedR = Scratch.DecodedR
	local Challenges = Scratch.Challenges
	local OriginalIndices: { number } = {}
	local CandidateStates: { VerifierState } = {}
	local CandidateMessages: { buffer } = {}
	local CandidateSignatures: { buffer } = {}
	local CandidateCount = 0
	local AllPassedPrefilter = true

	for Index = ChunkStart, ChunkEnd do
		local Message = Messages[Index]
		local Signature = Signatures[Index]
		local ValidHeader = typeof(Message) == "buffer"
			and typeof(Signature) == "buffer"
			and buffer.len(Signature) == ED25519_SIGNATURE_SIZE
			and not bit32.btest(buffer.readu8(Signature, 63), 0xE0)
			and FieldQuadratic.IsValidScalarAt(Signature, 32)
			and Edwards25519.IsCanonicalY(Signature)
			and Edwards25519.DecodeInto(Signature, POINT_A)

		if not ValidHeader then
			AllPassedPrefilter = false
			continue
		end

		local State = States[Index]
		buffer.copy(DecodedR, CandidateCount * POINT_SIZE, POINT_A, 0, POINT_SIZE)
		local ChallengeHash = Hash3(Signature, 0, State.PublicKey, Message, buffer.len(Message))
		FieldQuadratic.DecodeWide(ChallengeHash, SCALAR_A)
		buffer.copy(Challenges, CandidateCount * SCALAR_LIMB_SIZE, SCALAR_A, 0, SCALAR_LIMB_SIZE)

		CandidateCount += 1
		OriginalIndices[CandidateCount] = Index
		CandidateStates[CandidateCount] = State
		CandidateMessages[CandidateCount] = Message
		CandidateSignatures[CandidateCount] = Signature
	end

	if CandidateCount == 0 then
		return nil, false
	end

	local Weights = if CandidateCount > BATCH_MSM_MIN
		then Dependencies.CSPRNG.RandomBytes(CandidateCount * 16)
		else Z_BYTES32

	local Chunk: BatchChunk = {
		Scratch = Scratch,
		OriginalIndices = OriginalIndices,
		States = CandidateStates,
		Messages = CandidateMessages,
		Signatures = CandidateSignatures,
		Weights = Weights,
		Results = Results,
		CandidateCount = CandidateCount,
		FailedSplits = 0,
	}
	return Chunk, AllPassedPrefilter
end

local function VerifyBatch(
	Verifiers: Verifier | { Verifier },
	Messages: { buffer },
	Signatures: { buffer }
): (boolean, { boolean })
	if type(Messages) ~= "table" then
		error(`Messages must be a table of buffers, got {typeof(Messages)}`, 2)
	end
	if type(Signatures) ~= "table" then
		error(`Signatures must be a table of buffers, got {typeof(Signatures)}`, 2)
	end
	local Count = #Messages
	if #Signatures ~= Count then
		error(`Messages ({Count}) and Signatures ({#Signatures}) must have the same length`, 2)
	end
	if type(Verifiers) ~= "table" then
		error(`Verifiers must be a Verifier or array of Verifiers, got {typeof(Verifiers)}`, 2)
	end

	local SingleState = VerifierStates[Verifiers :: Verifier]
	local States: { VerifierState } = {}
	local AllHaveComb = true

	if SingleState then
		if SingleState.Cleared then
			error("Ed25519 verifier has been cleared", 2)
		end
	else
		local List = Verifiers :: { Verifier }
		if #List ~= Count then
			error(`Verifiers ({#List}) and Messages ({Count}) must have the same length`, 2)
		end
		for Index = 1, Count do
			local State = VerifierStates[List[Index]]
			if not State then
				error(`Verifiers[{Index}] is not an Ed25519 verifier`, 2)
			end
			if State.Cleared then
				error(`Verifiers[{Index}] has been cleared`, 2)
			end
			States[Index] = State
			if State.CombTable == nil then
				AllHaveComb = false
			end
		end
	end

	if Count == 0 then
		return true, {}
	end

	local Results = table.create(Count, false)

	if SingleState ~= nil or Count <= BATCH_MSM_MIN or AllHaveComb then
		local AllValid = true
		for Index = 1, Count do
			local Valid = VerifyOne(SingleState or States[Index], Messages[Index], Signatures[Index])
			Results[Index] = Valid
			if not Valid then
				AllValid = false
			end
		end
		return AllValid, Results
	end

	local Scratch = AcquireBatchScratch()
	local AllValid = true
	for ChunkStart = 1, Count, MAX_BATCH_CHUNK do
		local ChunkEnd = math.min(Count, ChunkStart + MAX_BATCH_CHUNK - 1)
		local Chunk, PrefilterOk = CollectBatchChunk(Scratch, States, Messages, Signatures, Results, ChunkStart, ChunkEnd)
		if not PrefilterOk then
			AllValid = false
		end
		if Chunk and not ResolveBatchRange(Chunk, 1, Chunk.CandidateCount) then
			AllValid = false
		end
	end

	return AllValid, Results
end

local function ClearCaches(): ()
	buffer.fill(SPLIT_HALVES, 0, 0)
	buffer.fill(SCALAR_BYTES, 0, 0)
	buffer.fill(CHALLENGE_BYTES, 0, 0)
	buffer.fill(SCALAR_A, 0, 0)
	buffer.fill(SCALAR_B, 0, 0)
	buffer.fill(SCALAR_Z, 0, 0)
	buffer.fill(SCALAR_SUM_B, 0, 0)
	buffer.fill(SCALAR_TMP, 0, 0)
	buffer.fill(SCALAR_ACCUMULATOR, 0, 0)
	buffer.fill(Z_BYTES32, 0, 0)
	buffer.fill(POINT_A, 0, 0)
	buffer.fill(VERIFY_B_SCALARS, 0, 0)
	buffer.fill(VERIFY_R_TABLE, 0, 0)
	buffer.fill(HASH_IN_SCRATCH, 0, 0)
	buffer.fill(HASH_OUT_SCRATCH, 0, 0)

	local Scratch = BATCH_SCRATCH
	if Scratch then
		buffer.fill(Scratch.DecodedR, 0, 0)
		buffer.fill(Scratch.Challenges, 0, 0)
		buffer.fill(Scratch.Points, 0, 0)
		buffer.fill(Scratch.Scalars, 0, 0)
		buffer.fill(Scratch.GroupSums, 0, 0)
		buffer.fill(Scratch.ErrorStack, 0, 0)
		BATCH_SCRATCH = nil
	end

	Edwards25519.ClearCaches()
	FieldQuadratic.ClearCaches()
	ScalarSplit.ClearCaches()
end

Ed25519.SecretKeySize = ED25519_SECRET_KEY_SIZE
Ed25519.PublicKeySize = ED25519_PUBLIC_KEY_SIZE
Ed25519.SignatureSize = ED25519_SIGNATURE_SIZE
Ed25519.PublicKey = DerivePublicKey
Ed25519.NewSigner = NewSigner
Ed25519.NewVerifier = NewVerifier
Ed25519.VerifyBatch = VerifyBatch

Caches.Register(ClearCaches)
Lazy.RegisterWarmup(Ed25519, Edwards25519.WarmBaseTable)

return table.freeze(Ed25519)
