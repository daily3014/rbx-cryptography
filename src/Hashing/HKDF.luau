--[=[
	Cryptography library: HKDF (HMAC-based Key Derivation Function)

	RFC 5869 extract-then-expand key derivation built on HMAC.

	Return type: buffer
	Example usage:
		local IKM = buffer.fromstring("input key material")
		local OKM = SHA2.SHA256.HKDF(IKM, 32, Info, Salt)
--]=]

--!strict
--!optimize 2

local Caches = require("../Caches")
local HMAC = require("./HMAC")
type Spec = HMAC.Spec
type StateParts = HMAC.StateParts
type HashFunction = HMAC.HashFunction

export type Derive = (IKM: buffer, Length: number, Info: buffer?, Salt: buffer?) -> buffer

local LoadKeyStates = HMAC.LoadKeyStates
local ComputeWithStates = HMAC.ComputeWithStates
local ComputeWithParts = HMAC.ComputeWithParts
local ComputeTwoPass = HMAC.ComputeTwoPass

local EMPTY_SALT = buffer.create(0)
local PRK_SCRATCH = buffer.create(64)
local BLOCK_SCRATCH = buffer.create(64)
local HKDF_INNER = buffer.create(200)
local HKDF_OUTER = buffer.create(200)
local INPUT_SCRATCH_SIZE = 1024
local INPUT_SCRATCH = buffer.create(INPUT_SCRATCH_SIZE)

local HKDF = {}

-- stylua: ignore
local function DeriveWithParts(Parts: StateParts, BlockBytes: number, HashLength: number, IKM: buffer, Salt: buffer, Info: buffer?, Length: number): buffer
	ComputeWithParts(Parts, BlockBytes, HashLength, IKM, Salt, PRK_SCRATCH)

	local OKM = buffer.create(Length)
	if Length == 0 then
		return OKM
	end

	LoadKeyStates(Parts, BlockBytes, HashLength, PRK_SCRATCH, HashLength, HKDF_INNER, HKDF_OUTER)

	local InfoLength = if Info then buffer.len(Info) else 0
	local Iterations = math.ceil(Length / HashLength)
	local MaxInputLength = if Iterations > 1 then HashLength + InfoLength + 1 else InfoLength + 1
	local Input = if MaxInputLength <= INPUT_SCRATCH_SIZE then INPUT_SCRATCH else buffer.create(MaxInputLength)

	if Info and InfoLength > 0 then
		buffer.copy(Input, 0, Info, 0, InfoLength)
	end
	buffer.writeu8(Input, InfoLength, 1)

	ComputeWithStates(Parts, BlockBytes, HashLength, Input, InfoLength + 1, HKDF_INNER, HKDF_OUTER, BLOCK_SCRATCH)
	buffer.copy(OKM, 0, BLOCK_SCRATCH, 0, math.min(HashLength, Length))

	if Iterations > 1 then
		if Info and InfoLength > 0 then
			buffer.copy(Input, HashLength, Info, 0, InfoLength)
		end
		local NextLength = HashLength + InfoLength + 1
		for Index = 2, Iterations do
			buffer.copy(Input, 0, BLOCK_SCRATCH, 0, HashLength)
			buffer.writeu8(Input, HashLength + InfoLength, Index)

			ComputeWithStates(Parts, BlockBytes, HashLength, Input, NextLength, HKDF_INNER, HKDF_OUTER, BLOCK_SCRATCH)

			local Offset = (Index - 1) * HashLength
			buffer.copy(OKM, Offset, BLOCK_SCRATCH, 0, math.min(HashLength, Length - Offset))
		end
	end

	return OKM
end

local function DeriveTwoPass(Spec: Spec, IKM: buffer, Salt: buffer, Info: buffer?, Length: number): buffer
	local Hash = Spec.Hash
	local BlockBytes = Spec.BlockBytes
	local HashLength = Spec.OutputBytes
	local PRK = ComputeTwoPass(Hash, BlockBytes, IKM, Salt)

	local OKM = buffer.create(Length)
	if Length == 0 then
		return OKM
	end

	local InfoLength = if Info then buffer.len(Info) else 0
	local First = buffer.create(InfoLength + 1)
	if Info and InfoLength > 0 then
		buffer.copy(First, 0, Info, 0, InfoLength)
	end
	buffer.writeu8(First, InfoLength, 1)

	local Iterations = math.ceil(Length / HashLength)
	if Iterations == 1 then
		local Block = ComputeTwoPass(Hash, BlockBytes, First, PRK)
		buffer.copy(OKM, 0, Block, 0, math.min(HashLength, Length))
		return OKM
	end

	local Mac = HMAC.NewFor(Spec)(PRK)
	local Block = Mac.Compute(First)
	buffer.copy(OKM, 0, Block, 0, math.min(HashLength, Length))

	local Input = buffer.create(HashLength + InfoLength + 1)
	if Info and InfoLength > 0 then
		buffer.copy(Input, HashLength, Info, 0, InfoLength)
	end

	for Index = 2, Iterations do
		buffer.copy(Input, 0, Block, 0, HashLength)
		buffer.writeu8(Input, HashLength + InfoLength, Index)

		Block = Mac.Compute(Input)

		local Offset = (Index - 1) * HashLength
		buffer.copy(OKM, Offset, Block, 0, math.min(HashLength, Length - Offset))
	end

	Mac.Clear()
	return OKM
end

function HKDF.For(Spec: Spec): Derive
	local BlockBytes = Spec.BlockBytes
	local HashLength = Spec.OutputBytes
	local Parts = Spec.State
	local MaxLength = 255 * HashLength
	local LongSalt = if HashLength > BlockBytes then buffer.create(HashLength) else EMPTY_SALT

	return function(IKM: buffer, Length: number, Info: buffer?, Salt: buffer?): buffer
		if typeof(IKM) ~= "buffer" then
			error(`IKM must be a buffer, got {typeof(IKM)}`, 2)
		end
		if type(Length) ~= "number" or Length < 0 or Length ~= math.floor(Length) then
			error(`Length must be a non-negative integer, got {Length}`, 2)
		end
		if Length > MaxLength then
			error(`HKDF output length {Length} exceeds maximum {MaxLength}`, 2)
		end
		if Info ~= nil and typeof(Info) ~= "buffer" then
			error(`Info must be a buffer or nil, got {typeof(Info)}`, 2)
		end
		if Salt ~= nil and typeof(Salt) ~= "buffer" then
			error(`Salt must be a buffer or nil, got {typeof(Salt)}`, 2)
		end

		local ActualSalt = if Salt and buffer.len(Salt) > 0 then Salt else LongSalt
		if Parts then
			return DeriveWithParts(Parts, BlockBytes, HashLength, IKM, ActualSalt, Info, Length)
		end
		return DeriveTwoPass(Spec, IKM, ActualSalt, Info, Length)
	end
end

local function ClearCaches(): ()
	buffer.fill(PRK_SCRATCH, 0, 0)
	buffer.fill(BLOCK_SCRATCH, 0, 0)
	buffer.fill(HKDF_INNER, 0, 0)
	buffer.fill(HKDF_OUTER, 0, 0)
	buffer.fill(INPUT_SCRATCH, 0, 0)
end

Caches.Register(ClearCaches)

return table.freeze(HKDF)
