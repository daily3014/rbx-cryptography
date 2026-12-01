--[=[
	Cryptography library: HKDF (HMAC-based Key Derivation Function)

	RFC 5869 extract-then-expand key derivation built on HMAC.

	Return type: buffer
	Example usage:
		local IKM = buffer.fromstring("input key material")
		local OKM = HKDF(IKM, Salt, Info, 32, SHA2.SHA256, 64, 32)
--]=]

--!strict
--!optimize 2

local Caches = require("../Caches")
local HMACCore = require("./HMACCore")
local Compute = HMACCore.Compute
local Prepare = HMACCore.Prepare
local ResolveFastCore = HMACCore.ResolveFastCore
local ComputeCore = HMACCore.ComputeCore
local LoadKeyStates = HMACCore.LoadKeyStates
local ComputeWithStates = HMACCore.ComputeWithStates

type HashFunction = HMACCore.HashFunction

local ZERO_SALTS: {[number]: buffer} = {}
local PRK_SCRATCH = buffer.create(64)
local BLOCK_SCRATCH = buffer.create(64)
local HKDF_INNER = buffer.create(64)
local HKDF_OUTER = buffer.create(64)
local INPUT_SCRATCH_SIZE = 1024
local INPUT_SCRATCH = buffer.create(INPUT_SCRATCH_SIZE)

local function GetZeroSalt(HashLength: number): buffer
	local Zero = ZERO_SALTS[HashLength]
	if not Zero then
		Zero = buffer.create(HashLength)
		ZERO_SALTS[HashLength] = Zero
	end
	return Zero
end

local function HKDF(IKM: buffer, Salt: buffer?, Info: buffer?, Length: number, HashFunction: HashFunction, BlockSize: number, HashLength: number): buffer
	if typeof(IKM) ~= "buffer" then error(`IKM must be a buffer, got {typeof(IKM)}`, 2) end
	if Salt ~= nil and typeof(Salt) ~= "buffer" then error(`Salt must be a buffer or nil, got {typeof(Salt)}`, 2) end
	if Info ~= nil and typeof(Info) ~= "buffer" then error(`Info must be a buffer or nil, got {typeof(Info)}`, 2) end
	if type(Length) ~= "number" then error(`Length must be a number, got {typeof(Length)}`, 2) end
	if type(HashFunction) ~= "function" then error(`HashFunction must be a function, got {typeof(HashFunction)}`, 2) end
	if type(BlockSize) ~= "number" or BlockSize < 1 or BlockSize ~= math.floor(BlockSize) or BlockSize == math.huge then error(`BlockSize must be a positive integer, got {BlockSize}`, 2) end
	if Length < 0 or Length ~= math.floor(Length) then error(`Length must be a non-negative integer, got {Length}`, 2) end
	if type(HashLength) ~= "number" or HashLength < 1 or HashLength ~= math.floor(HashLength) or HashLength == math.huge then error(`HashLength must be a positive integer, got {HashLength}`, 2) end

	local ActualSalt = if Salt and buffer.len(Salt) > 0 then Salt else GetZeroSalt(HashLength)
	local InfoLength = if Info then buffer.len(Info) else 0

	local Iterations = math.ceil(Length / HashLength)
	if Iterations > 255 then
		error(`HKDF output length {Length} exceeds maximum {255 * HashLength}`, 2)
	end

	local Core = ResolveFastCore(HashFunction, BlockSize)
	if Core then
		if Core.OutputBytes ~= HashLength then
			error(`HashLength must match the digest size of {Core.OutputBytes} bytes, got {HashLength}`, 2)
		end

		ComputeCore(Core, IKM, ActualSalt, BlockSize, PRK_SCRATCH)

		local OKM = buffer.create(Length)
		if Length == 0 then
			return OKM
		end

		LoadKeyStates(Core, PRK_SCRATCH, HashLength, HKDF_INNER, HKDF_OUTER)

		local MaxInputLen = if Iterations > 1 then HashLength + InfoLength + 1 else InfoLength + 1
		local Input = if MaxInputLen <= INPUT_SCRATCH_SIZE then INPUT_SCRATCH else buffer.create(MaxInputLen)

		if Info and InfoLength > 0 then
			buffer.copy(Input, 0, Info, 0, InfoLength)
		end
		buffer.writeu8(Input, InfoLength, 1)

		ComputeWithStates(Core, Input, InfoLength + 1, HKDF_INNER, HKDF_OUTER, BLOCK_SCRATCH)
		buffer.copy(OKM, 0, BLOCK_SCRATCH, 0, math.min(HashLength, Length))

		if Iterations > 1 then
			if Info and InfoLength > 0 then
				buffer.copy(Input, HashLength, Info, 0, InfoLength)
			end
			local NextLen = HashLength + InfoLength + 1
			for Index = 2, Iterations do
				buffer.copy(Input, 0, BLOCK_SCRATCH, 0, HashLength)
				buffer.writeu8(Input, HashLength + InfoLength, Index)

				ComputeWithStates(Core, Input, NextLen, HKDF_INNER, HKDF_OUTER, BLOCK_SCRATCH)

				local Offset = (Index - 1) * HashLength
				buffer.copy(OKM, Offset, BLOCK_SCRATCH, 0, math.min(HashLength, Length - Offset))
			end
		end

		return OKM
	end

	local PRK = Compute(IKM, ActualSalt, HashFunction, BlockSize)
	if buffer.len(PRK) ~= HashLength then
		error(`HashLength must match the digest size of {buffer.len(PRK)} bytes, got {HashLength}`, 2)
	end

	local OKM = buffer.create(Length)
	if Length == 0 then
		return OKM
	end

	local First = buffer.create(InfoLength + 1)
	if Info and InfoLength > 0 then
		buffer.copy(First, 0, Info, 0, InfoLength)
	end
	buffer.writeu8(First, InfoLength, 1)

	if Iterations == 1 then
		local Block = Compute(First, PRK, HashFunction, BlockSize)
		buffer.copy(OKM, 0, Block, 0, math.min(HashLength, Length))
		return OKM
	end

	local Hmac = Prepare(PRK, HashFunction, BlockSize)
	local Block = Hmac(First)
	buffer.copy(OKM, 0, Block, 0, math.min(HashLength, Length))

	local Input = buffer.create(HashLength + InfoLength + 1)
	if Info and InfoLength > 0 then
		buffer.copy(Input, HashLength, Info, 0, InfoLength)
	end

	for Index = 2, Iterations do
		buffer.copy(Input, 0, Block, 0, HashLength)
		buffer.writeu8(Input, HashLength + InfoLength, Index)

		Block = Hmac(Input)

		local Offset = (Index - 1) * HashLength
		buffer.copy(OKM, Offset, Block, 0, math.min(HashLength, Length - Offset))
	end

	return OKM
end

local function ClearCaches(): ()
	buffer.fill(PRK_SCRATCH, 0, 0)
	buffer.fill(BLOCK_SCRATCH, 0, 0)
	buffer.fill(HKDF_INNER, 0, 0)
	buffer.fill(HKDF_OUTER, 0, 0)
	buffer.fill(INPUT_SCRATCH, 0, 0)
end

Caches.Register(ClearCaches)

return HKDF
