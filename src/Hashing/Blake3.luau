--[=[
	Cryptography library: Blake3

	Sizes:
		Key: 32 bytes
		Output: variable

	Return type: buffer, hex characters when AsHex is true
	Example usage:
		local Message = buffer.fromstring("Hello World")
		local Key = CSPRNG.RandomBytes(32)

		--------Standard Hash--------
		local Hash = Blake3.Digest(Message, 32, true)

		--------Keyed Hash--------
		local KeyedHash = Blake3.DigestKeyed(Message, Key, 32, true)

		--------Key Derivation--------
		local Context = buffer.fromstring("my context")
		local KeyDeriver = Blake3.DeriveKey(Context)
		local DerivedKey = KeyDeriver(Message, 32)
--]=]

--!strict
--!optimize 2

local EncodingService = if game then game:GetService("EncodingService") else nil
local Conversions = require("../Utilities/Conversions")
local Lazy = require("../Lazy")
local ToHexBuffer = Conversions.ToHexBuffer

local Blake3 = {}

local BLAKE3_KEY_SIZE = 32
local BLAKE3_MIN_OUTPUT_BYTES = 1
local BLAKE3_MAX_OUTPUT_BYTES = 2 ^ 32 - 1
local ENGINE_MIN_INPUT_BYTES = 512

local Dependencies = Lazy.Private(Blake3, {
	Core = function()
		return require("./Blake3Core")
	end,
})

@native
function Blake3.Digest(Message: buffer, Length: number?, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end
	if
		Length ~= nil
		and (
			type(Length) ~= "number"
			or Length ~= math.floor(Length)
			or Length < BLAKE3_MIN_OUTPUT_BYTES
			or Length > BLAKE3_MAX_OUTPUT_BYTES
		)
	then
		error(
			`Length must be a whole number from {BLAKE3_MIN_OUTPUT_BYTES} to {BLAKE3_MAX_OUTPUT_BYTES}, got {Length}`,
			2
		)
	end

	if EncodingService and (Length == nil or Length == 32) and buffer.len(Message) >= ENGINE_MIN_INPUT_BYTES then
		local Result = EncodingService:ComputeBufferHash(Message, Enum.HashAlgorithm.Blake3)
		if AsHex then
			return ToHexBuffer(Result)
		end
		return Result
	end

	local Loaded = Dependencies.Core
	local Result = Loaded.ProcessMessage(Loaded.INITIAL_VECTORS, 0, Message, Length or 32)

	if AsHex then
		return ToHexBuffer(Result)
	end
	return Result
end

@native
function Blake3.DigestKeyed(Message: buffer, Key: buffer, Length: number?, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end
	if typeof(Key) ~= "buffer" then
		error(`Key must be a buffer, got {typeof(Key)}`, 2)
	end
	if buffer.len(Key) ~= BLAKE3_KEY_SIZE then
		error(`Key must be exactly {BLAKE3_KEY_SIZE} bytes long, got {buffer.len(Key)} bytes`, 2)
	end
	if
		Length ~= nil
		and (
			type(Length) ~= "number"
			or Length ~= math.floor(Length)
			or Length < BLAKE3_MIN_OUTPUT_BYTES
			or Length > BLAKE3_MAX_OUTPUT_BYTES
		)
	then
		error(
			`Length must be a whole number from {BLAKE3_MIN_OUTPUT_BYTES} to {BLAKE3_MAX_OUTPUT_BYTES}, got {Length}`,
			2
		)
	end

	local Loaded = Dependencies.Core
	local Result = Loaded.ProcessMessage(Key, Loaded.HASH_FLAG, Message, Length or 32)

	if AsHex then
		return ToHexBuffer(Result)
	end
	return Result
end

function Blake3.DeriveKey(Context: buffer): (Material: buffer, Length: number?, AsHex: boolean?) -> buffer
	if typeof(Context) ~= "buffer" then
		error(`Context must be a buffer, got {typeof(Context)}`, 2)
	end

	local Loaded = Dependencies.Core
	local ProcessMessage = Loaded.ProcessMessage
	local DeriveMaterialFlag = Loaded.DERIVE_MATERIAL_FLAG
	local ContextHash = ProcessMessage(Loaded.INITIAL_VECTORS, Loaded.DERIVE_CONTEXT_FLAG, Context, 32)

	return @native function(Material: buffer, Length: number?, AsHex: boolean?): buffer
		if typeof(Material) ~= "buffer" then
			error(`Material must be a buffer, got {typeof(Material)}`, 2)
		end
		if
			Length ~= nil
			and (
				type(Length) ~= "number"
				or Length ~= math.floor(Length)
				or Length < BLAKE3_MIN_OUTPUT_BYTES
				or Length > BLAKE3_MAX_OUTPUT_BYTES
			)
		then
			error(
				`Length must be a whole number from {BLAKE3_MIN_OUTPUT_BYTES} to {BLAKE3_MAX_OUTPUT_BYTES}, got {Length}`,
				2
			)
		end

		local Result = ProcessMessage(ContextHash, DeriveMaterialFlag, Material, Length or 32)

		if AsHex then
			return ToHexBuffer(Result)
		end
		return Result
	end
end

return table.freeze(Blake3)
