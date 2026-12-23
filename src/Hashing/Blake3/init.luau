--!strict
--!optimize 2

--[=[
	Cryptography library: Blake3

	Sizes:
		KeySize:           32 bytes
		DefaultDigestSize: 32 bytes
		BlockSize:         64 bytes

	Example usage:
		local Hash = Blake3.Digest(Message)
		local Keyed = Blake3.NewKeyed(Key)
		local Mac = Keyed.Digest(Message, 32)
		Keyed.Clear()
		local Deriver = Blake3.NewDeriver(Context)
		local Derived = Deriver.Derive(Material, 32)
		Deriver.Clear()
--]=]

local EncodingService = if game then game:GetService("EncodingService") else nil
local Lazy = require("../Lazy")

local BLAKE3_KEY_SIZE = 32
local BLAKE3_DEFAULT_DIGEST_SIZE = 32
local BLAKE3_BLOCK_SIZE = 64
local BLAKE3_MIN_OUTPUT_BYTES = 1
local BLAKE3_MAX_OUTPUT_BYTES = 2 ^ 32 - 1
local ENGINE_MIN_INPUT_BYTES = 512

export type KeyedHash = {
	read Digest: (Message: buffer, Length: number?) -> buffer,
	read Clear: () -> (),
}

export type KeyDeriver = {
	read Derive: (Material: buffer, Length: number?) -> buffer,
	read Clear: () -> (),
}

local Blake3 = {}

local Dependencies = Lazy.Private(Blake3, {
	Core = function()
		return require("@self/Internal")
	end,
})

@native
local function Digest(Message: buffer, Length: number?): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end
	-- stylua: ignore
	if Length ~= nil and (type(Length) ~= "number" or Length ~= math.floor(Length) or Length < BLAKE3_MIN_OUTPUT_BYTES or Length > BLAKE3_MAX_OUTPUT_BYTES) then
		error(`Length must be a whole number from {BLAKE3_MIN_OUTPUT_BYTES} to {BLAKE3_MAX_OUTPUT_BYTES}, got {Length}`, 2)
	end

	if EncodingService and (Length == nil or Length == 32) and buffer.len(Message) >= ENGINE_MIN_INPUT_BYTES then
		return EncodingService:ComputeBufferHash(Message, Enum.HashAlgorithm.Blake3)
	end

	local Loaded = Dependencies.Core
	return Loaded.ProcessMessage(Loaded.INITIAL_VECTORS, 0, Message, Length or BLAKE3_DEFAULT_DIGEST_SIZE)
end

local function NewKeyed(Key: buffer): KeyedHash
	if typeof(Key) ~= "buffer" then
		error(`Key must be a buffer, got {typeof(Key)}`, 2)
	end
	if buffer.len(Key) ~= BLAKE3_KEY_SIZE then
		error(`Key must be exactly {BLAKE3_KEY_SIZE} bytes long, got {buffer.len(Key)} bytes`, 2)
	end

	local Loaded = Dependencies.Core
	local ProcessMessage = Loaded.ProcessMessage
	local HashFlag = Loaded.HASH_FLAG
	local KeyCopy = buffer.create(BLAKE3_KEY_SIZE)
	buffer.copy(KeyCopy, 0, Key, 0, BLAKE3_KEY_SIZE)
	local Cleared = false

	return table.freeze({
		Digest = @native function(Message: buffer, Length: number?): buffer
			if Cleared then
				error("Blake3 keyed hash has been cleared", 2)
			end
			if typeof(Message) ~= "buffer" then
				error(`Message must be a buffer, got {typeof(Message)}`, 2)
			end
			-- stylua: ignore
			if Length ~= nil and (type(Length) ~= "number" or Length ~= math.floor(Length) or Length < BLAKE3_MIN_OUTPUT_BYTES or Length > BLAKE3_MAX_OUTPUT_BYTES) then
				error(`Length must be a whole number from {BLAKE3_MIN_OUTPUT_BYTES} to {BLAKE3_MAX_OUTPUT_BYTES}, got {Length}`, 2)
			end

			return ProcessMessage(KeyCopy, HashFlag, Message, Length or BLAKE3_DEFAULT_DIGEST_SIZE)
		end,

		Clear = function(): ()
			buffer.fill(KeyCopy, 0, 0)
			Cleared = true
		end,
	})
end

local function NewDeriver(Context: buffer): KeyDeriver
	if typeof(Context) ~= "buffer" then
		error(`Context must be a buffer, got {typeof(Context)}`, 2)
	end

	local Loaded = Dependencies.Core
	local ProcessMessage = Loaded.ProcessMessage
	local DeriveMaterialFlag = Loaded.DERIVE_MATERIAL_FLAG
	local ContextHash = ProcessMessage(Loaded.INITIAL_VECTORS, Loaded.DERIVE_CONTEXT_FLAG, Context, 32)
	local Cleared = false

	return table.freeze({
		Derive = @native function(Material: buffer, Length: number?): buffer
			if Cleared then
				error("Blake3 key deriver has been cleared", 2)
			end
			if typeof(Material) ~= "buffer" then
				error(`Material must be a buffer, got {typeof(Material)}`, 2)
			end
			-- stylua: ignore
			if Length ~= nil and (type(Length) ~= "number" or Length ~= math.floor(Length) or Length < BLAKE3_MIN_OUTPUT_BYTES or Length > BLAKE3_MAX_OUTPUT_BYTES) then
				error(`Length must be a whole number from {BLAKE3_MIN_OUTPUT_BYTES} to {BLAKE3_MAX_OUTPUT_BYTES}, got {Length}`, 2)
			end

			return ProcessMessage(ContextHash, DeriveMaterialFlag, Material, Length or BLAKE3_DEFAULT_DIGEST_SIZE)
		end,

		Clear = function(): ()
			buffer.fill(ContextHash, 0, 0)
			Cleared = true
		end,
	})
end

Blake3.KeySize = BLAKE3_KEY_SIZE
Blake3.DefaultDigestSize = BLAKE3_DEFAULT_DIGEST_SIZE
Blake3.BlockSize = BLAKE3_BLOCK_SIZE
Blake3.Digest = Digest
Blake3.NewKeyed = NewKeyed
Blake3.NewDeriver = NewDeriver

return table.freeze(Blake3)
