--[=[
	Cryptography library: HMAC core shared by HMAC and HKDF

	Example usage:
		local Digest = HMACCore.Compute(Message, Key, SHA2.SHA256, 64)
--]=]

--!strict
--!optimize 2

local Caches = require("../Caches")
local SHA2: {[string]: unknown} = require("./SHA2") :: any

export type HashFunction = (Message: buffer, ...any) -> buffer
export type Prepared = (Message: buffer) -> buffer
export type Core = {
	Digest: (Message: buffer, InitialState: buffer, OutputBytes: number, PrefixBytes: number?, Output: buffer?, ExplicitLength: number?) -> buffer,
	Compress: (Blocks: buffer, Offset: number, Length: number, State: buffer) -> (),
	IV: buffer,
	StateBytes: number,
	BlockBytes: number,
	OutputBytes: number,
}

local INNER_PAD = 0x36363636
local OUTER_PAD = 0x5c5c5c5c

local CORES: {[HashFunction]: Core | boolean} = setmetatable({}, {__mode = "k"}) :: any

local LAST_HASH_FN: HashFunction? = nil
local LAST_CORE: Core? = nil

local KEY_BLOCK = buffer.create(128)
local INNER_SCRATCH = buffer.create(64)
local OUTER_SCRATCH = buffer.create(64)
local INNER_DIGEST_SCRATCH = buffer.create(64)

local function BlockSizeError(Expected: number, Got: number): string
	return `BlockSizeBytes must be {Expected} for this hash function, got {Got}`
end

type SHA2Name = "SHA224" | "SHA256" | "SHA384" | "SHA512"

local SHA2_NAMES: { SHA2Name } = { "SHA256", "SHA224", "SHA512", "SHA384" }

local function SHA2NameOf(HashFunction: HashFunction): SHA2Name?
	for _, Name in SHA2_NAMES do
		if rawget(SHA2, Name) == HashFunction then
			return Name
		end
	end

	if HashFunction == require("./SHA2/SHA256").SHA256 then
		return "SHA256"
	end
	if HashFunction == require("./SHA2/SHA224") then
		return "SHA224"
	end
	if HashFunction == require("./SHA2/SHA512").SHA512 then
		return "SHA512"
	end
	if HashFunction == require("./SHA2/SHA384") then
		return "SHA384"
	end
	return nil
end

local function ResolveCore(HashFunction: HashFunction): Core?
	local Name = SHA2NameOf(HashFunction)

	if Name == "SHA256" or Name == "SHA224" then
		local SHA256Core = require("./SHA2/SHA256")
		local Is256 = Name == "SHA256"
		return {
			Digest = SHA256Core.Digest_Internal,
			Compress = SHA256Core.Compress_Internal,
			IV = if Is256 then SHA256Core.IV_256 else SHA256Core.IV_224,
			StateBytes = 32,
			BlockBytes = 64,
			OutputBytes = if Is256 then 32 else 28,
		}
	end

	if Name == "SHA512" or Name == "SHA384" then
		local SHA512Core = require("./SHA2/SHA512")
		local Is512 = Name == "SHA512"
		return {
			Digest = SHA512Core.Digest_Internal,
			Compress = SHA512Core.Compress_Internal,
			IV = if Is512 then SHA512Core.IV_512 else SHA512Core.IV_384,
			StateBytes = 64,
			BlockBytes = 128,
			OutputBytes = if Is512 then 64 else 48,
		}
	end

	return nil
end

@native
local function WritePaddedKey(Target: buffer, Key: buffer, KeyLength: number, BlockSizeBytes: number, Pad: number)
	if KeyLength > 0 then
		buffer.copy(Target, 0, Key, 0, KeyLength)
	end

	local WordBytes = BlockSizeBytes - BlockSizeBytes % 4
	for Offset = 0, WordBytes - 4, 4 do
		buffer.writeu32(Target, Offset, bit32.bxor(buffer.readu32(Target, Offset), Pad))
	end

	local BytePad = bit32.band(Pad, 0xff)
	for Offset = WordBytes, BlockSizeBytes - 1 do
		buffer.writeu8(Target, Offset, bit32.bxor(buffer.readu8(Target, Offset), BytePad))
	end
end

@native
local function KeyState(Core: Core, BlockKey: buffer, KeyLength: number, Pad: number, State: buffer): buffer
	local Block = KEY_BLOCK
	buffer.fill(Block, 0, 0, Core.BlockBytes)
	WritePaddedKey(Block, BlockKey, KeyLength, Core.BlockBytes, Pad)

	buffer.copy(State, 0, Core.IV, 0, Core.StateBytes)
	Core.Compress(Block, 0, Core.BlockBytes, State)
	return State
end

local function Resolve(HashFunction: HashFunction): Core?
	if HashFunction == LAST_HASH_FN then
		return LAST_CORE
	end

	local Cached = CORES[HashFunction]
	local Core: Core?
	if Cached == nil then
		Core = ResolveCore(HashFunction)
		CORES[HashFunction] = if Core then Core else false
	elseif Cached ~= false then
		Core = Cached :: Core
	end

	if Core then
		LAST_HASH_FN = HashFunction
		LAST_CORE = Core
	end

	return Core
end

local function BlockKeyOf(Key: buffer, HashFunction: HashFunction, BlockSizeBytes: number): (buffer, number)
	local KeyLength: number = buffer.len(Key)
	if KeyLength <= BlockSizeBytes then
		return Key, KeyLength
	end

	local Digest: buffer = HashFunction(Key)
	return Digest, buffer.len(Digest)
end

local function Prepare(Key: buffer, HashFunction: HashFunction, BlockSizeBytes: number): Prepared
	local Core = Resolve(HashFunction)
	if Core and Core.BlockBytes ~= BlockSizeBytes then
		error(BlockSizeError(Core.BlockBytes, BlockSizeBytes), 3)
	end

	local BlockKey, KeyLength = BlockKeyOf(Key, HashFunction, BlockSizeBytes)

	if Core then
		local InnerState = KeyState(Core, BlockKey, KeyLength, INNER_PAD, buffer.create(Core.StateBytes))
		local OuterState = KeyState(Core, BlockKey, KeyLength, OUTER_PAD, buffer.create(Core.StateBytes))
		local Digest, OutputBytes = Core.Digest, Core.OutputBytes

		return @native function(Message: buffer): buffer
			Digest(Message, InnerState, OutputBytes, BlockSizeBytes, INNER_DIGEST_SCRATCH)
			return Digest(INNER_DIGEST_SCRATCH, OuterState, OutputBytes, BlockSizeBytes, nil, OutputBytes)
		end
	end

	local InnerPad = buffer.create(BlockSizeBytes)
	WritePaddedKey(InnerPad, BlockKey, KeyLength, BlockSizeBytes, INNER_PAD)
	local OuterPad = buffer.create(BlockSizeBytes)
	WritePaddedKey(OuterPad, BlockKey, KeyLength, BlockSizeBytes, OUTER_PAD)

	return @native function(Message: buffer): buffer
		local MessageLength: number = buffer.len(Message)
		local Inner = buffer.create(BlockSizeBytes + MessageLength)
		buffer.copy(Inner, 0, InnerPad, 0, BlockSizeBytes)
		if MessageLength > 0 then
			buffer.copy(Inner, BlockSizeBytes, Message, 0, MessageLength)
		end

		local InnerDigest: buffer = HashFunction(Inner)
		local InnerLength: number = buffer.len(InnerDigest)
		local Outer = buffer.create(BlockSizeBytes + InnerLength)
		buffer.copy(Outer, 0, OuterPad, 0, BlockSizeBytes)
		buffer.copy(Outer, BlockSizeBytes, InnerDigest, 0, InnerLength)

		return (HashFunction(Outer))
	end
end

@native
local function ComputeCore(Core: Core, Message: buffer, Key: buffer, BlockSizeBytes: number, Output: buffer?, MessageLength: number?): buffer
	local KeyLength: number = buffer.len(Key)
	local BlockKey = Key
	if KeyLength > BlockSizeBytes then
		BlockKey = Core.Digest(Key, Core.IV, Core.OutputBytes, nil, INNER_DIGEST_SCRATCH)
		KeyLength = Core.OutputBytes
	end
	local Digest, OutputBytes = Core.Digest, Core.OutputBytes
	KeyState(Core, BlockKey, KeyLength, INNER_PAD, INNER_SCRATCH)
	KeyState(Core, BlockKey, KeyLength, OUTER_PAD, OUTER_SCRATCH)
	Digest(Message, INNER_SCRATCH, OutputBytes, BlockSizeBytes, INNER_DIGEST_SCRATCH, MessageLength)
	return Digest(INNER_DIGEST_SCRATCH, OUTER_SCRATCH, OutputBytes, BlockSizeBytes, Output, OutputBytes)
end

@native
local function Compute(Message: buffer, Key: buffer, HashFunction: HashFunction, BlockSizeBytes: number): buffer
	local Core = Resolve(HashFunction)
	if Core then
		if Core.BlockBytes ~= BlockSizeBytes then
			error(BlockSizeError(Core.BlockBytes, BlockSizeBytes), 3)
		end
		return (ComputeCore(Core, Message, Key, BlockSizeBytes))
	end

	local BlockKey, KeyLength = BlockKeyOf(Key, HashFunction, BlockSizeBytes)
	local MessageLength: number = buffer.len(Message)
	local Inner = buffer.create(BlockSizeBytes + MessageLength)
	WritePaddedKey(Inner, BlockKey, KeyLength, BlockSizeBytes, INNER_PAD)
	if MessageLength > 0 then
		buffer.copy(Inner, BlockSizeBytes, Message, 0, MessageLength)
	end

	local InnerDigest: buffer = HashFunction(Inner)
	local InnerLength: number = buffer.len(InnerDigest)
	local Outer = buffer.create(BlockSizeBytes + InnerLength)
	WritePaddedKey(Outer, BlockKey, KeyLength, BlockSizeBytes, OUTER_PAD)
	buffer.copy(Outer, BlockSizeBytes, InnerDigest, 0, InnerLength)

	return (HashFunction(Outer))
end

local function ResolveFastCore(HashFunction: HashFunction, BlockSizeBytes: number): Core?
	local Core = Resolve(HashFunction)
	if not Core then
		return nil
	end
	if Core.BlockBytes ~= BlockSizeBytes then
		error(BlockSizeError(Core.BlockBytes, BlockSizeBytes), 3)
	end
	return Core
end

@native
local function LoadKeyStates(Core: Core, Key: buffer, KeyLength: number, InnerState: buffer, OuterState: buffer): ()
	local BlockKey = Key
	local Len = KeyLength
	if Len > Core.BlockBytes then
		BlockKey = Core.Digest(Key, Core.IV, Core.OutputBytes, nil, INNER_DIGEST_SCRATCH, Len)
		Len = Core.OutputBytes
	end
	KeyState(Core, BlockKey, Len, INNER_PAD, InnerState)
	KeyState(Core, BlockKey, Len, OUTER_PAD, OuterState)
end

@native
local function ComputeWithStates(Core: Core, Message: buffer, MessageLength: number, InnerState: buffer, OuterState: buffer, Output: buffer): ()
	local Digest = Core.Digest
	local OutputBytes = Core.OutputBytes
	local BlockBytes = Core.BlockBytes
	Digest(Message, InnerState, OutputBytes, BlockBytes, INNER_DIGEST_SCRATCH, MessageLength)
	Digest(INNER_DIGEST_SCRATCH, OuterState, OutputBytes, BlockBytes, Output, OutputBytes)
end

local function ClearCaches(): ()
	buffer.fill(KEY_BLOCK, 0, 0)
	buffer.fill(INNER_SCRATCH, 0, 0)
	buffer.fill(OUTER_SCRATCH, 0, 0)
	buffer.fill(INNER_DIGEST_SCRATCH, 0, 0)
end

Caches.Register(ClearCaches)

return {
	Compute = Compute,
	Prepare = Prepare,
	ResolveFastCore = ResolveFastCore,
	ComputeCore = ComputeCore,
	LoadKeyStates = LoadKeyStates,
	ComputeWithStates = ComputeWithStates,
}
