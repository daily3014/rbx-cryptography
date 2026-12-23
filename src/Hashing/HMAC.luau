--!strict
--!optimize 2

--[=[
	Cryptography library: HMAC

	Precomputes InnerState and OuterState once in NewFor(Spec)(Key), skipping
	two full block compressions per Compute call and exposing an opaque frozen
	handle with Compute and Clear.

	Return type: frozen HMAC builder table
	Example usage:
		local Mac = SHA2.SHA256.NewHMAC(Key)
		local Tag = Mac.Compute(Message)
		Mac.Clear()
--]=]

local Caches = require("../Caches")

export type HashFunction = (Message: buffer, ...any) -> buffer

export type StateParts = {
	read Digest: (
		Message: buffer,
		InitialState: buffer,
		OutputBytes: number,
		PrefixBytes: number?,
		Output: buffer?,
		ExplicitLength: number?
	) -> buffer,
	read Compress: (Blocks: buffer, Offset: number, Length: number, State: buffer) -> (),
	read IV: buffer,
	read StateBytes: number,
}

export type Spec = {
	read Hash: HashFunction,
	read BlockBytes: number,
	read OutputBytes: number,
	read State: StateParts?,
}

export type KeyedMac = {
	read Compute: (Message: buffer, Output: buffer?) -> buffer,
	read Clear: () -> (),
}

local INNER_PAD = 0x36363636
local OUTER_PAD = 0x5c5c5c5c

local KEY_BLOCK = buffer.create(144)
local INNER_SCRATCH = buffer.create(200)
local OUTER_SCRATCH = buffer.create(200)
local INNER_DIGEST_SCRATCH = buffer.create(64)

local HMAC = {}

@native
local function WritePaddedKey(Target: buffer, Key: buffer, KeyLength: number, BlockBytes: number, Pad: number)
	local BytePad = bit32.band(Pad, 0xff)
	buffer.fill(Target, 0, BytePad, BlockBytes)

	if KeyLength >= 16 then
		for Offset = 0, KeyLength - 16, 16 do
			buffer.writeu32(Target, Offset, bit32.bxor(buffer.readu32(Key, Offset), Pad))
			buffer.writeu32(Target, Offset + 4, bit32.bxor(buffer.readu32(Key, Offset + 4), Pad))
			buffer.writeu32(Target, Offset + 8, bit32.bxor(buffer.readu32(Key, Offset + 8), Pad))
			buffer.writeu32(Target, Offset + 12, bit32.bxor(buffer.readu32(Key, Offset + 12), Pad))
		end

		local Last = KeyLength - 16
		buffer.writeu32(Target, Last, bit32.bxor(buffer.readu32(Key, Last), Pad))
		buffer.writeu32(Target, Last + 4, bit32.bxor(buffer.readu32(Key, Last + 4), Pad))
		buffer.writeu32(Target, Last + 8, bit32.bxor(buffer.readu32(Key, Last + 8), Pad))
		buffer.writeu32(Target, Last + 12, bit32.bxor(buffer.readu32(Key, Last + 12), Pad))
	else
		for Offset = 0, KeyLength - 1 do
			buffer.writeu8(Target, Offset, bit32.bxor(buffer.readu8(Key, Offset), BytePad))
		end
	end
end

-- stylua: ignore
@native
local function LoadKeyStates(Parts: StateParts, BlockBytes: number, OutputBytes: number, Key: buffer, KeyLength: number, InnerState: buffer, OuterState: buffer): ()
	local InitialState = Parts.IV
	local BlockKey = Key
	local BlockKeyLength = KeyLength
	if BlockKeyLength > BlockBytes then
		BlockKey = Parts.Digest(Key, InitialState, OutputBytes, nil, INNER_DIGEST_SCRATCH, KeyLength)
		BlockKeyLength = OutputBytes
	end

	local Block = KEY_BLOCK
	local Compress = Parts.Compress
	local StateBytes = Parts.StateBytes
	WritePaddedKey(Block, BlockKey, BlockKeyLength, BlockBytes, INNER_PAD)
	buffer.copy(InnerState, 0, InitialState, 0, StateBytes)
	Compress(Block, 0, BlockBytes, InnerState)

	WritePaddedKey(Block, BlockKey, BlockKeyLength, BlockBytes, OUTER_PAD)
	buffer.copy(OuterState, 0, InitialState, 0, StateBytes)
	Compress(Block, 0, BlockBytes, OuterState)
end

-- stylua: ignore
@native
local function ComputeWithStates(Parts: StateParts, BlockBytes: number, OutputBytes: number, Message: buffer, MessageLength: number, InnerState: buffer, OuterState: buffer, Output: buffer?): buffer
	local Digest = Parts.Digest
	Digest(Message, InnerState, OutputBytes, BlockBytes, INNER_DIGEST_SCRATCH, MessageLength)
	return Digest(INNER_DIGEST_SCRATCH, OuterState, OutputBytes, BlockBytes, Output, OutputBytes)
end

-- stylua: ignore
@native
local function ComputeWithParts(Parts: StateParts, BlockBytes: number, OutputBytes: number, Message: buffer, Key: buffer, Output: buffer?): buffer
	LoadKeyStates(Parts, BlockBytes, OutputBytes, Key, buffer.len(Key), INNER_SCRATCH, OUTER_SCRATCH)
	-- stylua: ignore
	return ComputeWithStates(Parts, BlockBytes, OutputBytes, Message, buffer.len(Message), INNER_SCRATCH, OUTER_SCRATCH, Output)
end

local function BlockKeyOf(Hash: HashFunction, BlockBytes: number, Key: buffer): (buffer, number)
	local KeyLength = buffer.len(Key)
	if KeyLength <= BlockBytes then
		return Key, KeyLength
	end

	local Digest = Hash(Key)
	return Digest, buffer.len(Digest)
end

@native
local function ComputeTwoPass(Hash: HashFunction, BlockBytes: number, Message: buffer, Key: buffer): buffer
	local BlockKey, KeyLength = BlockKeyOf(Hash, BlockBytes, Key)
	local MessageLength = buffer.len(Message)
	local Inner = buffer.create(BlockBytes + MessageLength)
	WritePaddedKey(Inner, BlockKey, KeyLength, BlockBytes, INNER_PAD)
	if MessageLength > 0 then
		buffer.copy(Inner, BlockBytes, Message, 0, MessageLength)
	end

	local InnerDigest = Hash(Inner)
	local InnerLength = buffer.len(InnerDigest)
	local Outer = buffer.create(BlockBytes + InnerLength)
	WritePaddedKey(Outer, BlockKey, KeyLength, BlockBytes, OUTER_PAD)
	buffer.copy(Outer, BlockBytes, InnerDigest, 0, InnerLength)

	return (Hash(Outer))
end

function HMAC.NewFor(Spec: Spec): (Key: buffer) -> KeyedMac
	local BlockBytes = Spec.BlockBytes
	local OutputBytes = Spec.OutputBytes
	local Parts = Spec.State

	if Parts then
		local Digest = Parts.Digest
		local StateBytes = Parts.StateBytes
		return function(Key: buffer): KeyedMac
			if typeof(Key) ~= "buffer" then
				error(`Key must be a buffer, got {typeof(Key)}`, 2)
			end

			local InnerState = buffer.create(StateBytes)
			local OuterState = buffer.create(StateBytes)
			LoadKeyStates(Parts, BlockBytes, OutputBytes, Key, buffer.len(Key), InnerState, OuterState)
			local Cleared = false

			return table.freeze({
				Compute = @native function(Message: buffer, Output: buffer?): buffer
					if Cleared then
						error("HMAC handle has been cleared", 2)
					end
					if typeof(Message) ~= "buffer" then
						error(`Message must be a buffer, got {typeof(Message)}`, 2)
					end
					if Output ~= nil then
						if typeof(Output) ~= "buffer" then
							error(`Output must be a buffer or nil, got {typeof(Output)}`, 2)
						end
						if buffer.len(Output) ~= OutputBytes then
							error(`Output must be exactly {OutputBytes} bytes long, got {buffer.len(Output)} bytes`, 2)
						end
					end

					Digest(Message, InnerState, OutputBytes, BlockBytes, INNER_DIGEST_SCRATCH)
					return Digest(INNER_DIGEST_SCRATCH, OuterState, OutputBytes, BlockBytes, Output, OutputBytes)
				end,

				Clear = function(): ()
					buffer.fill(InnerState, 0, 0)
					buffer.fill(OuterState, 0, 0)
					Cleared = true
				end,
			})
		end
	end

	local Hash = Spec.Hash
	return function(Key: buffer): KeyedMac
		if typeof(Key) ~= "buffer" then
			error(`Key must be a buffer, got {typeof(Key)}`, 2)
		end

		local BlockKey, KeyLength = BlockKeyOf(Hash, BlockBytes, Key)
		local InnerPad = buffer.create(BlockBytes)
		WritePaddedKey(InnerPad, BlockKey, KeyLength, BlockBytes, INNER_PAD)
		local OuterPad = buffer.create(BlockBytes)
		WritePaddedKey(OuterPad, BlockKey, KeyLength, BlockBytes, OUTER_PAD)
		local Cleared = false

		return table.freeze({
			Compute = @native function(Message: buffer, Output: buffer?): buffer
				if Cleared then
					error("HMAC handle has been cleared", 2)
				end
				if typeof(Message) ~= "buffer" then
					error(`Message must be a buffer, got {typeof(Message)}`, 2)
				end
				if Output ~= nil then
					if typeof(Output) ~= "buffer" then
						error(`Output must be a buffer or nil, got {typeof(Output)}`, 2)
					end
					if buffer.len(Output) ~= OutputBytes then
						error(`Output must be exactly {OutputBytes} bytes long, got {buffer.len(Output)} bytes`, 2)
					end
				end

				local MessageLength = buffer.len(Message)
				local Inner = buffer.create(BlockBytes + MessageLength)
				buffer.copy(Inner, 0, InnerPad, 0, BlockBytes)
				if MessageLength > 0 then
					buffer.copy(Inner, BlockBytes, Message, 0, MessageLength)
				end

				local InnerDigest = Hash(Inner)
				local InnerLength = buffer.len(InnerDigest)
				local Outer = buffer.create(BlockBytes + InnerLength)
				buffer.copy(Outer, 0, OuterPad, 0, BlockBytes)
				buffer.copy(Outer, BlockBytes, InnerDigest, 0, InnerLength)

				local Result = Hash(Outer)
				if Output ~= nil then
					buffer.copy(Output, 0, Result, 0, OutputBytes)
					return Output
				end
				return Result
			end,

			Clear = function(): ()
				buffer.fill(InnerPad, 0, 0)
				buffer.fill(OuterPad, 0, 0)
				Cleared = true
			end,
		})
	end
end

HMAC.LoadKeyStates = LoadKeyStates
HMAC.ComputeWithStates = ComputeWithStates
HMAC.ComputeWithParts = ComputeWithParts
HMAC.ComputeTwoPass = ComputeTwoPass

local function ClearCaches(): ()
	buffer.fill(KEY_BLOCK, 0, 0)
	buffer.fill(INNER_SCRATCH, 0, 0)
	buffer.fill(OUTER_SCRATCH, 0, 0)
	buffer.fill(INNER_DIGEST_SCRATCH, 0, 0)
end

Caches.Register(ClearCaches)

return table.freeze(HMAC)
