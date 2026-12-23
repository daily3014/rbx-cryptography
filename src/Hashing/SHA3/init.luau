--!strict
--!optimize 2

--[=[
	Cryptography library: SHA-3 and SHAKE (FIPS 202)

	Sizes:
		SHA3_224: 28 bytes (block 144)
		SHA3_256: 32 bytes (block 136)
		SHA3_384: 48 bytes (block 104)
		SHA3_512: 64 bytes (block 72)
		SHAKE128 / SHAKE256: variable length

	Return type: frozen table with SHA3_224/256/384/512 and SHAKE128/256
	Example usage:
		local Hash = SHA3.SHA3_256.Digest(Message)
		local Xof = SHA3.SHAKE128.Digest(Message, 32)
--]=]

local Lazy = require("../Lazy")
local Keccak = require("@self/Keccak")

local ProcessSpongeInto = Keccak.ProcessSpongeInto
local MakeState = Keccak.MakeState

@native
local function SHA3_224(Message: buffer): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end
	local Buf = buffer.create(28)
	ProcessSpongeInto(Message, 0, buffer.len(Message), 144, Buf, 0, 28, 0x06)
	return Buf
end

@native
local function SHA3_256(Message: buffer): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end
	local Buf = buffer.create(32)
	ProcessSpongeInto(Message, 0, buffer.len(Message), 136, Buf, 0, 32, 0x06)
	return Buf
end

@native
local function SHA3_384(Message: buffer): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end
	local Buf = buffer.create(48)
	ProcessSpongeInto(Message, 0, buffer.len(Message), 104, Buf, 0, 48, 0x06)
	return Buf
end

@native
local function SHA3_512(Message: buffer): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end
	local Buf = buffer.create(64)
	ProcessSpongeInto(Message, 0, buffer.len(Message), 72, Buf, 0, 64, 0x06)
	return Buf
end

@native
local function SHAKE128(Message: buffer, OutputBytes: number): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end
	-- stylua: ignore
	if type(OutputBytes) ~= "number" or OutputBytes < 0 or OutputBytes ~= math.floor(OutputBytes) or OutputBytes == math.huge then
		error(`OutputBytes must be a non-negative integer, got {OutputBytes}`, 2)
	end
	local Buf = buffer.create(OutputBytes)
	ProcessSpongeInto(Message, 0, buffer.len(Message), 168, Buf, 0, OutputBytes, 0x1F)
	return Buf
end

@native
local function SHAKE256(Message: buffer, OutputBytes: number): buffer
	if typeof(Message) ~= "buffer" then
		error(`Message must be a buffer, got {typeof(Message)}`, 2)
	end
	-- stylua: ignore
	if type(OutputBytes) ~= "number" or OutputBytes < 0 or OutputBytes ~= math.floor(OutputBytes) or OutputBytes == math.huge then
		error(`OutputBytes must be a non-negative integer, got {OutputBytes}`, 2)
	end
	local Buf = buffer.create(OutputBytes)
	ProcessSpongeInto(Message, 0, buffer.len(Message), 136, Buf, 0, OutputBytes, 0x1F)
	return Buf
end

local SPECS = {
	SHA3_224 = { Hash = SHA3_224, BlockBytes = 144, OutputBytes = 28, State = MakeState(144) },
	SHA3_256 = { Hash = SHA3_256, BlockBytes = 136, OutputBytes = 32, State = MakeState(136) },
	SHA3_384 = { Hash = SHA3_384, BlockBytes = 104, OutputBytes = 48, State = MakeState(104) },
	SHA3_512 = { Hash = SHA3_512, BlockBytes = 72, OutputBytes = 64, State = MakeState(72) },
}

local function MakeHash(Spec: typeof(SPECS.SHA3_256))
	return Lazy.Attach({
		DigestSize = Spec.OutputBytes,
		BlockSize = Spec.BlockBytes,
		Digest = Spec.Hash,
	}, {
		NewHMAC = function()
			return require("./HMAC").NewFor(Spec)
		end,
		HKDF = function()
			return require("./HKDF").For(Spec)
		end,
	})
end

return table.freeze({
	SHA3_224 = MakeHash(SPECS.SHA3_224),
	SHA3_256 = MakeHash(SPECS.SHA3_256),
	SHA3_384 = MakeHash(SPECS.SHA3_384),
	SHA3_512 = MakeHash(SPECS.SHA3_512),
	SHAKE128 = table.freeze({ BlockSize = 168, Digest = SHAKE128 }),
	SHAKE256 = table.freeze({ BlockSize = 136, Digest = SHAKE256 }),
})
