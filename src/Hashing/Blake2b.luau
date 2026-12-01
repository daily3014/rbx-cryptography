--[=[
	Cryptography library: BLAKE2b

	Sizes:
		Output: 1 to 64 bytes (default 64)
		Key: 1 to 64 bytes (optional)

	Example usage:
		local Message = buffer.fromstring("Hello World")

		-- BLAKE2b-512 as hex characters
		local HexBuffer = Blake2b.Digest(Message, nil, nil, true)

		-- BLAKE2b-256
		local HashBuffer256 = Blake2b.Digest(Message, 32)

		-- With optional key
		local Key = buffer.fromstring("MyKey")
		local KeyedBuffer = Blake2b.Digest(Message, 64, Key)
--]=]

--!strict
--!optimize 2

local EncodingService = if game then game:GetService("EncodingService") else nil
local Conversions = require("../Utilities/Conversions")
local Lazy = require("../Lazy")
local ToHexBuffer = Conversions.ToHexBuffer

type DigestFn = (buffer, number, buffer?) -> buffer

local DEFAULT_OUTPUT_BYTES = 64

local BLAKE2B_MIN_OUTPUT_BYTES = 1
local BLAKE2B_MAX_OUTPUT_BYTES = 64
local BLAKE2B_MAX_KEY_BYTES = 64

local Core: { Digest: DigestFn } = Lazy.Attach({}, {
	Digest = function()
		return require("./Blake2bCore").Digest
	end,
})

local Blake2b = {}

function Blake2b.Digest(Message: buffer, OutputLength: number?, Key: buffer?, AsHex: boolean?): buffer
	if typeof(Message) ~= "buffer" then error(`Message must be a buffer, got {typeof(Message)}`, 2) end
	if OutputLength ~= nil and (type(OutputLength) ~= "number" or OutputLength ~= math.floor(OutputLength) or OutputLength < BLAKE2B_MIN_OUTPUT_BYTES or OutputLength > BLAKE2B_MAX_OUTPUT_BYTES) then error(`OutputLength must be a whole number from {BLAKE2B_MIN_OUTPUT_BYTES} to {BLAKE2B_MAX_OUTPUT_BYTES}, got {OutputLength}`, 2) end
	if Key ~= nil and typeof(Key) ~= "buffer" then error(`Key must be a buffer or nil, got {typeof(Key)}`, 2) end
	if Key ~= nil and (buffer.len(Key) == 0 or buffer.len(Key) > BLAKE2B_MAX_KEY_BYTES) then error(`Key must be 1 to {BLAKE2B_MAX_KEY_BYTES} bytes long, got {buffer.len(Key)} bytes`, 2) end

	if EncodingService and OutputLength == 32 and Key == nil then
		local Result = EncodingService:ComputeBufferHash(Message, Enum.HashAlgorithm.Blake2b)
		if AsHex then
			return ToHexBuffer(Result)
		end
		return Result
	end

	local Result = Core.Digest(Message, OutputLength or DEFAULT_OUTPUT_BYTES, Key)
	if AsHex then
		return ToHexBuffer(Result)
	end
	return Result
end

return Blake2b
