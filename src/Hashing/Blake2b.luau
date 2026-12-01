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

function Blake2b.Digest(InputData: buffer, OutputLength: number?, KeyData: buffer?, AsHex: boolean?): buffer
	if InputData == nil then
		error("InputData cannot be nil", 2)
	end

	if type(InputData) ~= "buffer" then
		error(`InputData must be a buffer, got {typeof(InputData)}`, 2)
	end

	if OutputLength ~= nil then
		if type(OutputLength) ~= "number" then
			error(`OutputLength must be a number, got {typeof(OutputLength)}`, 2)
		end

		if OutputLength ~= math.floor(OutputLength) then
			error(`OutputLength must be an integer, got {OutputLength}`, 2)
		end

		if OutputLength < BLAKE2B_MIN_OUTPUT_BYTES or OutputLength > BLAKE2B_MAX_OUTPUT_BYTES then
			error(`OutputLength must be between {BLAKE2B_MIN_OUTPUT_BYTES} and {BLAKE2B_MAX_OUTPUT_BYTES} bytes, got {OutputLength} bytes`, 2)
		end
	end

	if KeyData ~= nil then
		if type(KeyData) ~= "buffer" then
			error(`KeyData must be a buffer, got {typeof(KeyData)}`, 2)
		end

		local KeyLength: number = buffer.len(KeyData)
		if KeyLength == 0 then
			error("KeyData cannot be empty", 2)
		end

		if KeyLength > BLAKE2B_MAX_KEY_BYTES then
			error(`KeyData must be at most {BLAKE2B_MAX_KEY_BYTES} bytes long, got {KeyLength} bytes`, 2)
		end
	end

	if EncodingService and OutputLength == 32 and KeyData == nil then
		local Result = EncodingService:ComputeBufferHash(InputData, Enum.HashAlgorithm.Blake2b)
		if AsHex then
			return ToHexBuffer(Result)
		end
		return Result
	end

	local Result = Core.Digest(InputData, OutputLength or DEFAULT_OUTPUT_BYTES, KeyData)
	if AsHex then
		return ToHexBuffer(Result)
	end
	return Result
end

return Blake2b
