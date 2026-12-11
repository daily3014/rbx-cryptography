--[=[
	Cryptography library: XOR Symmetric Cipher

	⚠️ WARNING: XOR is not cryptographically secure!
	Do not use the same key twice!
	For security, use AES or CHACHA20. ⚠️

	Return type: buffer 
	Example Usage:
		local Message = buffer.fromstring("Hello World")
		local Key = CSPRNG.RandomBytes(16) -- Fastest when its a multiple of 4 or is longer than the message
		
		local Encrypted = XOR(Message, Key)
		local Decrypted = XOR(Encrypted, Key) 
--]=]

--!strict
--!optimize 2

local Caches = require("../Caches")

local KEY_SCRATCH = buffer.create(4096)

@native
local function XorBlocks(StringBuffer: buffer, Key: buffer, OutputBuffer: buffer, StringLength: number, Period: number)
	local Offset = 0
	while Offset < StringLength do
		local Chunk = math.min(Period, StringLength - Offset)
		local Words = Chunk - Chunk % 4
		local Blocks = Chunk - Chunk % 32

		for Index = 0, Blocks - 32, 32 do
			local Position = Offset + Index
			buffer.writeu32(
				OutputBuffer,
				Position,
				bit32.bxor(buffer.readu32(StringBuffer, Position), buffer.readu32(Key, Index))
			)
			buffer.writeu32(
				OutputBuffer,
				Position + 4,
				bit32.bxor(buffer.readu32(StringBuffer, Position + 4), buffer.readu32(Key, Index + 4))
			)
			buffer.writeu32(
				OutputBuffer,
				Position + 8,
				bit32.bxor(buffer.readu32(StringBuffer, Position + 8), buffer.readu32(Key, Index + 8))
			)
			buffer.writeu32(
				OutputBuffer,
				Position + 12,
				bit32.bxor(buffer.readu32(StringBuffer, Position + 12), buffer.readu32(Key, Index + 12))
			)
			buffer.writeu32(
				OutputBuffer,
				Position + 16,
				bit32.bxor(buffer.readu32(StringBuffer, Position + 16), buffer.readu32(Key, Index + 16))
			)
			buffer.writeu32(
				OutputBuffer,
				Position + 20,
				bit32.bxor(buffer.readu32(StringBuffer, Position + 20), buffer.readu32(Key, Index + 20))
			)
			buffer.writeu32(
				OutputBuffer,
				Position + 24,
				bit32.bxor(buffer.readu32(StringBuffer, Position + 24), buffer.readu32(Key, Index + 24))
			)
			buffer.writeu32(
				OutputBuffer,
				Position + 28,
				bit32.bxor(buffer.readu32(StringBuffer, Position + 28), buffer.readu32(Key, Index + 28))
			)
		end

		for Index = Blocks, Words - 4, 4 do
			buffer.writeu32(
				OutputBuffer,
				Offset + Index,
				bit32.bxor(buffer.readu32(StringBuffer, Offset + Index), buffer.readu32(Key, Index))
			)
		end

		for Index = Words, Chunk - 1 do
			buffer.writeu8(
				OutputBuffer,
				Offset + Index,
				bit32.bxor(buffer.readu8(StringBuffer, Offset + Index), buffer.readu8(Key, Index))
			)
		end

		Offset += Chunk
	end
end

@native
local function XOR(Data: buffer, Key: buffer): buffer
	if typeof(Data) ~= "buffer" then
		error(`Data must be a buffer, got {typeof(Data)}`, 2)
	end
	if typeof(Key) ~= "buffer" then
		error(`Key must be a buffer, got {typeof(Key)}`, 2)
	end

	local DataLength: number = buffer.len(Data)
	local KeyLength: number = buffer.len(Key)

	if KeyLength == 0 then
		error("Key cannot be empty", 2)
	end

	local OutputBuffer = buffer.create(DataLength)

	local RepeatedKey: buffer = Key
	local Period = KeyLength
	if KeyLength < DataLength and (KeyLength % 4 ~= 0 or (KeyLength < 2048 and DataLength >= 1024)) then
		local Unit = KeyLength
		while Unit % 4 ~= 0 do
			Unit += KeyLength
		end
		local TargetPeriod = math.min(4096, math.max(256, DataLength // 16))
		Period = Unit * math.max(1, math.ceil(math.min(TargetPeriod, DataLength) / Unit))
		if Period <= 4096 then
			RepeatedKey = KEY_SCRATCH
		else
			RepeatedKey = buffer.create(Period)
		end
		buffer.copy(RepeatedKey, 0, Key, 0, KeyLength)
		local Filled = KeyLength
		while Filled < Period do
			local Amount = math.min(Filled, Period - Filled)
			buffer.copy(RepeatedKey, Filled, RepeatedKey, 0, Amount)
			Filled += Amount
		end
	end

	XorBlocks(Data, RepeatedKey, OutputBuffer, DataLength, Period)
	return OutputBuffer
end

local function ClearCaches(): ()
	buffer.fill(KEY_SCRATCH, 0, 0)
end

Caches.Register(ClearCaches)

return XOR
