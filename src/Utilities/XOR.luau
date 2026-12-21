--[=[
	Cryptography library: XOR Symmetric Cipher

	⚠️ WARNING: XOR is not cryptographically secure!
	Do not use the same key twice!
	For security, use AES or CHACHA20. ⚠️

	Layout notes:
		XorKey32 hoists 4 key words per half inside its 256-byte loop so x64
		stays under GPR spill pressure without per-word vcvttsd2si conversions.

	Return type: buffer 
	Example Usage:
		local Message = buffer.fromstring("Hello World")
		local Key = CSPRNG.RandomBytes(16) -- Fastest when its length divides 32 or is longer than the message
		
		local Encrypted = XOR(Message, Key)
		local Decrypted = XOR(Encrypted, Key)
		XOR(Message, Key, Message) -- Optional Output buffer (supports in-place)
--]=]

--!strict
--!optimize 2

local Caches = require("../Caches")

local KEY_SCRATCH = buffer.create(4096)

-- stylua: ignore start
@native
local function XorKey32(Data: buffer, Key32: buffer, Out: buffer, DataLength: number): ()
	for Off = 0, DataLength - 256, 256 do
		do
			local K0, K1, K2, K3 = buffer.readu32(Key32, 0), buffer.readu32(Key32, 4), buffer.readu32(Key32, 8), buffer.readu32(Key32, 12)
			buffer.writeu32(Out, Off,       bit32.bxor(buffer.readu32(Data, Off),       K0)); buffer.writeu32(Out, Off + 4,   bit32.bxor(buffer.readu32(Data, Off + 4),   K1)); buffer.writeu32(Out, Off + 8,   bit32.bxor(buffer.readu32(Data, Off + 8),   K2)); buffer.writeu32(Out, Off + 12,  bit32.bxor(buffer.readu32(Data, Off + 12),  K3))
			buffer.writeu32(Out, Off + 32,  bit32.bxor(buffer.readu32(Data, Off + 32),  K0)); buffer.writeu32(Out, Off + 36,  bit32.bxor(buffer.readu32(Data, Off + 36),  K1)); buffer.writeu32(Out, Off + 40,  bit32.bxor(buffer.readu32(Data, Off + 40),  K2)); buffer.writeu32(Out, Off + 44,  bit32.bxor(buffer.readu32(Data, Off + 44),  K3))
			buffer.writeu32(Out, Off + 64,  bit32.bxor(buffer.readu32(Data, Off + 64),  K0)); buffer.writeu32(Out, Off + 68,  bit32.bxor(buffer.readu32(Data, Off + 68),  K1)); buffer.writeu32(Out, Off + 72,  bit32.bxor(buffer.readu32(Data, Off + 72),  K2)); buffer.writeu32(Out, Off + 76,  bit32.bxor(buffer.readu32(Data, Off + 76),  K3))
			buffer.writeu32(Out, Off + 96,  bit32.bxor(buffer.readu32(Data, Off + 96),  K0)); buffer.writeu32(Out, Off + 100, bit32.bxor(buffer.readu32(Data, Off + 100), K1)); buffer.writeu32(Out, Off + 104, bit32.bxor(buffer.readu32(Data, Off + 104), K2)); buffer.writeu32(Out, Off + 108, bit32.bxor(buffer.readu32(Data, Off + 108), K3))
			buffer.writeu32(Out, Off + 128, bit32.bxor(buffer.readu32(Data, Off + 128), K0)); buffer.writeu32(Out, Off + 132, bit32.bxor(buffer.readu32(Data, Off + 132), K1)); buffer.writeu32(Out, Off + 136, bit32.bxor(buffer.readu32(Data, Off + 136), K2)); buffer.writeu32(Out, Off + 140, bit32.bxor(buffer.readu32(Data, Off + 140), K3))
			buffer.writeu32(Out, Off + 160, bit32.bxor(buffer.readu32(Data, Off + 160), K0)); buffer.writeu32(Out, Off + 164, bit32.bxor(buffer.readu32(Data, Off + 164), K1)); buffer.writeu32(Out, Off + 168, bit32.bxor(buffer.readu32(Data, Off + 168), K2)); buffer.writeu32(Out, Off + 172, bit32.bxor(buffer.readu32(Data, Off + 172), K3))
			buffer.writeu32(Out, Off + 192, bit32.bxor(buffer.readu32(Data, Off + 192), K0)); buffer.writeu32(Out, Off + 196, bit32.bxor(buffer.readu32(Data, Off + 196), K1)); buffer.writeu32(Out, Off + 200, bit32.bxor(buffer.readu32(Data, Off + 200), K2)); buffer.writeu32(Out, Off + 204, bit32.bxor(buffer.readu32(Data, Off + 204), K3))
			buffer.writeu32(Out, Off + 224, bit32.bxor(buffer.readu32(Data, Off + 224), K0)); buffer.writeu32(Out, Off + 228, bit32.bxor(buffer.readu32(Data, Off + 228), K1)); buffer.writeu32(Out, Off + 232, bit32.bxor(buffer.readu32(Data, Off + 232), K2)); buffer.writeu32(Out, Off + 236, bit32.bxor(buffer.readu32(Data, Off + 236), K3))
		end
		do
			local K4, K5, K6, K7 = buffer.readu32(Key32, 16), buffer.readu32(Key32, 20), buffer.readu32(Key32, 24), buffer.readu32(Key32, 28)
			buffer.writeu32(Out, Off + 16,  bit32.bxor(buffer.readu32(Data, Off + 16),  K4)); buffer.writeu32(Out, Off + 20,  bit32.bxor(buffer.readu32(Data, Off + 20),  K5)); buffer.writeu32(Out, Off + 24,  bit32.bxor(buffer.readu32(Data, Off + 24),  K6)); buffer.writeu32(Out, Off + 28,  bit32.bxor(buffer.readu32(Data, Off + 28),  K7))
			buffer.writeu32(Out, Off + 48,  bit32.bxor(buffer.readu32(Data, Off + 48),  K4)); buffer.writeu32(Out, Off + 52,  bit32.bxor(buffer.readu32(Data, Off + 52),  K5)); buffer.writeu32(Out, Off + 56,  bit32.bxor(buffer.readu32(Data, Off + 56),  K6)); buffer.writeu32(Out, Off + 60,  bit32.bxor(buffer.readu32(Data, Off + 60),  K7))
			buffer.writeu32(Out, Off + 80,  bit32.bxor(buffer.readu32(Data, Off + 80),  K4)); buffer.writeu32(Out, Off + 84,  bit32.bxor(buffer.readu32(Data, Off + 84),  K5)); buffer.writeu32(Out, Off + 88,  bit32.bxor(buffer.readu32(Data, Off + 88),  K6)); buffer.writeu32(Out, Off + 92,  bit32.bxor(buffer.readu32(Data, Off + 92),  K7))
			buffer.writeu32(Out, Off + 112, bit32.bxor(buffer.readu32(Data, Off + 112), K4)); buffer.writeu32(Out, Off + 116, bit32.bxor(buffer.readu32(Data, Off + 116), K5)); buffer.writeu32(Out, Off + 120, bit32.bxor(buffer.readu32(Data, Off + 120), K6)); buffer.writeu32(Out, Off + 124, bit32.bxor(buffer.readu32(Data, Off + 124), K7))
			buffer.writeu32(Out, Off + 144, bit32.bxor(buffer.readu32(Data, Off + 144), K4)); buffer.writeu32(Out, Off + 148, bit32.bxor(buffer.readu32(Data, Off + 148), K5)); buffer.writeu32(Out, Off + 152, bit32.bxor(buffer.readu32(Data, Off + 152), K6)); buffer.writeu32(Out, Off + 156, bit32.bxor(buffer.readu32(Data, Off + 156), K7))
			buffer.writeu32(Out, Off + 176, bit32.bxor(buffer.readu32(Data, Off + 176), K4)); buffer.writeu32(Out, Off + 180, bit32.bxor(buffer.readu32(Data, Off + 180), K5)); buffer.writeu32(Out, Off + 184, bit32.bxor(buffer.readu32(Data, Off + 184), K6)); buffer.writeu32(Out, Off + 188, bit32.bxor(buffer.readu32(Data, Off + 188), K7))
			buffer.writeu32(Out, Off + 208, bit32.bxor(buffer.readu32(Data, Off + 208), K4)); buffer.writeu32(Out, Off + 212, bit32.bxor(buffer.readu32(Data, Off + 212), K5)); buffer.writeu32(Out, Off + 216, bit32.bxor(buffer.readu32(Data, Off + 216), K6)); buffer.writeu32(Out, Off + 220, bit32.bxor(buffer.readu32(Data, Off + 220), K7))
			buffer.writeu32(Out, Off + 240, bit32.bxor(buffer.readu32(Data, Off + 240), K4)); buffer.writeu32(Out, Off + 244, bit32.bxor(buffer.readu32(Data, Off + 244), K5)); buffer.writeu32(Out, Off + 248, bit32.bxor(buffer.readu32(Data, Off + 248), K6)); buffer.writeu32(Out, Off + 252, bit32.bxor(buffer.readu32(Data, Off + 252), K7))
		end
	end

	local Off = DataLength - DataLength % 256
	for Tail = Off, DataLength - 32, 32 do
		buffer.writeu32(Out, Tail,      bit32.bxor(buffer.readu32(Data, Tail),      buffer.readu32(Key32, 0)));  buffer.writeu32(Out, Tail + 4,  bit32.bxor(buffer.readu32(Data, Tail + 4),  buffer.readu32(Key32, 4)))
		buffer.writeu32(Out, Tail + 8,  bit32.bxor(buffer.readu32(Data, Tail + 8),  buffer.readu32(Key32, 8)));  buffer.writeu32(Out, Tail + 12, bit32.bxor(buffer.readu32(Data, Tail + 12), buffer.readu32(Key32, 12)))
		buffer.writeu32(Out, Tail + 16, bit32.bxor(buffer.readu32(Data, Tail + 16), buffer.readu32(Key32, 16))); buffer.writeu32(Out, Tail + 20, bit32.bxor(buffer.readu32(Data, Tail + 20), buffer.readu32(Key32, 20)))
		buffer.writeu32(Out, Tail + 24, bit32.bxor(buffer.readu32(Data, Tail + 24), buffer.readu32(Key32, 24))); buffer.writeu32(Out, Tail + 28, bit32.bxor(buffer.readu32(Data, Tail + 28), buffer.readu32(Key32, 28)))
	end

	Off = DataLength - DataLength % 32
	if Off < DataLength then
		local KeyOffset = 0
		while Off + 4 <= DataLength do
			buffer.writeu32(Out, Off, bit32.bxor(buffer.readu32(Data, Off), buffer.readu32(Key32, KeyOffset)))
			Off += 4
			KeyOffset += 4
		end
		while Off < DataLength do
			buffer.writeu8(Out, Off, bit32.bxor(buffer.readu8(Data, Off), buffer.readu8(Key32, KeyOffset)))
			Off += 1
			KeyOffset += 1
		end
	end
end
-- stylua: ignore end

@native
local function XorBlocks(StringBuffer: buffer, Key: buffer, OutputBuffer: buffer, StringLength: number, Period: number)
	local Offset = 0
	while Offset < StringLength do
		local Chunk = math.min(Period, StringLength - Offset)
		local Words = Chunk - Chunk % 4
		local Blocks = Chunk - Chunk % 32

		-- stylua: ignore start
		for Index = 0, Blocks - 32, 32 do
			local Position = Offset + Index; buffer.writeu32(OutputBuffer, Position, bit32.bxor(buffer.readu32(StringBuffer, Position), buffer.readu32(Key, Index))); buffer.writeu32(OutputBuffer, Position + 4, bit32.bxor(buffer.readu32(StringBuffer, Position + 4), buffer.readu32(Key, Index + 4))); buffer.writeu32(OutputBuffer, Position + 8, bit32.bxor(buffer.readu32(StringBuffer, Position + 8), buffer.readu32(Key, Index + 8))); buffer.writeu32(OutputBuffer, Position + 12, bit32.bxor(buffer.readu32(StringBuffer, Position + 12), buffer.readu32(Key, Index + 12)))
			buffer.writeu32(OutputBuffer, Position + 16, bit32.bxor(buffer.readu32(StringBuffer, Position + 16), buffer.readu32(Key, Index + 16))); buffer.writeu32(OutputBuffer, Position + 20, bit32.bxor(buffer.readu32(StringBuffer, Position + 20), buffer.readu32(Key, Index + 20))); buffer.writeu32(OutputBuffer, Position + 24, bit32.bxor(buffer.readu32(StringBuffer, Position + 24), buffer.readu32(Key, Index + 24))); buffer.writeu32(OutputBuffer, Position + 28, bit32.bxor(buffer.readu32(StringBuffer, Position + 28), buffer.readu32(Key, Index + 28)))
		end
		-- stylua: ignore end

		for Index = Blocks, Words - 4, 4 do
			-- stylua: ignore
			buffer.writeu32(OutputBuffer, Offset + Index, bit32.bxor(buffer.readu32(StringBuffer, Offset + Index), buffer.readu32(Key, Index)))
		end

		for Index = Words, Chunk - 1 do
			-- stylua: ignore
			buffer.writeu8(OutputBuffer, Offset + Index, bit32.bxor(buffer.readu8(StringBuffer, Offset + Index), buffer.readu8(Key, Index)))
		end

		Offset += Chunk
	end
end

@native
local function XOR(Data: buffer, Key: buffer, Output: buffer?): buffer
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

	local OutputBuffer: buffer
	if Output ~= nil then
		if typeof(Output) ~= "buffer" then
			error(`Output must be a buffer, got {typeof(Output)}`, 2)
		end
		if buffer.len(Output) < DataLength then
			error(`Output buffer must be at least {DataLength} bytes long, got {buffer.len(Output)}`, 2)
		end
		OutputBuffer = Output
	else
		OutputBuffer = buffer.create(DataLength)
	end

	if KeyLength == 32 then
		local Key32: buffer = Key
		if OutputBuffer == Key then
			Key32 = KEY_SCRATCH
			buffer.copy(KEY_SCRATCH, 0, Key, 0, 32)
		end
		XorKey32(Data, Key32, OutputBuffer, DataLength)
		return OutputBuffer
	elseif KeyLength == 16 then
		local Scratch: buffer = KEY_SCRATCH
		buffer.copy(Scratch, 0, Key, 0, 16)
		buffer.copy(Scratch, 16, Key, 0, 16)
		XorKey32(Data, Scratch, OutputBuffer, DataLength)
		return OutputBuffer
	elseif KeyLength == 8 then
		local Scratch: buffer = KEY_SCRATCH
		local K0, K1 = buffer.readu32(Key, 0), buffer.readu32(Key, 4)
		buffer.writeu32(Scratch, 0, K0)
		buffer.writeu32(Scratch, 4, K1)
		buffer.writeu32(Scratch, 8, K0)
		buffer.writeu32(Scratch, 12, K1)
		buffer.writeu32(Scratch, 16, K0)
		buffer.writeu32(Scratch, 20, K1)
		buffer.writeu32(Scratch, 24, K0)
		buffer.writeu32(Scratch, 28, K1)
		XorKey32(Data, Scratch, OutputBuffer, DataLength)
		return OutputBuffer
	elseif KeyLength == 4 or KeyLength == 2 then
		local Scratch: buffer = KEY_SCRATCH
		local Word: number
		if KeyLength == 4 then
			Word = buffer.readu32(Key, 0)
		else
			local Pair = buffer.readu16(Key, 0)
			Word = bit32.bor(Pair, bit32.lshift(Pair, 16))
		end
		buffer.writeu32(Scratch, 0, Word)
		buffer.writeu32(Scratch, 4, Word)
		buffer.writeu32(Scratch, 8, Word)
		buffer.writeu32(Scratch, 12, Word)
		buffer.writeu32(Scratch, 16, Word)
		buffer.writeu32(Scratch, 20, Word)
		buffer.writeu32(Scratch, 24, Word)
		buffer.writeu32(Scratch, 28, Word)
		XorKey32(Data, Scratch, OutputBuffer, DataLength)
		return OutputBuffer
	elseif KeyLength == 1 then
		local Scratch: buffer = KEY_SCRATCH
		buffer.fill(Scratch, 0, buffer.readu8(Key, 0), 32)
		XorKey32(Data, Scratch, OutputBuffer, DataLength)
		return OutputBuffer
	end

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
