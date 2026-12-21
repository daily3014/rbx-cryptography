--!strict
--!optimize 2
--!native

local Testing = require("../")

type TestVector = {
	Description: string,
	Input: string,
	Key: string,
}

local function ToHex(Buffer: buffer): string
	local Hex = ""
	for Index = 0, buffer.len(Buffer) - 1 do
		Hex ..= string.format("%02x", buffer.readu8(Buffer, Index))
	end

	return Hex
end

local XOR = require("../../src/Utilities/XOR")

local TestVectors: { TestVector } = {
	{
		Description = "Single byte key - Hello World!",
		Input = "Hello World!",
		Key = "X",
	},
	{
		Description = "Four byte key - Testing 1234",
		Input = "Testing 1234",
		Key = "ABCD",
	},
	{
		Description = "Three byte key - Hello World!",
		Input = "Hello World!",
		Key = "KEY",
	},
	{
		Description = "150 characters with 5 byte key",
		Input = string.rep("a", 150),
		Key = "@@@@@",
	},
	{
		Description = "Empty string",
		Input = "",
		Key = "KEY",
	},
	{
		Description = "Single character",
		Input = "A",
		Key = "C",
	},
	{
		Description = "Binary data",
		Input = "\xFF\x00\xFF\x00\xFF\x00\xFF\x00",
		Key = "\x55",
	},
	{
		Description = "Two byte key - Test Message",
		Input = "Test Message",
		Key = "AB",
	},
	{
		Description = "Key longer than message",
		Input = "Short",
		Key = "VeryLongKeyThatIsLongerThanMessage",
	},
	{
		Description = "String with null byte",
		Input = "Test\0Message",
		Key = "ABC",
	},
	{
		Description = "3 byte string",
		Input = "123",
		Key = "BAD",
	},
	{
		Description = "5 byte string",
		Input = "12345",
		Key = "BAD",
	},
	{
		Description = "17 byte key",
		Input = "This is a test message for XOR encryption",
		Key = "LARGEKEY12345678X",
	},
	{
		Description = "Key repetition pattern",
		Input = "ABCDEFGHIJKLMNOP",
		Key = "CAB",
	},
}

Testing.Describe("XOR Encryption Algorithm Tests", function()
	for _, Vector in TestVectors do
		Testing.Test(Vector.Description .. " [Encrypt/Decrypt Cycle]", function()
			local InputBuffer = buffer.fromstring(Vector.Input)
			local KeyBuffer = buffer.fromstring(Vector.Key)

			local Encrypted = XOR(InputBuffer, KeyBuffer)
			local Decrypted = XOR(Encrypted, KeyBuffer)

			Testing.Expect(buffer.tostring(Decrypted)).ToBe(Vector.Input)
		end)
	end

	Testing.Test("Deterministic output test", function()
		local Input = "Test String"
		local Key = "MyKey"
		local InputBuffer = buffer.fromstring(Input)
		local KeyBuffer = buffer.fromstring(Key)

		local Result1 = ToHex(XOR(InputBuffer, KeyBuffer))
		local Result2 = ToHex(XOR(InputBuffer, KeyBuffer))

		Testing.Expect(Result1).ToBe(Result2)
	end)

	Testing.Test("Known value: A XOR C = 02", function()
		local InputBuffer = buffer.fromstring("A")
		local KeyBuffer = buffer.fromstring("C")
		local Result = ToHex(XOR(InputBuffer, KeyBuffer))
		Testing.Expect(Result).ToBe("02")
	end)

	Testing.Test("Known value: 0xFF XOR 0x55 = 0xAA", function()
		local InputBuffer = buffer.fromstring("\xFF")
		local KeyBuffer = buffer.fromstring("\x55")
		local Result = ToHex(XOR(InputBuffer, KeyBuffer))
		Testing.Expect(Result).ToBe("aa")
	end)

	Testing.Test("Input buffer not modified", function()
		local Original = "Don't modify me :("
		local InputBuffer = buffer.fromstring(Original)
		local KeyBuffer = buffer.fromstring("KEY")

		local OriginalContent = buffer.tostring(InputBuffer)
		local _ = XOR(InputBuffer, KeyBuffer)

		Testing.Expect(buffer.tostring(InputBuffer)).ToBe(OriginalContent)
	end)

	Testing.Test("Large data test (10KB)", function()
		local LargeData = string.rep("X", 10240)
		local Key = "PerformanceTestKey"
		local InputBuffer = buffer.fromstring(LargeData)
		local KeyBuffer = buffer.fromstring(Key)

		local Encrypted = XOR(InputBuffer, KeyBuffer)
		local Decrypted = XOR(Encrypted, KeyBuffer)

		Testing.Expect(buffer.tostring(Decrypted)).ToBe(LargeData)
	end)

	Testing.Test("Single byte encryption", function()
		for Index = 0, 255 do
			local Byte = string.char(Index)
			local Key = string.char((Index + 1) % 256)
			local InputBuffer = buffer.fromstring(Byte)
			local KeyBuffer = buffer.fromstring(Key)

			local Encrypted = XOR(InputBuffer, KeyBuffer)
			local Decrypted = XOR(Encrypted, KeyBuffer)

			Testing.Expect(buffer.tostring(Decrypted)).ToBe(Byte)
		end
	end)

	Testing.Test("Optional Output buffer (out-of-place and in-place) across key and data sizes", function()
		for _, KeyLen in { 1, 2, 3, 4, 8, 13, 16, 32, 40 } do
			local Key = buffer.create(KeyLen)
			for KeyIndex = 0, KeyLen - 1 do
				buffer.writeu8(Key, KeyIndex, (KeyIndex * 37 + 11) % 256)
			end
			for _, DataLen in { 0, 1, 3, 31, 32, 33, 63, 64, 65, 137, 255, 256, 257, 287, 288, 289, 513, 1024 } do
				local Data = buffer.create(DataLen)
				local Reference = buffer.create(DataLen)
				for DataIndex = 0, DataLen - 1 do
					local DataByte = (DataIndex * 19 + 7) % 256
					buffer.writeu8(Data, DataIndex, DataByte)
					buffer.writeu8(Reference, DataIndex, bit32.bxor(DataByte, buffer.readu8(Key, DataIndex % KeyLen)))
				end
				local ReferenceString = buffer.tostring(Reference)
				local Expected = XOR(Data, Key)
				Testing.Expect(buffer.tostring(Expected)).ToBe(ReferenceString)

				local Out = buffer.create(DataLen)
				local Returned = XOR(Data, Key, Out)
				Testing.Expect(Returned == Out).ToBe(true)
				Testing.Expect(buffer.tostring(Out)).ToBe(ReferenceString)

				local InPlace = buffer.create(DataLen)
				buffer.copy(InPlace, 0, Data, 0, DataLen)
				local ReturnedInPlace = XOR(InPlace, Key, InPlace)
				Testing.Expect(ReturnedInPlace == InPlace).ToBe(true)
				Testing.Expect(buffer.tostring(InPlace)).ToBe(ReferenceString)
			end
		end
	end)

	Testing.Test("Aliased Output == Key does not corrupt key reads", function()
		for _, KeyLen in { 1, 2, 4, 8, 16, 32, 40 } do
			local Key = buffer.create(KeyLen)
			local Data = buffer.create(KeyLen)
			local Reference = buffer.create(KeyLen)
			for Index = 0, KeyLen - 1 do
				local KeyByte = (Index * 41 + 3) % 256
				local DataByte = (Index * 23 + 17) % 256
				buffer.writeu8(Key, Index, KeyByte)
				buffer.writeu8(Data, Index, DataByte)
				buffer.writeu8(Reference, Index, bit32.bxor(DataByte, KeyByte))
			end

			local Returned = XOR(Data, Key, Key)
			Testing.Expect(Returned == Key).ToBe(true)
			Testing.Expect(buffer.tostring(Key)).ToBe(buffer.tostring(Reference))

			local SelfXor = XOR(Key, Key, Key)
			Testing.Expect(SelfXor == Key).ToBe(true)
			Testing.Expect(buffer.tostring(Key)).ToBe(string.rep("\0", KeyLen))
		end
	end)

	Testing.Test("Optional Output buffer validates type and length", function()
		local Data = buffer.fromstring("12345678")
		local Key = buffer.fromstring("ABCD")
		Testing.Expect(function()
			XOR(Data, Key, "bad" :: any)
		end).ToThrow()
		Testing.Expect(function()
			XOR(Data, Key, buffer.create(7))
		end).ToThrow()
	end)
end)

return 0
