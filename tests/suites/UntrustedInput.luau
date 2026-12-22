--!strict
--!optimize 2

local Testing = require("../")

local Ed25519 = require("../../src/Verification/EdDSA")
local X25519 = require("../../src/Verification/EdDSA/X25519")
local MlDSA = require("../../src/Verification/MlDSA")
local MlKEM = require("../../src/Verification/MlKEM")
local AES = require("../../src/Encryption/AES")
local AEAD = require("../../src/Encryption/AEAD")
local Base64 = require("../../src/Utilities/Base64")
local Conversions = require("../../src/Utilities/Conversions")

local function Filled(Length: number, Value: number): buffer
	local Buffer = buffer.create(Length)
	buffer.fill(Buffer, 0, Value)
	return Buffer
end

local function Untyped(Value: any): any
	return Value
end

Testing.Describe("Untrusted input gives false or nil, misuse errors", function()
	Testing.Describe("Ed25519.Verify", function()
		local PublicKey = Ed25519.PublicKey(Filled(32, 7))
		local Message = buffer.fromstring("hello")
		local Signature = Ed25519.Sign(Message, Filled(32, 7), PublicKey)

		Testing.Test("Accepts a valid signature", function()
			Testing.Expect(Ed25519.Verify(Message, PublicKey, Signature)).ToBe(true)
		end)

		Testing.Test("Wrong types give false", function()
			Testing.Expect(Ed25519.Verify(Untyped(nil), PublicKey, Signature)).ToBe(false)
			Testing.Expect(Ed25519.Verify(Message, Untyped("not a key"), Signature)).ToBe(false)
			Testing.Expect(Ed25519.Verify(Message, PublicKey, Untyped({}))).ToBe(false)
		end)

		Testing.Test("Wrong lengths give false", function()
			Testing.Expect(Ed25519.Verify(Message, buffer.create(31), Signature)).ToBe(false)
			Testing.Expect(Ed25519.Verify(Message, PublicKey, buffer.create(63))).ToBe(false)
		end)
	end)

	Testing.Describe("MLDSA.Verify", function()
		local Scheme = MlDSA.MLDSA44
		local PublicKey = Scheme.GenerateKeys()
		local Context = buffer.create(0)
		local Message = buffer.fromstring("hello")

		Testing.Test("Wrong types give false", function()
			Testing.Expect(Scheme.Verify(Untyped(nil), PublicKey, buffer.create(10))).ToBe(false)
			Testing.Expect(Scheme.Verify(Message, Untyped("key"), buffer.create(10))).ToBe(false)
			Testing.Expect(Scheme.Verify(Message, PublicKey, Untyped(42))).ToBe(false)
		end)

		Testing.Test("Wrong signature length gives false", function()
			Testing.Expect(Scheme.Verify(Message, PublicKey, buffer.create(10))).ToBe(false)
			Testing.Expect(Scheme.Verify(Message, PublicKey, buffer.create(10), Context)).ToBe(false)
		end)

		Testing.Test("A context that is not a buffer or nil errors", function()
			Testing.Expect(function()
				Scheme.Verify(Message, PublicKey, buffer.create(10), Untyped("ctx"))
			end).ToThrow()
		end)
	end)

	Testing.Describe("MLDSA.Sign", function()
		local SCHEMES = {
			{ Name = "ML-DSA-44", Scheme = MlDSA.MLDSA44, EtaBits = 3 },
			{ Name = "ML-DSA-65", Scheme = MlDSA.MLDSA65, EtaBits = 4 },
			{ Name = "ML-DSA-87", Scheme = MlDSA.MLDSA87, EtaBits = 3 },
		}
		local S1_OFFSET = 128
		local Context = buffer.create(0)
		local Message = buffer.fromstring("hello")

		for _, Case in SCHEMES do
			local Scheme = Case.Scheme
			local PublicKey, SecretKey = Scheme.KeyGen(Filled(32, 9))
			local S2Offset = S1_OFFSET + Scheme.L * Case.EtaBits * 32

			local function WithOutOfRangeByte(Offset: number): buffer
				local Corrupted = buffer.create(Scheme.SecKeyByteLen)
				buffer.copy(Corrupted, 0, SecretKey)
				buffer.writeu8(Corrupted, Offset, 0xFF)
				return Corrupted
			end

			Testing.Test(`{Case.Name} s1 out of range gives nil`, function()
				Testing.Expect(Scheme.SignDeterministic(Message, WithOutOfRangeByte(S1_OFFSET))).ToBeNil()
			end)

			Testing.Test(`{Case.Name} s2 out of range gives nil`, function()
				Testing.Expect(Scheme.SignDeterministic(Message, WithOutOfRangeByte(S2Offset))).ToBeNil()
			end)

			Testing.Test(`{Case.Name} the last s2 coefficient one past eta gives nil`, function()
				local LastByte = S2Offset + Scheme.K * Case.EtaBits * 32 - 1
				local FieldShift = 8 - Case.EtaBits
				local Corrupted = buffer.create(Scheme.SecKeyByteLen)
				buffer.copy(Corrupted, 0, SecretKey)
				local Kept = bit32.band(buffer.readu8(Corrupted, LastByte), bit32.lshift(1, FieldShift) - 1)
				buffer.writeu8(Corrupted, LastByte, bit32.bor(Kept, bit32.lshift(2 * Scheme.Eta + 1, FieldShift)))

				Testing.Expect(Scheme.SignDeterministic(Message, Corrupted)).ToBeNil()
			end)

			Testing.Test(`{Case.Name} context over 255 bytes gives nil and bad output buffer errors`, function()
				Testing.Expect(Scheme.Sign(Message, SecretKey, buffer.create(256))).ToBeNil()
				Testing.Expect(Scheme.SignDeterministic(Message, SecretKey, buffer.create(256))).ToBeNil()
				Testing.Expect(function()
					Scheme.Sign(Message, SecretKey, nil, buffer.create(10))
				end).ToThrow()
			end)

			Testing.Test(`{Case.Name} a rejected key leaves the cached key signing`, function()
				local Before = Scheme.SignDeterministic(Message, SecretKey, Context)
				Testing.Expect(Before).ToBeDefined()

				Testing.Expect(Scheme.SignDeterministic(Message, WithOutOfRangeByte(S1_OFFSET), Context)).ToBeNil()

				local After = Scheme.SignDeterministic(Message, SecretKey, Context)
				Testing.Expect(After).ToBeDefined()
				Testing.Expect(buffer.tostring(After :: buffer)).ToBe(buffer.tostring(Before :: buffer))
				Testing.Expect(Scheme.Verify(Message, PublicKey, After :: buffer, Context)).ToBe(true)
			end)
		end
	end)

	Testing.Describe("X25519.Exchange", function()
		local SecretKey = Filled(32, 9)
		local TheirPublicKey = X25519.PublicKey(Filled(32, 3))

		Testing.Test("A valid public key gives a shared secret", function()
			Testing.Expect(X25519.Exchange(SecretKey, TheirPublicKey)).ToBeDefined()
		end)

		Testing.Test("Bad public keys give nil", function()
			Testing.Expect(X25519.Exchange(SecretKey, Untyped(nil))).ToBeNil()
			Testing.Expect(X25519.Exchange(SecretKey, Untyped("abc"))).ToBeNil()
			Testing.Expect(X25519.Exchange(SecretKey, buffer.create(31))).ToBeNil()
			Testing.Expect(X25519.Exchange(SecretKey, buffer.create(32))).ToBeNil()
		end)

		Testing.Test("A bad secret key errors", function()
			Testing.Expect(function()
				X25519.Exchange(buffer.create(31), TheirPublicKey)
			end).ToThrow()
		end)
	end)

	Testing.Describe("MLKEM", function()
		local Scheme = MlKEM.MLKEM768
		local PublicKey, SecretKey = Scheme.GenerateKeys()
		local Ciphertext = Scheme.Encapsulate(PublicKey) :: buffer

		Testing.Test("Encapsulate with a bad public key gives nil", function()
			local BadCiphertext, BadShared = Scheme.Encapsulate(buffer.create(10))
			Testing.Expect(BadCiphertext).ToBeNil()
			Testing.Expect(BadShared).ToBeNil()
			Testing.Expect((Scheme.Encapsulate(Untyped("key")))).ToBeNil()
		end)

		Testing.Test("Encapsulate with bad randomness errors", function()
			Testing.Expect(function()
				Scheme.Encapsulate_Internal(buffer.create(31), PublicKey)
			end).ToThrow()
		end)

		Testing.Test("Decapsulate with a bad ciphertext gives nil", function()
			Testing.Expect(Scheme.Decapsulate(buffer.create(10), SecretKey)).ToBeNil()
			Testing.Expect(Scheme.Decapsulate(Untyped({}), SecretKey)).ToBeNil()
			Testing.Expect(Scheme.Decapsulate(Ciphertext, SecretKey)).ToBeDefined()
		end)

		Testing.Test("Decapsulate with a bad secret key errors", function()
			Testing.Expect(function()
				Scheme.Decapsulate(Ciphertext, buffer.create(10))
			end).ToThrow()
		end)
	end)

	Testing.Describe("AES.Decrypt", function()
		local Key = Filled(32, 1)
		local IV = Filled(12, 2)
		local Ciphertext, Tag = AES.Encrypt(buffer.fromstring("secret"), Key, IV)

		Testing.Test("Round trips", function()
			Testing.Expect(AES.Decrypt(Ciphertext, Key, IV, Tag)).ToBeDefined()
		end)

		Testing.Test("Bad received data gives nil", function()
			Testing.Expect(AES.Decrypt(Untyped("text"), Key, IV, Tag)).ToBeNil()
			Testing.Expect(AES.Decrypt(Ciphertext, Key, buffer.create(0), Tag)).ToBeNil()
			Testing.Expect(AES.Decrypt(Ciphertext, Key, Untyped(nil), Tag)).ToBeNil()
			Testing.Expect(AES.Decrypt(Ciphertext, Key, IV, Untyped(5))).ToBeNil()
			Testing.Expect(AES.Decrypt(Ciphertext, Key, IV, buffer.create(15))).ToBeNil()
			Testing.Expect(AES.Decrypt(Ciphertext, Key, IV, Tag, Untyped("aad"))).ToBeNil()
		end)

		Testing.Test("A bad key errors", function()
			Testing.Expect(function()
				AES.Decrypt(Ciphertext, buffer.create(20), IV, Tag)
			end).ToThrow()
		end)
	end)

	Testing.Describe("ChaCha20Poly1305 and XChaCha20Poly1305 Decrypt", function()
		local Key = Filled(32, 1)
		local Nonce12 = Filled(12, 2)
		local Nonce24 = Filled(24, 3)
		local Ciphertext, Tag = AEAD.ChaCha20Poly1305.Encrypt(buffer.fromstring("secret"), Key, Nonce12)
		local XCiphertext, XTag = AEAD.XChaCha20Poly1305.Encrypt(buffer.fromstring("secret"), Key, Nonce24)

		Testing.Test("Round trips", function()
			Testing.Expect(AEAD.ChaCha20Poly1305.Decrypt(Ciphertext, Key, Nonce12, Tag)).ToBeDefined()
			Testing.Expect(AEAD.XChaCha20Poly1305.Decrypt(XCiphertext, Key, Nonce24, XTag)).ToBeDefined()
		end)

		Testing.Test("Bad received data gives nil", function()
			Testing.Expect(AEAD.ChaCha20Poly1305.Decrypt(Untyped("text"), Key, Nonce12, Tag)).ToBeNil()
			Testing.Expect(AEAD.ChaCha20Poly1305.Decrypt(Ciphertext, Key, buffer.create(11), Tag)).ToBeNil()
			Testing.Expect(AEAD.ChaCha20Poly1305.Decrypt(Ciphertext, Key, Nonce24, Tag)).ToBeNil()
			Testing.Expect(AEAD.ChaCha20Poly1305.Decrypt(Ciphertext, Key, Untyped(nil), Tag)).ToBeNil()
			Testing.Expect(AEAD.ChaCha20Poly1305.Decrypt(Ciphertext, Key, Nonce12, buffer.create(15))).ToBeNil()
			Testing.Expect(AEAD.ChaCha20Poly1305.Decrypt(Ciphertext, Key, Nonce12, Tag, Untyped(1))).ToBeNil()

			Testing.Expect(AEAD.XChaCha20Poly1305.Decrypt(XCiphertext, Key, Nonce12, XTag)).ToBeNil()
			Testing.Expect(AEAD.XChaCha20Poly1305.Decrypt(XCiphertext, Key, Nonce24, buffer.create(15))).ToBeNil()
		end)

		Testing.Test("A bad key errors", function()
			Testing.Expect(function()
				AEAD.ChaCha20Poly1305.Decrypt(Ciphertext, buffer.create(16), Nonce12, Tag)
			end).ToThrow()
			Testing.Expect(function()
				AEAD.XChaCha20Poly1305.Decrypt(XCiphertext, buffer.create(16), Nonce24, XTag)
			end).ToThrow()
		end)
	end)

	Testing.Describe("Decoders", function()
		Testing.Test("Base64.Decode gives nil for bad input", function()
			Testing.Expect(Base64.Decode(buffer.fromstring("abc"))).ToBeNil()
			Testing.Expect(Base64.Decode(buffer.fromstring("ab!d"))).ToBeNil()
			Testing.Expect(Base64.Decode(buffer.fromstring("QR=="))).ToBeNil()
			Testing.Expect(Base64.Decode(Untyped("QQ=="))).ToBeNil()
			Testing.Expect(Base64.Decode(buffer.fromstring("QQ=="))).ToBeDefined()
		end)

		Testing.Test("Conversions.FromHex gives nil for bad input", function()
			Testing.Expect(Conversions.FromHex("abc")).ToBeNil()
			Testing.Expect(Conversions.FromHex("zz")).ToBeNil()
			Testing.Expect(Conversions.FromHex(Untyped(12))).ToBeNil()
			Testing.Expect(Conversions.FromHex("0aFF")).ToBeDefined()
		end)

		Testing.Test("Conversions.ToHexBuffer and FromHex support optional Output buffer", function()
			local Raw = buffer.fromstring("Hello, zero-alloc hex world! 0123456789")
			local HexOut = buffer.create(buffer.len(Raw) * 2)
			local Encoded = Conversions.ToHexBuffer(Raw, HexOut)
			Testing.Expect(Encoded == HexOut).ToBe(true)
			Testing.Expect(buffer.tostring(HexOut)).ToBe(Conversions.ToHex(Raw))

			local DecOut = buffer.create(buffer.len(Raw))
			local Decoded = Conversions.FromHex(HexOut, DecOut)
			Testing.Expect(Decoded == DecOut).ToBe(true)
			Testing.Expect(buffer.tostring(DecOut)).ToBe(buffer.tostring(Raw))

			Testing.Expect(Conversions.FromHex("zz00", buffer.create(2))).ToBeNil()
			Testing.Expect(function()
				Conversions.ToHexBuffer(Raw, buffer.create(4))
			end).ToThrow()
			Testing.Expect(function()
				Conversions.ToHexBuffer(Raw, Untyped("bad"))
			end).ToThrow()
			Testing.Expect(function()
				Conversions.FromHex(HexOut, buffer.create(4))
			end).ToThrow()
			Testing.Expect(function()
				Conversions.FromHex(HexOut, Untyped(123))
			end).ToThrow()
		end)
	end)
end)

return 0
