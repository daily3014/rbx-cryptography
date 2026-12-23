--!strict
--!optimize 2

local Testing = require("../")

local Ed25519 = require("../../src/Verification/Ed25519")
local X25519 = require("../../src/Verification/X25519")
local MlDSA = require("../../src/Verification/MLDSA")
local MlKEM = require("../../src/Verification/MLKEM")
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
		local Signer = Ed25519.NewSigner(Filled(32, 7), PublicKey)
		local Signature = Signer.Sign(Message)
		Signer.Clear()
		local Verifier = assert(Ed25519.NewVerifier(PublicKey))

		Testing.Test("Accepts a valid signature", function()
			Testing.Expect(Verifier.Verify(Message, Signature)).ToBe(true)
		end)

		Testing.Test("Wrong types give false or nil", function()
			Testing.Expect(Verifier.Verify(Untyped(nil), Signature)).ToBe(false)
			Testing.Expect(Ed25519.NewVerifier(Untyped("not a key"))).ToBeNil()
			Testing.Expect(Verifier.Verify(Message, Untyped({}))).ToBe(false)
		end)

		Testing.Test("Wrong lengths give false or nil", function()
			Testing.Expect(Ed25519.NewVerifier(buffer.create(31))).ToBeNil()
			Testing.Expect(Verifier.Verify(Message, buffer.create(63))).ToBe(false)
		end)
	end)

	Testing.Describe("MLDSA.Verify", function()
		local Scheme = MlDSA.MLDSA44
		local PublicKey = Scheme.GenerateKeys()
		local Verifier = assert(Scheme.NewVerifier(PublicKey))
		local Context = buffer.create(0)
		local Message = buffer.fromstring("hello")

		Testing.Test("Wrong types give false or nil", function()
			Testing.Expect(Verifier.Verify(Untyped(nil), buffer.create(10))).ToBe(false)
			Testing.Expect(Scheme.NewVerifier(Untyped("key"))).ToBeNil()
			Testing.Expect(Verifier.Verify(Message, Untyped(42))).ToBe(false)
		end)

		Testing.Test("Wrong signature length gives false", function()
			Testing.Expect(Verifier.Verify(Message, buffer.create(10))).ToBe(false)
			Testing.Expect(Verifier.Verify(Message, buffer.create(10), Context)).ToBe(false)
		end)

		Testing.Test("A context that is not a buffer or nil errors", function()
			Testing.Expect(function()
				Verifier.Verify(Message, buffer.create(10), Untyped("ctx"))
			end).ToThrow()
		end)
	end)

	Testing.Describe("MLDSA.Sign", function()
		local SCHEMES = {
			{ Name = "ML-DSA-44", Scheme = MlDSA.MLDSA44, K = 4, L = 4, Eta = 2, EtaBits = 3 },
			{ Name = "ML-DSA-65", Scheme = MlDSA.MLDSA65, K = 6, L = 5, Eta = 4, EtaBits = 4 },
			{ Name = "ML-DSA-87", Scheme = MlDSA.MLDSA87, K = 8, L = 7, Eta = 2, EtaBits = 3 },
		}
		local S1_OFFSET = 128
		local Context = buffer.create(0)
		local Message = buffer.fromstring("hello")

		for _, Case in SCHEMES do
			local Scheme = Case.Scheme
			local PublicKey, SecretKey = Scheme.KeyGen(Filled(32, 9))
			local S2Offset = S1_OFFSET + Case.L * Case.EtaBits * 32

			local function WithOutOfRangeByte(Offset: number): buffer
				local Corrupted = buffer.create(Scheme.SecretKeySize)
				buffer.copy(Corrupted, 0, SecretKey)
				buffer.writeu8(Corrupted, Offset, 0xFF)
				return Corrupted
			end

			Testing.Test(`{Case.Name} s1 out of range gives nil`, function()
				Testing.Expect(Scheme.NewSigner(WithOutOfRangeByte(S1_OFFSET))).ToBeNil()
			end)

			Testing.Test(`{Case.Name} s2 out of range gives nil`, function()
				Testing.Expect(Scheme.NewSigner(WithOutOfRangeByte(S2Offset))).ToBeNil()
			end)

			Testing.Test(`{Case.Name} the last s2 coefficient one past eta gives nil`, function()
				local LastByte = S2Offset + Case.K * Case.EtaBits * 32 - 1
				local FieldShift = 8 - Case.EtaBits
				local Corrupted = buffer.create(Scheme.SecretKeySize)
				buffer.copy(Corrupted, 0, SecretKey)
				local Kept = bit32.band(buffer.readu8(Corrupted, LastByte), bit32.lshift(1, FieldShift) - 1)
				buffer.writeu8(Corrupted, LastByte, bit32.bor(Kept, bit32.lshift(2 * Case.Eta + 1, FieldShift)))

				Testing.Expect(Scheme.NewSigner(Corrupted)).ToBeNil()
			end)

			Testing.Test(`{Case.Name} context over 255 bytes gives nil and bad output buffer errors`, function()
				local Signer = assert(Scheme.NewSigner(SecretKey))
				Testing.Expect(Signer.Sign(Message, buffer.create(256))).ToBeNil()
				Testing.Expect(Signer.SignDeterministic(Message, buffer.create(256))).ToBeNil()
				Testing.Expect(function()
					Signer.Sign(Message, nil, buffer.create(10))
				end).ToThrow()
				Signer.Clear()
			end)

			Testing.Test(`{Case.Name} a rejected key leaves an existing signer working`, function()
				local Signer = assert(Scheme.NewSigner(SecretKey))
				local Verifier = assert(Scheme.NewVerifier(PublicKey))
				local Before = Signer.SignDeterministic(Message, Context)
				Testing.Expect(Before).ToBeDefined()

				Testing.Expect(Scheme.NewSigner(WithOutOfRangeByte(S1_OFFSET))).ToBeNil()

				local After = Signer.SignDeterministic(Message, Context)
				Testing.Expect(After).ToBeDefined()
				Testing.Expect(buffer.tostring(After :: buffer)).ToBe(buffer.tostring(Before :: buffer))
				Testing.Expect(Verifier.Verify(Message, After :: buffer, Context)).ToBe(true)
				Signer.Clear()
				Verifier.Clear()
			end)
		end
	end)

	Testing.Describe("X25519.Exchange", function()
		local SecretKey = Filled(32, 9)
		local TheirPublicKey = X25519.PublicKey(Filled(32, 3))
		local Peer = assert(X25519.NewPeer(TheirPublicKey))

		Testing.Test("A valid public key gives a shared secret", function()
			Testing.Expect(Peer.Exchange(SecretKey)).ToBeDefined()
		end)

		Testing.Test("Bad public keys give nil", function()
			Testing.Expect(X25519.NewPeer(Untyped(nil))).ToBeNil()
			Testing.Expect(X25519.NewPeer(Untyped("abc"))).ToBeNil()
			Testing.Expect(X25519.NewPeer(buffer.create(31))).ToBeNil()
			local ZeroPeer = assert(X25519.NewPeer(buffer.create(32)))
			Testing.Expect(ZeroPeer.Exchange(SecretKey)).ToBeNil()
			ZeroPeer.Clear()
		end)

		Testing.Test("A bad secret key errors", function()
			Testing.Expect(function()
				Peer.Exchange(buffer.create(31))
			end).ToThrow()
		end)
	end)

	Testing.Describe("MLKEM", function()
		local Scheme = MlKEM.MLKEM768
		local PublicKey, SecretKey = Scheme.GenerateKeys()
		local Encap = assert(Scheme.NewEncapsulationKey(PublicKey))
		local Decap = Scheme.NewDecapsulationKey(SecretKey)
		local Ciphertext = Encap.Encapsulate()

		Testing.Test("NewEncapsulationKey with a bad public key gives nil", function()
			Testing.Expect(Scheme.NewEncapsulationKey(buffer.create(10))).ToBeNil()
			Testing.Expect(Scheme.NewEncapsulationKey(Untyped("key"))).ToBeNil()
		end)

		Testing.Test("EncapsulateWithSeed with bad randomness errors", function()
			Testing.Expect(function()
				Encap.EncapsulateWithSeed(buffer.create(31))
			end).ToThrow()
		end)

		Testing.Test("Decapsulate with a bad ciphertext gives nil", function()
			Testing.Expect(Decap.Decapsulate(buffer.create(10))).ToBeNil()
			Testing.Expect(Decap.Decapsulate(Untyped({}))).ToBeNil()
			Testing.Expect(Decap.Decapsulate(Ciphertext)).ToBeDefined()
		end)

		Testing.Test("NewDecapsulationKey with a bad secret key errors", function()
			Testing.Expect(function()
				Scheme.NewDecapsulationKey(buffer.create(10))
			end).ToThrow()
		end)
	end)

	Testing.Describe("AES.Decrypt", function()
		local Key = Filled(32, 1)
		local IV = Filled(12, 2)
		local Cipher = AES.New(Key)
		local Ciphertext, Tag = Cipher.Encrypt(buffer.fromstring("secret"), IV)

		Testing.Test("Round trips", function()
			Testing.Expect(Cipher.Decrypt(Ciphertext, IV, Tag)).ToBeDefined()
		end)

		Testing.Test("Bad received data gives nil", function()
			Testing.Expect(Cipher.Decrypt(Untyped("text"), IV, Tag)).ToBeNil()
			Testing.Expect(Cipher.Decrypt(Ciphertext, buffer.create(0), Tag)).ToBeNil()
			Testing.Expect(Cipher.Decrypt(Ciphertext, Untyped(nil), Tag)).ToBeNil()
			Testing.Expect(Cipher.Decrypt(Ciphertext, IV, Untyped(5))).ToBeNil()
			Testing.Expect(Cipher.Decrypt(Ciphertext, IV, buffer.create(15))).ToBeNil()
			Testing.Expect(Cipher.Decrypt(Ciphertext, IV, Tag, Untyped("aad"))).ToBeNil()
		end)

		Testing.Test("A bad key errors", function()
			Testing.Expect(function()
				AES.New(buffer.create(20))
			end).ToThrow()
		end)
	end)

	Testing.Describe("ChaCha20Poly1305 and XChaCha20Poly1305 Decrypt", function()
		local Key = Filled(32, 1)
		local Nonce12 = Filled(12, 2)
		local Nonce24 = Filled(24, 3)
		local Cipher = AEAD.ChaCha20Poly1305.New(Key)
		local XCipher = AEAD.XChaCha20Poly1305.New(Key)
		local Ciphertext, Tag = Cipher.Encrypt(buffer.fromstring("secret"), Nonce12)
		local XCiphertext, XTag = XCipher.Encrypt(buffer.fromstring("secret"), Nonce24)

		Testing.Test("Round trips", function()
			Testing.Expect(Cipher.Decrypt(Ciphertext, Nonce12, Tag)).ToBeDefined()
			Testing.Expect(XCipher.Decrypt(XCiphertext, Nonce24, XTag)).ToBeDefined()
		end)

		Testing.Test("Bad received data gives nil", function()
			Testing.Expect(Cipher.Decrypt(Untyped("text"), Nonce12, Tag)).ToBeNil()
			Testing.Expect(Cipher.Decrypt(Ciphertext, buffer.create(11), Tag)).ToBeNil()
			Testing.Expect(Cipher.Decrypt(Ciphertext, Nonce24, Tag)).ToBeNil()
			Testing.Expect(Cipher.Decrypt(Ciphertext, Untyped(nil), Tag)).ToBeNil()
			Testing.Expect(Cipher.Decrypt(Ciphertext, Nonce12, buffer.create(15))).ToBeNil()
			Testing.Expect(Cipher.Decrypt(Ciphertext, Nonce12, Tag, Untyped(1))).ToBeNil()

			Testing.Expect(XCipher.Decrypt(XCiphertext, Nonce12, XTag)).ToBeNil()
			Testing.Expect(XCipher.Decrypt(XCiphertext, Nonce24, buffer.create(15))).ToBeNil()
		end)

		Testing.Test("A bad key errors", function()
			Testing.Expect(function()
				AEAD.ChaCha20Poly1305.New(buffer.create(16))
			end).ToThrow()
			Testing.Expect(function()
				AEAD.XChaCha20Poly1305.New(buffer.create(16))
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
