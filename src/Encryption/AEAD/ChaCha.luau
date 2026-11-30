--[=[
	Cryptography library: ChaCha20

	Sizes:
		Nonce: 12/24 bytes
		Key: 16/32 bytes

	Return type: buffer
	Example usage:
		local Data = buffer.fromstring("Hello World")
		local Key = buffer.fromstring(string.rep("k", 32))
		local Nonce = buffer.fromstring(string.rep("n", 12))

		--------Usage Case 1--------
		local Encrypted = ChaCha.ChaCha20(Data, Key, Nonce)

		--------Usage Case 2--------
		local LongNonce = buffer.fromstring(string.rep("n", 24))
		local Encrypted = ChaCha.XChaCha20(Data, Key, LongNonce)
--]=]

--!strict
--!optimize 2
--!native

local ChaCha = {}

local CHACHA20_NONCE_SIZE = 12
local XCHACHA20_NONCE_SIZE = 24
local CHACHA20_KEY_SIZE_16 = 16
local CHACHA20_KEY_SIZE_32 = 32

local SIGMA_0, SIGMA_1, SIGMA_2, SIGMA_3 = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
local TAU_0, TAU_1, TAU_2, TAU_3 = 0x61707865, 0x3120646e, 0x79622d36, 0x6b206574

local STATE = buffer.create(64)
local PRECOMP = buffer.create(52)
local KEYSTREAM = buffer.create(64)
local ZERO_BLOCK = buffer.create(64)
local AEAD_STATE = buffer.create(64)
local AEAD_AUTH_KEY = buffer.create(32)
local AEAD_KEY_BLOCK = buffer.create(64)

local function Crypt20(State: buffer, Data: buffer, Output: buffer, FullBytes: number, Counter: number)
	local P = PRECOMP
	do
		local P0 = bit32.bor(buffer.readu32(State, 0) + buffer.readu32(State, 16), 0)
		local A1, A5, A9, A13 = buffer.readu32(State, 4), buffer.readu32(State, 20), buffer.readu32(State, 36), buffer.readu32(State, 52)
		A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 16); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 12); A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 8); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 7)
		local A2, A6, A10, A14 = buffer.readu32(State, 8), buffer.readu32(State, 24), buffer.readu32(State, 40), buffer.readu32(State, 56)
		A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 16); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 12); A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 8); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 7)
		local A3, A7, A11, A15 = buffer.readu32(State, 12), buffer.readu32(State, 28), buffer.readu32(State, 44), buffer.readu32(State, 60)
		A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 16); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 12); A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 8); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 7)
		A1 = bit32.bor(A1 + A6, 0)
		A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 16)
		buffer.writeu32(P, 0, P0)
		buffer.writeu32(P, 4, A1); buffer.writeu32(P, 8, A2); buffer.writeu32(P, 12, A3)
		buffer.writeu32(P, 16, A5); buffer.writeu32(P, 20, A6); buffer.writeu32(P, 24, A7)
		buffer.writeu32(P, 28, A9); buffer.writeu32(P, 32, A10); buffer.writeu32(P, 36, A11)
		buffer.writeu32(P, 40, A13); buffer.writeu32(P, 44, A14); buffer.writeu32(P, 48, A15)
	end
	local Block = Counter
	for Offset = 0, FullBytes - 64, 64 do
		buffer.writeu32(State, 48, Block)
		local _ = buffer.readu32(Data, Offset + 60)
		local _ = buffer.readu32(Output, Offset + 60)
		local A0 = buffer.readu32(P, 0)
		local A1 = buffer.readu32(P, 4)
		local A2 = buffer.readu32(P, 8)
		local A3 = buffer.readu32(P, 12)
		local A4 = buffer.readu32(State, 16)
		local A5 = buffer.readu32(P, 16)
		local A6 = buffer.readu32(P, 20)
		local A7 = buffer.readu32(P, 24)
		local A8 = buffer.readu32(State, 32)
		local A9 = buffer.readu32(P, 28)
		local A10 = buffer.readu32(P, 32)
		local A11 = buffer.readu32(P, 36)
		local A12 = bit32.bor(Block, 0)
		local A13 = buffer.readu32(P, 40)
		local A14 = buffer.readu32(P, 44)
		local A15 = buffer.readu32(P, 48)
		do
			A12 = bit32.lrotate(bit32.bxor(A12, A0), 16); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 12); A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 8); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 7)
			A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 16); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 12); A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 8); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 7)
			A12 = bit32.lrotate(bit32.bxor(A12, A1), 16); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 12); A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 8); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 7)
			A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 12); A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 8); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 7)
			A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 16); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 12); A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 8); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 7)
			A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 16); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 12); A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 8); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 7)
			A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 16); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 12); A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 8); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 7)
			A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 16); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 12); A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 8); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 7)
			A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 16); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 12); A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 8); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 7)
			A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 16); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 12); A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 8); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 7)
			A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 16); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 12); A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 8); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 7)
			A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 16); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 12); A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 8); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 7)
			A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 16); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 12); A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 8); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 7)
			A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 16); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 12); A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 8); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 7)
			A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 16); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 12); A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 8); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 7)
			A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 16); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 12); A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 8); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 7)
			A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 16); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 12); A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 8); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 7)
			A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 16); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 12); A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 8); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 7)
			A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 16); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 12); A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 8); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 7)
			A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 16); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 12); A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 8); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 7)
			A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 16); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 12); A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 8); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 7)
			A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 16); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 12); A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 8); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 7)
			A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 16); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 12); A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 8); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 7)
			A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 16); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 12); A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 8); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 7)
			A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 16); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 12); A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 8); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 7)
			A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 16); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 12); A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 8); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 7)
			A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 16); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 12); A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 8); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 7)
			A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 16); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 12); A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 8); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 7)
			A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 16); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 12); A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 8); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 7)
			A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 16); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 12); A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 8); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 7)
			A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 16); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 12); A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 8); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 7)
			A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 16); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 12); A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 8); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 7)
			A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 16); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 12); A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 8); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 7)
			A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 16); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 12); A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 8); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 7)
			A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 16); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 12); A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 8); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 7)
			A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 16); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 12); A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 8); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 7)
			A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 16); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 12); A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 8); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 7)
			A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 16); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 12); A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 8); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 7)
			A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 16); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 12); A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 8); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 7)
			A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 16); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 12); A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 8); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 7)
			A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 16); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 12); A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 8); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 7)
			A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 16); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 12); A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 8); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 7)
			A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 16); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 12); A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 8); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 7)
			A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 16); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 12); A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 8); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 7)
			A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 16); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 12); A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 8); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 7)
			A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 16); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 12); A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 8); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 7)
			A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 16); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 12); A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 8); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 7)
			A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 16); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 12); A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 8); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 7)
			A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 16); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 12); A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 8); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 7)
			A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 16); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 12); A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 8); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 7)
			A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 16); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 12); A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 8); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 7)
			A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 16); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 12); A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 8); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 7)
			A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 16); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 12); A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 8); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 7)
			A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 16); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 12); A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 8); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 7)
			A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 16); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 12); A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 8); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 7)
			A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 16); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 12); A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 8); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 7)
			A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 16); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 12); A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 8); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 7)
			A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 16); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 12); A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 8); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 7)
			A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 16); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 12); A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 8); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 7)
			A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 16); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 12); A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 8); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 7)
			A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 16); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 12); A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 8); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 7)
			A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 16); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 12); A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 8); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 7)
			A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 16); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 12); A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 8); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 7)
			A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 16); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 12); A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 8); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 7)
			A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 16); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 12); A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 8); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 7)
			A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 16); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 12); A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 8); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 7)
			A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 16); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 12); A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 8); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 7)
			A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 16); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 12); A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 8); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 7)
			A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 16); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 12); A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 8); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 7)
			A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 16); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 12); A0 = bit32.bor(A0 + A4, 0); A12 = bit32.lrotate(bit32.bxor(A12, A0), 8); A8 = bit32.bor(A8 + A12, 0); A4 = bit32.lrotate(bit32.bxor(A4, A8), 7)
			A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 16); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 12); A1 = bit32.bor(A1 + A5, 0); A13 = bit32.lrotate(bit32.bxor(A13, A1), 8); A9 = bit32.bor(A9 + A13, 0); A5 = bit32.lrotate(bit32.bxor(A5, A9), 7)
			A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 16); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 12); A2 = bit32.bor(A2 + A6, 0); A14 = bit32.lrotate(bit32.bxor(A14, A2), 8); A10 = bit32.bor(A10 + A14, 0); A6 = bit32.lrotate(bit32.bxor(A6, A10), 7)
			A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 16); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 12); A3 = bit32.bor(A3 + A7, 0); A15 = bit32.lrotate(bit32.bxor(A15, A3), 8); A11 = bit32.bor(A11 + A15, 0); A7 = bit32.lrotate(bit32.bxor(A7, A11), 7)
			A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 16); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 12); A0 = bit32.bor(A0 + A5, 0); A15 = bit32.lrotate(bit32.bxor(A15, A0), 8); A10 = bit32.bor(A10 + A15, 0); A5 = bit32.lrotate(bit32.bxor(A5, A10), 7)
			A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 16); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 12); A1 = bit32.bor(A1 + A6, 0); A12 = bit32.lrotate(bit32.bxor(A12, A1), 8); A11 = bit32.bor(A11 + A12, 0); A6 = bit32.lrotate(bit32.bxor(A6, A11), 7)
			A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 16); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 12); A2 = bit32.bor(A2 + A7, 0); A13 = bit32.lrotate(bit32.bxor(A13, A2), 8); A8 = bit32.bor(A8 + A13, 0); A7 = bit32.lrotate(bit32.bxor(A7, A8), 7)
			A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 16); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 12); A3 = bit32.bor(A3 + A4, 0); A14 = bit32.lrotate(bit32.bxor(A14, A3), 8); A9 = bit32.bor(A9 + A14, 0); A4 = bit32.lrotate(bit32.bxor(A4, A9), 7)
		end
		buffer.writeu32(Output, Offset + 0, bit32.bxor(buffer.readu32(Data, Offset + 0), buffer.readu32(State, 0) + A0))
		buffer.writeu32(Output, Offset + 4, bit32.bxor(buffer.readu32(Data, Offset + 4), buffer.readu32(State, 4) + A1))
		buffer.writeu32(Output, Offset + 8, bit32.bxor(buffer.readu32(Data, Offset + 8), buffer.readu32(State, 8) + A2))
		buffer.writeu32(Output, Offset + 12, bit32.bxor(buffer.readu32(Data, Offset + 12), buffer.readu32(State, 12) + A3))
		buffer.writeu32(Output, Offset + 16, bit32.bxor(buffer.readu32(Data, Offset + 16), buffer.readu32(State, 16) + A4))
		buffer.writeu32(Output, Offset + 20, bit32.bxor(buffer.readu32(Data, Offset + 20), buffer.readu32(State, 20) + A5))
		buffer.writeu32(Output, Offset + 24, bit32.bxor(buffer.readu32(Data, Offset + 24), buffer.readu32(State, 24) + A6))
		buffer.writeu32(Output, Offset + 28, bit32.bxor(buffer.readu32(Data, Offset + 28), buffer.readu32(State, 28) + A7))
		buffer.writeu32(Output, Offset + 32, bit32.bxor(buffer.readu32(Data, Offset + 32), buffer.readu32(State, 32) + A8))
		buffer.writeu32(Output, Offset + 36, bit32.bxor(buffer.readu32(Data, Offset + 36), buffer.readu32(State, 36) + A9))
		buffer.writeu32(Output, Offset + 40, bit32.bxor(buffer.readu32(Data, Offset + 40), buffer.readu32(State, 40) + A10))
		buffer.writeu32(Output, Offset + 44, bit32.bxor(buffer.readu32(Data, Offset + 44), buffer.readu32(State, 44) + A11))
		buffer.writeu32(Output, Offset + 48, bit32.bxor(buffer.readu32(Data, Offset + 48), buffer.readu32(State, 48) + A12))
		buffer.writeu32(Output, Offset + 52, bit32.bxor(buffer.readu32(Data, Offset + 52), buffer.readu32(State, 52) + A13))
		buffer.writeu32(Output, Offset + 56, bit32.bxor(buffer.readu32(Data, Offset + 56), buffer.readu32(State, 56) + A14))
		buffer.writeu32(Output, Offset + 60, bit32.bxor(buffer.readu32(Data, Offset + 60), buffer.readu32(State, 60) + A15))
		Block += 1
	end
end

local function Crypt(Data: buffer, Output: buffer, DataLength: number, State: buffer, Counter: number)
	local Remaining = DataLength % 64
	local FullBytes = DataLength - Remaining
	if FullBytes > 0 then
		Crypt20(State, Data, Output, FullBytes, Counter)
	end
	if Remaining > 0 then
		local Keystream = KEYSTREAM
		Crypt20(State, ZERO_BLOCK, Keystream, 64, Counter + FullBytes // 64)
		local Index = 0
		while Index + 4 <= Remaining do
			buffer.writeu32(Output, FullBytes + Index, bit32.bxor(buffer.readu32(Data, FullBytes + Index), buffer.readu32(Keystream, Index)))
			Index += 4
		end
		while Index < Remaining do
			buffer.writeu8(Output, FullBytes + Index, bit32.bxor(buffer.readu8(Data, FullBytes + Index), buffer.readu8(Keystream, Index)))
			Index += 1
		end
	end
end

local function HChaChaCore(Key: buffer, KeyLength: number, Nonce: buffer, Target: buffer, TargetOffset: number)
	local S1, S2 = SIGMA_1, SIGMA_2
	local SecondHalf = 16
	if KeyLength ~= CHACHA20_KEY_SIZE_32 then
		S1, S2, SecondHalf = TAU_1, TAU_2, 0
	end
	local Work = KEYSTREAM
	local N0 = buffer.readu32(Nonce, 0)
	local N1 = buffer.readu32(Nonce, 4)
	local N2 = buffer.readu32(Nonce, 8)
	local N3 = buffer.readu32(Nonce, 12)
	buffer.writeu32(Work, 0, SIGMA_0)
	buffer.writeu32(Work, 4, S1)
	buffer.writeu32(Work, 8, S2)
	buffer.writeu32(Work, 12, SIGMA_3)
	buffer.writef64(Work, 16, buffer.readf64(Key, 0))
	buffer.writef64(Work, 24, buffer.readf64(Key, 8))
	buffer.writef64(Work, 32, buffer.readf64(Key, SecondHalf))
	buffer.writef64(Work, 40, buffer.readf64(Key, SecondHalf + 8))
	buffer.writeu32(Work, 48, N0)
	buffer.writeu32(Work, 52, N1)
	buffer.writeu32(Work, 56, N2)
	buffer.writeu32(Work, 60, N3)
	local Out = AEAD_KEY_BLOCK
	Crypt20(Work, ZERO_BLOCK, Out, 64, N0)
	buffer.writeu32(Target, TargetOffset, bit32.bor(buffer.readu32(Out, 0) - SIGMA_0, 0))
	buffer.writeu32(Target, TargetOffset + 4, bit32.bor(buffer.readu32(Out, 4) - S1, 0))
	buffer.writeu32(Target, TargetOffset + 8, bit32.bor(buffer.readu32(Out, 8) - S2, 0))
	buffer.writeu32(Target, TargetOffset + 12, bit32.bor(buffer.readu32(Out, 12) - SIGMA_3, 0))
	buffer.writeu32(Target, TargetOffset + 16, bit32.bor(buffer.readu32(Out, 48) - N0, 0))
	buffer.writeu32(Target, TargetOffset + 20, bit32.bor(buffer.readu32(Out, 52) - N1, 0))
	buffer.writeu32(Target, TargetOffset + 24, bit32.bor(buffer.readu32(Out, 56) - N2, 0))
	buffer.writeu32(Target, TargetOffset + 28, bit32.bor(buffer.readu32(Out, 60) - N3, 0))
end

local function FillState(State: buffer, Key: buffer, KeyLength: number, Nonce: buffer)
	if KeyLength == 32 then
		buffer.writeu32(State, 0, SIGMA_0)
		buffer.writeu32(State, 4, SIGMA_1)
		buffer.writeu32(State, 8, SIGMA_2)
		buffer.writeu32(State, 12, SIGMA_3)
		buffer.writef64(State, 16, buffer.readf64(Key, 0))
		buffer.writef64(State, 24, buffer.readf64(Key, 8))
		buffer.writef64(State, 32, buffer.readf64(Key, 16))
		buffer.writef64(State, 40, buffer.readf64(Key, 24))
	else
		buffer.writeu32(State, 0, TAU_0)
		buffer.writeu32(State, 4, TAU_1)
		buffer.writeu32(State, 8, TAU_2)
		buffer.writeu32(State, 12, TAU_3)
		local K0, K1 = buffer.readf64(Key, 0), buffer.readf64(Key, 8)
		buffer.writef64(State, 16, K0)
		buffer.writef64(State, 24, K1)
		buffer.writef64(State, 32, K0)
		buffer.writef64(State, 40, K1)
	end
	buffer.writef64(State, 52, buffer.readf64(Nonce, 0))
	buffer.writeu32(State, 60, buffer.readu32(Nonce, 8))
end

function ChaCha.ChaCha20(Data: buffer, Key: buffer, Nonce: buffer, Counter: number?): buffer
	if Data == nil then error("Data cannot be nil", 2) end
	if typeof(Data) ~= "buffer" then error(`Data must be a buffer, got {typeof(Data)}`, 2) end
	if Key == nil then error("Key cannot be nil", 2) end
	if typeof(Key) ~= "buffer" then error(`Key must be a buffer, got {typeof(Key)}`, 2) end
	local KeyLength = buffer.len(Key)
	if KeyLength ~= CHACHA20_KEY_SIZE_16 and KeyLength ~= CHACHA20_KEY_SIZE_32 then error(`Key must be {CHACHA20_KEY_SIZE_16} or {CHACHA20_KEY_SIZE_32} bytes long, got {KeyLength} bytes`, 2) end
	if Nonce == nil then error("Nonce cannot be nil", 2) end
	if typeof(Nonce) ~= "buffer" then error(`Nonce must be a buffer, got {typeof(Nonce)}`, 2) end
	if buffer.len(Nonce) ~= CHACHA20_NONCE_SIZE then error(`Nonce must be exactly {CHACHA20_NONCE_SIZE} bytes long, got {buffer.len(Nonce)} bytes`, 2) end
	local DataLength = buffer.len(Data)
	local InitialCounter = 1
	if Counter ~= nil then
		if typeof(Counter) ~= "number" then error(`Counter must be a number, got {typeof(Counter)}`, 2) end
		if Counter < 0 then error(`Counter cannot be negative, got {Counter}`, 2) end
		if Counter ~= math.floor(Counter) then error(`Counter must be an integer, got {Counter}`, 2) end
		if Counter >= 2^32 then error(`Counter must be less than 2^32, got {Counter}`, 2) end
		local BlockCount = (DataLength + 63) // 64
		if Counter + BlockCount > 2^32 then error(`Counter would exceed 2^32 blocks, got {Counter} with {BlockCount} blocks of data`, 2) end

		InitialCounter = Counter
	end

	if DataLength == 0 then
		return buffer.create(0)
	end

	local State = STATE
	FillState(State, Key, KeyLength, Nonce)
	local Output = buffer.create(DataLength)
	Crypt(Data, Output, DataLength, State, InitialCounter)
	return Output
end

function ChaCha.HChaCha20(Key: buffer, Nonce: buffer): buffer
	if Key == nil then error("Key cannot be nil", 2) end
	if typeof(Key) ~= "buffer" then error(`Key must be a buffer, got {typeof(Key)}`, 2) end
	local KeyLength = buffer.len(Key)
	if KeyLength ~= CHACHA20_KEY_SIZE_16 and KeyLength ~= CHACHA20_KEY_SIZE_32 then error(`Key must be {CHACHA20_KEY_SIZE_16} or {CHACHA20_KEY_SIZE_32} bytes long, got {KeyLength} bytes`, 2) end
	if Nonce == nil then error("Nonce cannot be nil", 2) end
	if typeof(Nonce) ~= "buffer" then error(`Nonce must be a buffer, got {typeof(Nonce)}`, 2) end
	if buffer.len(Nonce) ~= 16 then error(`Nonce must be exactly 16 bytes long, got {buffer.len(Nonce)} bytes`, 2) end

	local Subkey = buffer.create(32)
	HChaChaCore(Key, KeyLength, Nonce, Subkey, 0)
	return Subkey
end

function ChaCha.XChaCha20(Data: buffer, Key: buffer, Nonce: buffer, Counter: number?): buffer
	if Data == nil then error("Data cannot be nil", 2) end
	if typeof(Data) ~= "buffer" then error(`Data must be a buffer, got {typeof(Data)}`, 2) end
	if Key == nil then error("Key cannot be nil", 2) end
	if typeof(Key) ~= "buffer" then error(`Key must be a buffer, got {typeof(Key)}`, 2) end
	local KeyLength = buffer.len(Key)
	if KeyLength ~= CHACHA20_KEY_SIZE_16 and KeyLength ~= CHACHA20_KEY_SIZE_32 then error(`Key must be {CHACHA20_KEY_SIZE_16} or {CHACHA20_KEY_SIZE_32} bytes long, got {KeyLength} bytes`, 2) end
	if Nonce == nil then error("Nonce cannot be nil", 2) end
	if typeof(Nonce) ~= "buffer" then error(`Nonce must be a buffer, got {typeof(Nonce)}`, 2) end
	if buffer.len(Nonce) ~= XCHACHA20_NONCE_SIZE then error(`Nonce must be exactly {XCHACHA20_NONCE_SIZE} bytes long, got {buffer.len(Nonce)} bytes`, 2) end
	local DataLength = buffer.len(Data)
	local InitialCounter = 1
	if Counter ~= nil then
		if typeof(Counter) ~= "number" then error(`Counter must be a number, got {typeof(Counter)}`, 2) end
		if Counter < 0 then error(`Counter cannot be negative, got {Counter}`, 2) end
		if Counter ~= math.floor(Counter) then error(`Counter must be an integer, got {Counter}`, 2) end
		if Counter >= 2^32 then error(`Counter must be less than 2^32, got {Counter}`, 2) end
		local BlockCount = (DataLength + 63) // 64
		if Counter + BlockCount > 2^32 then error(`Counter would exceed 2^32 blocks, got {Counter} with {BlockCount} blocks of data`, 2) end

		InitialCounter = Counter
	end

	if DataLength == 0 then
		return buffer.create(0)
	end

	local State = STATE
	buffer.writeu32(State, 0, SIGMA_0)
	buffer.writeu32(State, 4, SIGMA_1)
	buffer.writeu32(State, 8, SIGMA_2)
	buffer.writeu32(State, 12, SIGMA_3)
	HChaChaCore(Key, KeyLength, Nonce, State, 16)
	buffer.writeu32(State, 52, 0)
	buffer.writef64(State, 56, buffer.readf64(Nonce, 16))

	local Output = buffer.create(DataLength)
	Crypt(Data, Output, DataLength, State, InitialCounter)
	return Output
end

function ChaCha.AeadKeySetup(Key: buffer, Nonce: buffer, UseXChaCha20: boolean): (buffer, buffer)
	local State = AEAD_STATE
	buffer.writeu32(State, 0, SIGMA_0)
	buffer.writeu32(State, 4, SIGMA_1)
	buffer.writeu32(State, 8, SIGMA_2)
	buffer.writeu32(State, 12, SIGMA_3)
	if UseXChaCha20 then
		HChaChaCore(Key, 32, Nonce, State, 16)
		buffer.writeu32(State, 52, 0)
		buffer.writef64(State, 56, buffer.readf64(Nonce, 16))
	else
		buffer.writef64(State, 16, buffer.readf64(Key, 0))
		buffer.writef64(State, 24, buffer.readf64(Key, 8))
		buffer.writef64(State, 32, buffer.readf64(Key, 16))
		buffer.writef64(State, 40, buffer.readf64(Key, 24))
		buffer.writef64(State, 52, buffer.readf64(Nonce, 0))
		buffer.writeu32(State, 60, buffer.readu32(Nonce, 8))
	end

	local KeyBlock = AEAD_KEY_BLOCK
	Crypt20(State, ZERO_BLOCK, KeyBlock, 64, 0)
	local AuthKey = AEAD_AUTH_KEY
	buffer.writef64(AuthKey, 0, buffer.readf64(KeyBlock, 0))
	buffer.writef64(AuthKey, 8, buffer.readf64(KeyBlock, 8))
	buffer.writef64(AuthKey, 16, buffer.readf64(KeyBlock, 16))
	buffer.writef64(AuthKey, 24, buffer.readf64(KeyBlock, 24))
	return State, AuthKey
end

function ChaCha.AeadCrypt(State: buffer, Data: buffer): buffer
	local DataLength: number = buffer.len(Data)
	local Output = buffer.create(DataLength)
	if DataLength > 0 then
		Crypt(Data, Output, DataLength, State, 1)
	end
	return Output
end

return ChaCha
