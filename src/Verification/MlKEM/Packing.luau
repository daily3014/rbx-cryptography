--[=[
	Packing: the byte forms of ML-KEM polynomials (FIPS 203 ByteEncode and ByteDecode), with
	Compress, Decompress and the noise additions done in the same pass. Polynomials are 256 f64
	coefficients and a vector is K of them back to back, so a vector is packed as one long
	polynomial. The encodes take unreduced sums and mask the compressed range.
	Decode12 writes every coefficient and reports at the end whether all were below q. Nothing
	derived from a secret indexes a table, so cache timing does not reveal it.

	Example usage:
		Packing.Encode12(Vector, K * 256, PublicKey, 0)
		local Valid = Packing.Decode12(PublicKey, 0, K * 256, Vector)
--]=]

--!strict
--!optimize 2

local Q = 3329
local BIAS = 1.5e-4
local SCALE_1, OFF_1 = 2 / Q, 1664 / Q + BIAS
local SCALE_4, OFF_4 = 16 / Q, 1664 / Q + BIAS
local SCALE_5, OFF_5 = 32 / Q, 1664 / Q + BIAS
local SCALE_10, OFF_10 = 1024 / Q, 1664 / Q + BIAS
local SCALE_11, OFF_11 = 2048 / Q, 1664 / Q + BIAS
local DECOMP_4 = Q / 16
local DECOMP_5 = Q / 32
local DECOMP_10 = Q / 1024
local DECOMP_11 = Q / 2048

@native
local function Encode12(Vector: buffer, Coefficients: number, Output: buffer, OutputOffset: number): ()
	for Group = 0, Coefficients / 16 - 1 do
		local In = Group * 128
		local Out = OutputOffset + Group * 24
		local _ = buffer.readf64(Vector, In)
		local _ = buffer.readf64(Vector, In + 120)
		local _ = buffer.readu32(Output, Out)
		local _ = buffer.readu32(Output, Out + 20)
		do
			local C2 = bit32.bor(buffer.readf64(Vector, In + 16), 0)
			buffer.writeu32(
				Output,
				Out + 0,
				bit32.bor(
					buffer.readf64(Vector, In + 0),
					bit32.lshift(buffer.readf64(Vector, In + 8), 12),
					bit32.lshift(C2, 24)
				)
			)
			local C5 = bit32.bor(buffer.readf64(Vector, In + 40), 0)
			buffer.writeu32(
				Output,
				Out + 4,
				bit32.bor(
					bit32.rshift(C2, 8),
					bit32.lshift(buffer.readf64(Vector, In + 24), 4),
					bit32.lshift(buffer.readf64(Vector, In + 32), 16),
					bit32.lshift(C5, 28)
				)
			)
			buffer.writeu32(
				Output,
				Out + 8,
				bit32.bor(
					bit32.rshift(C5, 4),
					bit32.lshift(buffer.readf64(Vector, In + 48), 8),
					bit32.lshift(buffer.readf64(Vector, In + 56), 20)
				)
			)
		end
		do
			local C2 = bit32.bor(buffer.readf64(Vector, In + 80), 0)
			buffer.writeu32(
				Output,
				Out + 12,
				bit32.bor(
					buffer.readf64(Vector, In + 64),
					bit32.lshift(buffer.readf64(Vector, In + 72), 12),
					bit32.lshift(C2, 24)
				)
			)
			local C5 = bit32.bor(buffer.readf64(Vector, In + 104), 0)
			buffer.writeu32(
				Output,
				Out + 16,
				bit32.bor(
					bit32.rshift(C2, 8),
					bit32.lshift(buffer.readf64(Vector, In + 88), 4),
					bit32.lshift(buffer.readf64(Vector, In + 96), 16),
					bit32.lshift(C5, 28)
				)
			)
			buffer.writeu32(
				Output,
				Out + 20,
				bit32.bor(
					bit32.rshift(C5, 4),
					bit32.lshift(buffer.readf64(Vector, In + 112), 8),
					bit32.lshift(buffer.readf64(Vector, In + 120), 20)
				)
			)
		end
	end
end

@native
local function Decode12(Data: buffer, DataOffset: number, Coefficients: number, Vector: buffer): boolean
	local Invalid = 0
	for Group = 0, Coefficients / 16 - 1 do
		local In = DataOffset + Group * 24
		local Out = Group * 128
		local _ = buffer.readu32(Data, In)
		local _ = buffer.readu32(Data, In + 20)
		local _ = buffer.readf64(Vector, Out)
		local _ = buffer.readf64(Vector, Out + 120)
		local Inv = 0
		do
			local W0 = buffer.readu32(Data, In + 0)
			local C0 = bit32.band(W0, 4095)
			local C1 = bit32.band(bit32.rshift(W0, 12), 4095)
			buffer.writef64(Vector, Out + 0, C0)
			buffer.writef64(Vector, Out + 8, C1)
			local W1 = buffer.readu32(Data, In + 4)
			local C2 = bit32.band(bit32.bor(bit32.rshift(W0, 24), bit32.lshift(W1, 8)), 4095)
			local C3 = bit32.band(bit32.rshift(W1, 4), 4095)
			buffer.writef64(Vector, Out + 16, C2)
			buffer.writef64(Vector, Out + 24, C3)
			Inv = bit32.bor(C0 + 767, C1 + 767, C2 + 767, C3 + 767)
			local W2 = buffer.readu32(Data, In + 8)
			local C4 = bit32.band(bit32.rshift(W1, 16), 4095)
			local C5 = bit32.band(bit32.bor(bit32.rshift(W1, 28), bit32.lshift(W2, 4)), 4095)
			buffer.writef64(Vector, Out + 32, C4)
			buffer.writef64(Vector, Out + 40, C5)
			local C6 = bit32.band(bit32.rshift(W2, 8), 4095)
			local C7 = bit32.rshift(W2, 20)
			buffer.writef64(Vector, Out + 48, C6)
			buffer.writef64(Vector, Out + 56, C7)
			Inv = bit32.bor(Inv, C4 + 767, C5 + 767, C6 + 767, C7 + 767)
		end
		do
			local W0 = buffer.readu32(Data, In + 12)
			local C0 = bit32.band(W0, 4095)
			local C1 = bit32.band(bit32.rshift(W0, 12), 4095)
			buffer.writef64(Vector, Out + 64, C0)
			buffer.writef64(Vector, Out + 72, C1)
			local W1 = buffer.readu32(Data, In + 16)
			local C2 = bit32.band(bit32.bor(bit32.rshift(W0, 24), bit32.lshift(W1, 8)), 4095)
			local C3 = bit32.band(bit32.rshift(W1, 4), 4095)
			buffer.writef64(Vector, Out + 80, C2)
			buffer.writef64(Vector, Out + 88, C3)
			Inv = bit32.bor(Inv, C0 + 767, C1 + 767, C2 + 767, C3 + 767)
			local W2 = buffer.readu32(Data, In + 20)
			local C4 = bit32.band(bit32.rshift(W1, 16), 4095)
			local C5 = bit32.band(bit32.bor(bit32.rshift(W1, 28), bit32.lshift(W2, 4)), 4095)
			buffer.writef64(Vector, Out + 96, C4)
			buffer.writef64(Vector, Out + 104, C5)
			local C6 = bit32.band(bit32.rshift(W2, 8), 4095)
			local C7 = bit32.rshift(W2, 20)
			buffer.writef64(Vector, Out + 112, C6)
			buffer.writef64(Vector, Out + 120, C7)
			Inv = bit32.bor(Inv, C4 + 767, C5 + 767, C6 + 767, C7 + 767)
		end
		Invalid = bit32.bor(Invalid, Inv)
	end
	return bit32.band(Invalid, 0x1000) == 0
end

-- stylua: ignore start
@native
local function EncodeU10(U: buffer, E1: buffer, Coefficients: number, Output: buffer): ()
	for Group = 0, Coefficients / 16 - 1 do
		local In = Group * 128
		local Out = Group * 20
		local _ = buffer.readf64(U, In)
		local _ = buffer.readf64(U, In + 120)
		local _ = buffer.readf64(E1, In)
		local _ = buffer.readf64(E1, In + 120)
		local _ = buffer.readu32(Output, Out)
		local _ = buffer.readu32(Output, Out + 16)
		local C0 = bit32.band(math.floor((buffer.readf64(U, In + 0) + buffer.readf64(E1, In + 0)) * SCALE_10 + OFF_10), 1023)
		local C1 = bit32.band(math.floor((buffer.readf64(U, In + 8) + buffer.readf64(E1, In + 8)) * SCALE_10 + OFF_10), 1023)
		local C2 = bit32.band(math.floor((buffer.readf64(U, In + 16) + buffer.readf64(E1, In + 16)) * SCALE_10 + OFF_10), 1023)
		local C3 = bit32.band(math.floor((buffer.readf64(U, In + 24) + buffer.readf64(E1, In + 24)) * SCALE_10 + OFF_10), 1023)
		buffer.writeu32(Output, Out + 0, bit32.bor(C0, bit32.lshift(C1, 10), bit32.lshift(C2, 20), bit32.lshift(C3, 30)))
		local C4 = bit32.band(math.floor((buffer.readf64(U, In + 32) + buffer.readf64(E1, In + 32)) * SCALE_10 + OFF_10), 1023)
		local C5 = bit32.band(math.floor((buffer.readf64(U, In + 40) + buffer.readf64(E1, In + 40)) * SCALE_10 + OFF_10), 1023)
		local C6 = bit32.band(math.floor((buffer.readf64(U, In + 48) + buffer.readf64(E1, In + 48)) * SCALE_10 + OFF_10), 1023)
		buffer.writeu32(Output, Out + 4, bit32.bor(bit32.rshift(C3, 2), bit32.lshift(C4, 8), bit32.lshift(C5, 18), bit32.lshift(C6, 28)))
		local C7 = bit32.band(math.floor((buffer.readf64(U, In + 56) + buffer.readf64(E1, In + 56)) * SCALE_10 + OFF_10), 1023)
		local C8 = bit32.band(math.floor((buffer.readf64(U, In + 64) + buffer.readf64(E1, In + 64)) * SCALE_10 + OFF_10), 1023)
		local C9 = bit32.band(math.floor((buffer.readf64(U, In + 72) + buffer.readf64(E1, In + 72)) * SCALE_10 + OFF_10), 1023)
		buffer.writeu32(Output, Out + 8, bit32.bor(bit32.rshift(C6, 4), bit32.lshift(C7, 6), bit32.lshift(C8, 16), bit32.lshift(C9, 26)))
		local C10 = bit32.band(math.floor((buffer.readf64(U, In + 80) + buffer.readf64(E1, In + 80)) * SCALE_10 + OFF_10), 1023)
		local C11 = bit32.band(math.floor((buffer.readf64(U, In + 88) + buffer.readf64(E1, In + 88)) * SCALE_10 + OFF_10), 1023)
		local C12 = bit32.band(math.floor((buffer.readf64(U, In + 96) + buffer.readf64(E1, In + 96)) * SCALE_10 + OFF_10), 1023)
		buffer.writeu32(Output, Out + 12, bit32.bor(bit32.rshift(C9, 6), bit32.lshift(C10, 4), bit32.lshift(C11, 14), bit32.lshift(C12, 24)))
		local C13 = bit32.band(math.floor((buffer.readf64(U, In + 104) + buffer.readf64(E1, In + 104)) * SCALE_10 + OFF_10), 1023)
		local C14 = bit32.band(math.floor((buffer.readf64(U, In + 112) + buffer.readf64(E1, In + 112)) * SCALE_10 + OFF_10), 1023)
		local C15 = bit32.band(math.floor((buffer.readf64(U, In + 120) + buffer.readf64(E1, In + 120)) * SCALE_10 + OFF_10), 1023)
		buffer.writeu32(Output, Out + 16, bit32.bor(bit32.rshift(C12, 8), bit32.lshift(C13, 2), bit32.lshift(C14, 12), bit32.lshift(C15, 22)))
	end
end

@native
local function EncodeU11(U: buffer, E1: buffer, Coefficients: number, Output: buffer): ()
	for Group = 0, Coefficients / 16 - 1 do
		local In = Group * 128
		local Out = Group * 22
		local _ = buffer.readf64(U, In)
		local _ = buffer.readf64(U, In + 120)
		local _ = buffer.readf64(E1, In)
		local _ = buffer.readf64(E1, In + 120)
		local _ = buffer.readu32(Output, Out)
		local _ = buffer.readu16(Output, Out + 20)
		local C0 = bit32.band(math.floor((buffer.readf64(U, In + 0) + buffer.readf64(E1, In + 0)) * SCALE_11 + OFF_11), 2047)
		local C1 = bit32.band(math.floor((buffer.readf64(U, In + 8) + buffer.readf64(E1, In + 8)) * SCALE_11 + OFF_11), 2047)
		local C2 = bit32.band(math.floor((buffer.readf64(U, In + 16) + buffer.readf64(E1, In + 16)) * SCALE_11 + OFF_11), 2047)
		buffer.writeu32(Output, Out + 0, bit32.bor(C0, bit32.lshift(C1, 11), bit32.lshift(C2, 22)))
		local C3 = bit32.band(math.floor((buffer.readf64(U, In + 24) + buffer.readf64(E1, In + 24)) * SCALE_11 + OFF_11), 2047)
		local C4 = bit32.band(math.floor((buffer.readf64(U, In + 32) + buffer.readf64(E1, In + 32)) * SCALE_11 + OFF_11), 2047)
		local C5 = bit32.band(math.floor((buffer.readf64(U, In + 40) + buffer.readf64(E1, In + 40)) * SCALE_11 + OFF_11), 2047)
		buffer.writeu32(Output, Out + 4, bit32.bor(bit32.rshift(C2, 10), bit32.lshift(C3, 1), bit32.lshift(C4, 12), bit32.lshift(C5, 23)))
		local C6 = bit32.band(math.floor((buffer.readf64(U, In + 48) + buffer.readf64(E1, In + 48)) * SCALE_11 + OFF_11), 2047)
		local C7 = bit32.band(math.floor((buffer.readf64(U, In + 56) + buffer.readf64(E1, In + 56)) * SCALE_11 + OFF_11), 2047)
		local C8 = bit32.band(math.floor((buffer.readf64(U, In + 64) + buffer.readf64(E1, In + 64)) * SCALE_11 + OFF_11), 2047)
		buffer.writeu32(Output, Out + 8, bit32.bor(bit32.rshift(C5, 9), bit32.lshift(C6, 2), bit32.lshift(C7, 13), bit32.lshift(C8, 24)))
		local C9 = bit32.band(math.floor((buffer.readf64(U, In + 72) + buffer.readf64(E1, In + 72)) * SCALE_11 + OFF_11), 2047)
		local C10 = bit32.band(math.floor((buffer.readf64(U, In + 80) + buffer.readf64(E1, In + 80)) * SCALE_11 + OFF_11), 2047)
		local C11 = bit32.band(math.floor((buffer.readf64(U, In + 88) + buffer.readf64(E1, In + 88)) * SCALE_11 + OFF_11), 2047)
		buffer.writeu32(Output, Out + 12, bit32.bor(bit32.rshift(C8, 8), bit32.lshift(C9, 3), bit32.lshift(C10, 14), bit32.lshift(C11, 25)))
		local C12 = bit32.band(math.floor((buffer.readf64(U, In + 96) + buffer.readf64(E1, In + 96)) * SCALE_11 + OFF_11), 2047)
		local C13 = bit32.band(math.floor((buffer.readf64(U, In + 104) + buffer.readf64(E1, In + 104)) * SCALE_11 + OFF_11), 2047)
		local C14 = bit32.band(math.floor((buffer.readf64(U, In + 112) + buffer.readf64(E1, In + 112)) * SCALE_11 + OFF_11), 2047)
		buffer.writeu32(Output, Out + 16, bit32.bor(bit32.rshift(C11, 7), bit32.lshift(C12, 4), bit32.lshift(C13, 15), bit32.lshift(C14, 26)))
		local C15 = bit32.band(math.floor((buffer.readf64(U, In + 120) + buffer.readf64(E1, In + 120)) * SCALE_11 + OFF_11), 2047)
		buffer.writeu16(Output, Out + 20, bit32.bor(bit32.rshift(C14, 6), bit32.lshift(C15, 5)))
	end
end

@native
local function DecodeU10(Data: buffer, Coefficients: number, U: buffer): ()
	for Group = 0, Coefficients / 16 - 1 do
		local In = Group * 20
		local Out = Group * 128
		local _ = buffer.readu32(Data, In)
		local _ = buffer.readu32(Data, In + 16)
		local _ = buffer.readf64(U, Out)
		local _ = buffer.readf64(U, Out + 120)
		local W0 = buffer.readu32(Data, In + 0)
		buffer.writef64(U, Out + 0, math.floor(bit32.band(W0, 1023) * DECOMP_10 + 0.5))
		buffer.writef64(U, Out + 8, math.floor(bit32.band(bit32.rshift(W0, 10), 1023) * DECOMP_10 + 0.5))
		buffer.writef64(U, Out + 16, math.floor(bit32.band(bit32.rshift(W0, 20), 1023) * DECOMP_10 + 0.5))
		local W1 = buffer.readu32(Data, In + 4)
		buffer.writef64(U, Out + 24, math.floor(bit32.band(bit32.bor(bit32.rshift(W0, 30), bit32.lshift(W1, 2)), 1023) * DECOMP_10 + 0.5))
		buffer.writef64(U, Out + 32, math.floor(bit32.band(bit32.rshift(W1, 8), 1023) * DECOMP_10 + 0.5))
		buffer.writef64(U, Out + 40, math.floor(bit32.band(bit32.rshift(W1, 18), 1023) * DECOMP_10 + 0.5))
		local W2 = buffer.readu32(Data, In + 8)
		buffer.writef64(U, Out + 48, math.floor(bit32.band(bit32.bor(bit32.rshift(W1, 28), bit32.lshift(W2, 4)), 1023) * DECOMP_10 + 0.5))
		buffer.writef64(U, Out + 56, math.floor(bit32.band(bit32.rshift(W2, 6), 1023) * DECOMP_10 + 0.5))
		buffer.writef64(U, Out + 64, math.floor(bit32.band(bit32.rshift(W2, 16), 1023) * DECOMP_10 + 0.5))
		local W3 = buffer.readu32(Data, In + 12)
		buffer.writef64(U, Out + 72, math.floor(bit32.band(bit32.bor(bit32.rshift(W2, 26), bit32.lshift(W3, 6)), 1023) * DECOMP_10 + 0.5))
		buffer.writef64(U, Out + 80, math.floor(bit32.band(bit32.rshift(W3, 4), 1023) * DECOMP_10 + 0.5))
		buffer.writef64(U, Out + 88, math.floor(bit32.band(bit32.rshift(W3, 14), 1023) * DECOMP_10 + 0.5))
		local W4 = buffer.readu32(Data, In + 16)
		buffer.writef64(U, Out + 96, math.floor(bit32.band(bit32.bor(bit32.rshift(W3, 24), bit32.lshift(W4, 8)), 1023) * DECOMP_10 + 0.5))
		buffer.writef64(U, Out + 104, math.floor(bit32.band(bit32.rshift(W4, 2), 1023) * DECOMP_10 + 0.5))
		buffer.writef64(U, Out + 112, math.floor(bit32.band(bit32.rshift(W4, 12), 1023) * DECOMP_10 + 0.5))
		buffer.writef64(U, Out + 120, math.floor(bit32.rshift(W4, 22) * DECOMP_10 + 0.5))
	end
end

@native
local function DecodeU11(Data: buffer, Coefficients: number, U: buffer): ()
	for Group = 0, Coefficients / 16 - 1 do
		local In = Group * 22
		local Out = Group * 128
		local _ = buffer.readu32(Data, In)
		local _ = buffer.readu16(Data, In + 20)
		local _ = buffer.readf64(U, Out)
		local _ = buffer.readf64(U, Out + 120)
		local W0 = buffer.readu32(Data, In + 0)
		buffer.writef64(U, Out + 0, math.floor(bit32.band(W0, 2047) * DECOMP_11 + 0.5))
		buffer.writef64(U, Out + 8, math.floor(bit32.band(bit32.rshift(W0, 11), 2047) * DECOMP_11 + 0.5))
		local W1 = buffer.readu32(Data, In + 4)
		buffer.writef64(U, Out + 16, math.floor(bit32.band(bit32.bor(bit32.rshift(W0, 22), bit32.lshift(W1, 10)), 2047) * DECOMP_11 + 0.5))
		buffer.writef64(U, Out + 24, math.floor(bit32.band(bit32.rshift(W1, 1), 2047) * DECOMP_11 + 0.5))
		buffer.writef64(U, Out + 32, math.floor(bit32.band(bit32.rshift(W1, 12), 2047) * DECOMP_11 + 0.5))
		local W2 = buffer.readu32(Data, In + 8)
		buffer.writef64(U, Out + 40, math.floor(bit32.band(bit32.bor(bit32.rshift(W1, 23), bit32.lshift(W2, 9)), 2047) * DECOMP_11 + 0.5))
		buffer.writef64(U, Out + 48, math.floor(bit32.band(bit32.rshift(W2, 2), 2047) * DECOMP_11 + 0.5))
		buffer.writef64(U, Out + 56, math.floor(bit32.band(bit32.rshift(W2, 13), 2047) * DECOMP_11 + 0.5))
		local W3 = buffer.readu32(Data, In + 12)
		buffer.writef64(U, Out + 64, math.floor(bit32.band(bit32.bor(bit32.rshift(W2, 24), bit32.lshift(W3, 8)), 2047) * DECOMP_11 + 0.5))
		buffer.writef64(U, Out + 72, math.floor(bit32.band(bit32.rshift(W3, 3), 2047) * DECOMP_11 + 0.5))
		buffer.writef64(U, Out + 80, math.floor(bit32.band(bit32.rshift(W3, 14), 2047) * DECOMP_11 + 0.5))
		local W4 = buffer.readu32(Data, In + 16)
		buffer.writef64(U, Out + 88, math.floor(bit32.band(bit32.bor(bit32.rshift(W3, 25), bit32.lshift(W4, 7)), 2047) * DECOMP_11 + 0.5))
		buffer.writef64(U, Out + 96, math.floor(bit32.band(bit32.rshift(W4, 4), 2047) * DECOMP_11 + 0.5))
		buffer.writef64(U, Out + 104, math.floor(bit32.band(bit32.rshift(W4, 15), 2047) * DECOMP_11 + 0.5))
		local W5 = buffer.readu16(Data, In + 20)
		buffer.writef64(U, Out + 112, math.floor(bit32.band(bit32.bor(bit32.rshift(W4, 26), bit32.lshift(W5, 6)), 2047) * DECOMP_11 + 0.5))
		buffer.writef64(U, Out + 120, math.floor(bit32.rshift(W5, 5) * DECOMP_11 + 0.5))
	end
end

@native
local function EncodeV4(V: buffer, E2: buffer, Message: buffer, Output: buffer, OutputOffset: number): ()
	for Group = 0, 15 do
		local In = Group * 128
		local Out = OutputOffset + Group * 8
		local Bits = buffer.readu16(Message, Group * 2)
		local _ = buffer.readf64(V, In)
		local _ = buffer.readf64(V, In + 120)
		local _ = buffer.readf64(E2, In)
		local _ = buffer.readf64(E2, In + 120)
		local _ = buffer.readu32(Output, Out)
		local _ = buffer.readu32(Output, Out + 4)
		do
			local W0 = bit32.band(math.floor((buffer.readf64(V, In + 0) + buffer.readf64(E2, In + 0) + bit32.band(Bits, 1) * 1665) * SCALE_4 + OFF_4), 15)
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 8) + buffer.readf64(E2, In + 8) + bit32.band(bit32.rshift(Bits, 1), 1) * 1665) * SCALE_4 + OFF_4), 15), 4))
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 16) + buffer.readf64(E2, In + 16) + bit32.band(bit32.rshift(Bits, 2), 1) * 1665) * SCALE_4 + OFF_4), 15), 8))
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 24) + buffer.readf64(E2, In + 24) + bit32.band(bit32.rshift(Bits, 3), 1) * 1665) * SCALE_4 + OFF_4), 15), 12))
			local W1 = bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 32) + buffer.readf64(E2, In + 32) + bit32.band(bit32.rshift(Bits, 4), 1) * 1665) * SCALE_4 + OFF_4), 15), 16)
			W1 = bit32.bor(W1, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 40) + buffer.readf64(E2, In + 40) + bit32.band(bit32.rshift(Bits, 5), 1) * 1665) * SCALE_4 + OFF_4), 15), 20))
			W1 = bit32.bor(W1, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 48) + buffer.readf64(E2, In + 48) + bit32.band(bit32.rshift(Bits, 6), 1) * 1665) * SCALE_4 + OFF_4), 15), 24))
			W1 = bit32.bor(W1, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 56) + buffer.readf64(E2, In + 56) + bit32.band(bit32.rshift(Bits, 7), 1) * 1665) * SCALE_4 + OFF_4), 15), 28))
			buffer.writeu32(Output, Out + 0, bit32.bor(W0, W1))
		end
		do
			local W0 = bit32.band(math.floor((buffer.readf64(V, In + 64) + buffer.readf64(E2, In + 64) + bit32.band(bit32.rshift(Bits, 8), 1) * 1665) * SCALE_4 + OFF_4), 15)
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 72) + buffer.readf64(E2, In + 72) + bit32.band(bit32.rshift(Bits, 9), 1) * 1665) * SCALE_4 + OFF_4), 15), 4))
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 80) + buffer.readf64(E2, In + 80) + bit32.band(bit32.rshift(Bits, 10), 1) * 1665) * SCALE_4 + OFF_4), 15), 8))
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 88) + buffer.readf64(E2, In + 88) + bit32.band(bit32.rshift(Bits, 11), 1) * 1665) * SCALE_4 + OFF_4), 15), 12))
			local W1 = bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 96) + buffer.readf64(E2, In + 96) + bit32.band(bit32.rshift(Bits, 12), 1) * 1665) * SCALE_4 + OFF_4), 15), 16)
			W1 = bit32.bor(W1, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 104) + buffer.readf64(E2, In + 104) + bit32.band(bit32.rshift(Bits, 13), 1) * 1665) * SCALE_4 + OFF_4), 15), 20))
			W1 = bit32.bor(W1, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 112) + buffer.readf64(E2, In + 112) + bit32.band(bit32.rshift(Bits, 14), 1) * 1665) * SCALE_4 + OFF_4), 15), 24))
			W1 = bit32.bor(W1, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 120) + buffer.readf64(E2, In + 120) + bit32.rshift(Bits, 15) * 1665) * SCALE_4 + OFF_4), 15), 28))
			buffer.writeu32(Output, Out + 4, bit32.bor(W0, W1))
		end
	end
end

@native
local function EncodeV5(V: buffer, E2: buffer, Message: buffer, Output: buffer, OutputOffset: number): ()
	for Group = 0, 15 do
		local In = Group * 128
		local Out = OutputOffset + Group * 10
		local Bits = buffer.readu16(Message, Group * 2)
		local _ = buffer.readf64(V, In)
		local _ = buffer.readf64(V, In + 120)
		local _ = buffer.readf64(E2, In)
		local _ = buffer.readf64(E2, In + 120)
		local _ = buffer.readu32(Output, Out)
		local _ = buffer.readu16(Output, Out + 8)
		local C6: number
		do
			local W0 = bit32.band(math.floor((buffer.readf64(V, In + 0) + buffer.readf64(E2, In + 0) + bit32.band(Bits, 1) * 1665) * SCALE_5 + OFF_5), 31)
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 8) + buffer.readf64(E2, In + 8) + bit32.band(bit32.rshift(Bits, 1), 1) * 1665) * SCALE_5 + OFF_5), 31), 5))
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 16) + buffer.readf64(E2, In + 16) + bit32.band(bit32.rshift(Bits, 2), 1) * 1665) * SCALE_5 + OFF_5), 31), 10))
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 24) + buffer.readf64(E2, In + 24) + bit32.band(bit32.rshift(Bits, 3), 1) * 1665) * SCALE_5 + OFF_5), 31), 15))
			local W1 = bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 32) + buffer.readf64(E2, In + 32) + bit32.band(bit32.rshift(Bits, 4), 1) * 1665) * SCALE_5 + OFF_5), 31), 20)
			W1 = bit32.bor(W1, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 40) + buffer.readf64(E2, In + 40) + bit32.band(bit32.rshift(Bits, 5), 1) * 1665) * SCALE_5 + OFF_5), 31), 25))
			C6 = bit32.band(math.floor((buffer.readf64(V, In + 48) + buffer.readf64(E2, In + 48) + bit32.band(bit32.rshift(Bits, 6), 1) * 1665) * SCALE_5 + OFF_5), 31)
			buffer.writeu32(Output, Out + 0, bit32.bor(W0, W1, bit32.lshift(C6, 30)))
		end
		local C12: number
		do
			local W0 = bit32.rshift(C6, 2)
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 56) + buffer.readf64(E2, In + 56) + bit32.band(bit32.rshift(Bits, 7), 1) * 1665) * SCALE_5 + OFF_5), 31), 3))
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 64) + buffer.readf64(E2, In + 64) + bit32.band(bit32.rshift(Bits, 8), 1) * 1665) * SCALE_5 + OFF_5), 31), 8))
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 72) + buffer.readf64(E2, In + 72) + bit32.band(bit32.rshift(Bits, 9), 1) * 1665) * SCALE_5 + OFF_5), 31), 13))
			local W1 = bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 80) + buffer.readf64(E2, In + 80) + bit32.band(bit32.rshift(Bits, 10), 1) * 1665) * SCALE_5 + OFF_5), 31), 18)
			W1 = bit32.bor(W1, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 88) + buffer.readf64(E2, In + 88) + bit32.band(bit32.rshift(Bits, 11), 1) * 1665) * SCALE_5 + OFF_5), 31), 23))
			C12 = bit32.band(math.floor((buffer.readf64(V, In + 96) + buffer.readf64(E2, In + 96) + bit32.band(bit32.rshift(Bits, 12), 1) * 1665) * SCALE_5 + OFF_5), 31)
			buffer.writeu32(Output, Out + 4, bit32.bor(W0, W1, bit32.lshift(C12, 28)))
		end
		do
			local W0 = bit32.rshift(C12, 4)
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 104) + buffer.readf64(E2, In + 104) + bit32.band(bit32.rshift(Bits, 13), 1) * 1665) * SCALE_5 + OFF_5), 31), 1))
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 112) + buffer.readf64(E2, In + 112) + bit32.band(bit32.rshift(Bits, 14), 1) * 1665) * SCALE_5 + OFF_5), 31), 6))
			W0 = bit32.bor(W0, bit32.lshift(bit32.band(math.floor((buffer.readf64(V, In + 120) + buffer.readf64(E2, In + 120) + bit32.rshift(Bits, 15) * 1665) * SCALE_5 + OFF_5), 31), 11))
			buffer.writeu16(Output, Out + 8, W0)
		end
	end
end

@native
local function DecodeMessage4(Data: buffer, DataOffset: number, Product: buffer, Message: buffer): ()
	for ByteIdx = 0, 31 do
		local Out = ByteIdx * 64
		local W = buffer.readu32(Data, DataOffset + ByteIdx * 4)
		local _ = buffer.readf64(Product, Out)
		local _ = buffer.readf64(Product, Out + 56)
		local B0 = bit32.band(math.floor((math.floor(bit32.band(W, 15) * DECOMP_4 + 0.5) - buffer.readf64(Product, Out + 0)) * SCALE_1 + OFF_1), 1)
		B0 = bit32.bor(B0, bit32.lshift(bit32.band(math.floor((math.floor(bit32.band(bit32.rshift(W, 4), 15) * DECOMP_4 + 0.5) - buffer.readf64(Product, Out + 8)) * SCALE_1 + OFF_1), 1), 1))
		B0 = bit32.bor(B0, bit32.lshift(bit32.band(math.floor((math.floor(bit32.band(bit32.rshift(W, 8), 15) * DECOMP_4 + 0.5) - buffer.readf64(Product, Out + 16)) * SCALE_1 + OFF_1), 1), 2))
		B0 = bit32.bor(B0, bit32.lshift(bit32.band(math.floor((math.floor(bit32.band(bit32.rshift(W, 12), 15) * DECOMP_4 + 0.5) - buffer.readf64(Product, Out + 24)) * SCALE_1 + OFF_1), 1), 3))
		local B1 = bit32.lshift(bit32.band(math.floor((math.floor(bit32.band(bit32.rshift(W, 16), 15) * DECOMP_4 + 0.5) - buffer.readf64(Product, Out + 32)) * SCALE_1 + OFF_1), 1), 4)
		B1 = bit32.bor(B1, bit32.lshift(bit32.band(math.floor((math.floor(bit32.band(bit32.rshift(W, 20), 15) * DECOMP_4 + 0.5) - buffer.readf64(Product, Out + 40)) * SCALE_1 + OFF_1), 1), 5))
		B1 = bit32.bor(B1, bit32.lshift(bit32.band(math.floor((math.floor(bit32.band(bit32.rshift(W, 24), 15) * DECOMP_4 + 0.5) - buffer.readf64(Product, Out + 48)) * SCALE_1 + OFF_1), 1), 6))
		B1 = bit32.bor(B1, bit32.lshift(bit32.band(math.floor((math.floor(bit32.rshift(W, 28) * DECOMP_4 + 0.5) - buffer.readf64(Product, Out + 56)) * SCALE_1 + OFF_1), 1), 7))
		buffer.writeu8(Message, ByteIdx, bit32.bor(B0, B1))
	end
end

@native
local function DecodeMessage5(Data: buffer, DataOffset: number, Product: buffer, Message: buffer): ()
	for ByteIdx = 0, 31 do
		local Out = ByteIdx * 64
		local In = DataOffset + ByteIdx * 5
		local W = buffer.readu32(Data, In)
		local Top = buffer.readu8(Data, In + 4)
		local _ = buffer.readf64(Product, Out)
		local _ = buffer.readf64(Product, Out + 56)
		local B0 = bit32.band(math.floor((math.floor(bit32.band(W, 31) * DECOMP_5 + 0.5) - buffer.readf64(Product, Out + 0)) * SCALE_1 + OFF_1), 1)
		B0 = bit32.bor(B0, bit32.lshift(bit32.band(math.floor((math.floor(bit32.band(bit32.rshift(W, 5), 31) * DECOMP_5 + 0.5) - buffer.readf64(Product, Out + 8)) * SCALE_1 + OFF_1), 1), 1))
		B0 = bit32.bor(B0, bit32.lshift(bit32.band(math.floor((math.floor(bit32.band(bit32.rshift(W, 10), 31) * DECOMP_5 + 0.5) - buffer.readf64(Product, Out + 16)) * SCALE_1 + OFF_1), 1), 2))
		B0 = bit32.bor(B0, bit32.lshift(bit32.band(math.floor((math.floor(bit32.band(bit32.rshift(W, 15), 31) * DECOMP_5 + 0.5) - buffer.readf64(Product, Out + 24)) * SCALE_1 + OFF_1), 1), 3))
		local B1 = bit32.lshift(bit32.band(math.floor((math.floor(bit32.band(bit32.rshift(W, 20), 31) * DECOMP_5 + 0.5) - buffer.readf64(Product, Out + 32)) * SCALE_1 + OFF_1), 1), 4)
		B1 = bit32.bor(B1, bit32.lshift(bit32.band(math.floor((math.floor(bit32.band(bit32.rshift(W, 25), 31) * DECOMP_5 + 0.5) - buffer.readf64(Product, Out + 40)) * SCALE_1 + OFF_1), 1), 5))
		B1 = bit32.bor(B1, bit32.lshift(bit32.band(math.floor((math.floor(bit32.band(bit32.bor(bit32.rshift(W, 30), bit32.lshift(Top, 2)), 31) * DECOMP_5 + 0.5) - buffer.readf64(Product, Out + 48)) * SCALE_1 + OFF_1), 1), 6))
		B1 = bit32.bor(B1, bit32.lshift(bit32.band(math.floor((math.floor(bit32.rshift(Top, 3) * DECOMP_5 + 0.5) - buffer.readf64(Product, Out + 56)) * SCALE_1 + OFF_1), 1), 7))
		buffer.writeu8(Message, ByteIdx, bit32.bor(B0, B1))
	end
end
-- stylua: ignore end

local Packing = {
	Encode12 = Encode12,
	Decode12 = Decode12,
}

function Packing.EncodeU(U: buffer, E1: buffer, Coefficients: number, Du: number, Output: buffer): ()
	if Du == 10 then
		EncodeU10(U, E1, Coefficients, Output)
	else
		EncodeU11(U, E1, Coefficients, Output)
	end
end

function Packing.DecodeU(Data: buffer, Coefficients: number, Du: number, U: buffer): ()
	if Du == 10 then
		DecodeU10(Data, Coefficients, U)
	else
		DecodeU11(Data, Coefficients, U)
	end
end

function Packing.EncodeV(V: buffer, E2: buffer, Message: buffer, Dv: number, Output: buffer, OutputOffset: number): ()
	if Dv == 4 then
		EncodeV4(V, E2, Message, Output, OutputOffset)
	else
		EncodeV5(V, E2, Message, Output, OutputOffset)
	end
end

function Packing.DecodeMessage(Data: buffer, DataOffset: number, Dv: number, Product: buffer, Message: buffer): ()
	if Dv == 4 then
		DecodeMessage4(Data, DataOffset, Product, Message)
	else
		DecodeMessage5(Data, DataOffset, Product, Message)
	end
end

return table.freeze(Packing)
