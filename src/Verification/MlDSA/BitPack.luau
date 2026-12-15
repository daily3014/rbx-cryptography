--[=[
	BitPack: ML-DSA polynomial vectors packed at a fixed bit width (FIPS 204 SimpleBitPack and
	BitPack). Coefficients are u32 in [0, q). The centered forms store X - c, so a coefficient in
	[X - 2^Bits + 1, X] round trips; t1 decodes already multiplied by 2^13

	Example usage:
		BitPack.EncodeCentered(S1, 0, L * 256, Eta, 3, SecretKey, 128)
		BitPack.DecodeT1(PublicKey, 32, K * 256, T1, 0)
--]=]

--!strict
--!optimize 2

local Q = 8380417

@native
local function EncodeT1(
	Vector: buffer,
	VectorOffset: number,
	Coefficients: number,
	Output: buffer,
	OutputOffset: number
): ()
	for Group = 0, Coefficients / 16 - 1 do
		local In = VectorOffset + Group * 64
		local Out = OutputOffset + Group * 20
		local _ = buffer.readu32(Vector, In)
		local _ = buffer.readu32(Vector, In + 60)
		local _ = buffer.readu32(Output, Out)
		local _ = buffer.readu32(Output, Out + 16)
		local C0 = buffer.readu32(Vector, In)
		local C1 = buffer.readu32(Vector, In + 4)
		local C2 = buffer.readu32(Vector, In + 8)
		local C3 = buffer.readu32(Vector, In + 12)
		buffer.writeu32(Output, Out, bit32.bor(C0, bit32.lshift(C1, 10), bit32.lshift(C2, 20), bit32.lshift(C3, 30)))
		local C4 = buffer.readu32(Vector, In + 16)
		local C5 = buffer.readu32(Vector, In + 20)
		local C6 = buffer.readu32(Vector, In + 24)
		buffer.writeu32(
			Output,
			Out + 4,
			bit32.bor(bit32.rshift(C3, 2), bit32.lshift(C4, 8), bit32.lshift(C5, 18), bit32.lshift(C6, 28))
		)
		local C7 = buffer.readu32(Vector, In + 28)
		local C8 = buffer.readu32(Vector, In + 32)
		local C9 = buffer.readu32(Vector, In + 36)
		buffer.writeu32(
			Output,
			Out + 8,
			bit32.bor(bit32.rshift(C6, 4), bit32.lshift(C7, 6), bit32.lshift(C8, 16), bit32.lshift(C9, 26))
		)
		local C10 = buffer.readu32(Vector, In + 40)
		local C11 = buffer.readu32(Vector, In + 44)
		local C12 = buffer.readu32(Vector, In + 48)
		buffer.writeu32(
			Output,
			Out + 12,
			bit32.bor(bit32.rshift(C9, 6), bit32.lshift(C10, 4), bit32.lshift(C11, 14), bit32.lshift(C12, 24))
		)
		local C13 = buffer.readu32(Vector, In + 52)
		local C14 = buffer.readu32(Vector, In + 56)
		local C15 = buffer.readu32(Vector, In + 60)
		buffer.writeu32(
			Output,
			Out + 16,
			bit32.bor(bit32.rshift(C12, 8), bit32.lshift(C13, 2), bit32.lshift(C14, 12), bit32.lshift(C15, 22))
		)
	end
end

@native
local function DecodeT1(
	Data: buffer,
	DataOffset: number,
	Coefficients: number,
	Vector: buffer,
	VectorOffset: number
): ()
	for Group = 0, Coefficients / 16 - 1 do
		local In = DataOffset + Group * 20
		local Out = VectorOffset + Group * 64
		local _ = buffer.readu32(Data, In)
		local _ = buffer.readu32(Data, In + 16)
		local _ = buffer.readu32(Vector, Out)
		local _ = buffer.readu32(Vector, Out + 60)
		local W0 = buffer.readu32(Data, In)
		buffer.writeu32(Vector, Out, bit32.lshift(bit32.band(W0, 1023), 13))
		buffer.writeu32(Vector, Out + 4, bit32.lshift(bit32.band(bit32.rshift(W0, 10), 1023), 13))
		buffer.writeu32(Vector, Out + 8, bit32.lshift(bit32.band(bit32.rshift(W0, 20), 1023), 13))
		local W1 = buffer.readu32(Data, In + 4)
		buffer.writeu32(
			Vector,
			Out + 12,
			bit32.lshift(bit32.band(bit32.bor(bit32.rshift(W0, 30), bit32.lshift(W1, 2)), 1023), 13)
		)
		buffer.writeu32(Vector, Out + 16, bit32.lshift(bit32.band(bit32.rshift(W1, 8), 1023), 13))
		buffer.writeu32(Vector, Out + 20, bit32.lshift(bit32.band(bit32.rshift(W1, 18), 1023), 13))
		local W2 = buffer.readu32(Data, In + 8)
		buffer.writeu32(
			Vector,
			Out + 24,
			bit32.lshift(bit32.band(bit32.bor(bit32.rshift(W1, 28), bit32.lshift(W2, 4)), 1023), 13)
		)
		buffer.writeu32(Vector, Out + 28, bit32.lshift(bit32.band(bit32.rshift(W2, 6), 1023), 13))
		buffer.writeu32(Vector, Out + 32, bit32.lshift(bit32.band(bit32.rshift(W2, 16), 1023), 13))
		local W3 = buffer.readu32(Data, In + 12)
		buffer.writeu32(
			Vector,
			Out + 36,
			bit32.lshift(bit32.band(bit32.bor(bit32.rshift(W2, 26), bit32.lshift(W3, 6)), 1023), 13)
		)
		buffer.writeu32(Vector, Out + 40, bit32.lshift(bit32.band(bit32.rshift(W3, 4), 1023), 13))
		buffer.writeu32(Vector, Out + 44, bit32.lshift(bit32.band(bit32.rshift(W3, 14), 1023), 13))
		local W4 = buffer.readu32(Data, In + 16)
		buffer.writeu32(
			Vector,
			Out + 48,
			bit32.lshift(bit32.band(bit32.bor(bit32.rshift(W3, 24), bit32.lshift(W4, 8)), 1023), 13)
		)
		buffer.writeu32(Vector, Out + 52, bit32.lshift(bit32.band(bit32.rshift(W4, 2), 1023), 13))
		buffer.writeu32(Vector, Out + 56, bit32.lshift(bit32.band(bit32.rshift(W4, 12), 1023), 13))
		buffer.writeu32(Vector, Out + 60, bit32.lshift(bit32.rshift(W4, 22), 13))
	end
end

@native
local function EncodeCentered3(
	Vector: buffer,
	VectorOffset: number,
	Coefficients: number,
	X: number,
	Output: buffer,
	OutputOffset: number
)
	for Group = 0, Coefficients / 8 - 1 do
		local XU = bit32.bor(X, 0)
		local In = VectorOffset + Group * 32
		local Out = OutputOffset + Group * 3
		local _ = buffer.readu32(Vector, In)
		local _ = buffer.readu32(Vector, In + 28)
		local D = bit32.bor(XU - buffer.readu32(Vector, In), 0)
		local WLo = bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0)
		D = bit32.bor(XU - buffer.readu32(Vector, In + 4), 0)
		WLo = bit32.bor(WLo, bit32.lshift(bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0), 3))
		D = bit32.bor(XU - buffer.readu32(Vector, In + 8), 0)
		WLo = bit32.bor(WLo, bit32.lshift(bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0), 6))
		D = bit32.bor(XU - buffer.readu32(Vector, In + 12), 0)
		WLo = bit32.bor(WLo, bit32.lshift(bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0), 9))
		D = bit32.bor(XU - buffer.readu32(Vector, In + 16), 0)
		local WHi = bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0)
		D = bit32.bor(XU - buffer.readu32(Vector, In + 20), 0)
		WHi = bit32.bor(WHi, bit32.lshift(bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0), 3))
		D = bit32.bor(XU - buffer.readu32(Vector, In + 24), 0)
		WHi = bit32.bor(WHi, bit32.lshift(bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0), 6))
		D = bit32.bor(XU - buffer.readu32(Vector, In + 28), 0)
		WHi = bit32.bor(WHi, bit32.lshift(bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0), 9))
		local W = bit32.bor(WLo, bit32.lshift(WHi, 12))
		buffer.writeu16(Output, Out, W)
		buffer.writeu8(Output, Out + 2, bit32.rshift(W, 16))
	end
end

@native
local function DecodeCentered3(
	Data: buffer,
	DataOffset: number,
	Coefficients: number,
	X: number,
	Vector: buffer,
	VectorOffset: number
)
	for Group = 0, Coefficients / 8 - 1 do
		local XU = bit32.bor(X, 0)
		local In = DataOffset + Group * 3
		local Out = VectorOffset + Group * 32
		local _ = buffer.readu32(Vector, Out)
		local _ = buffer.readu32(Vector, Out + 28)
		local W = bit32.bor(buffer.readu16(Data, In), bit32.lshift(buffer.readu8(Data, In + 2), 16))
		local D = bit32.bor(XU - bit32.band(W, 7), 0)
		buffer.writeu32(Vector, Out, bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0))
		D = bit32.bor(XU - bit32.band(bit32.rshift(W, 3), 7), 0)
		buffer.writeu32(Vector, Out + 4, bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0))
		D = bit32.bor(XU - bit32.band(bit32.rshift(W, 6), 7), 0)
		buffer.writeu32(Vector, Out + 8, bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0))
		D = bit32.bor(XU - bit32.band(bit32.rshift(W, 9), 7), 0)
		buffer.writeu32(Vector, Out + 12, bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0))
		D = bit32.bor(XU - bit32.band(bit32.rshift(W, 12), 7), 0)
		buffer.writeu32(Vector, Out + 16, bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0))
		D = bit32.bor(XU - bit32.band(bit32.rshift(W, 15), 7), 0)
		buffer.writeu32(Vector, Out + 20, bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0))
		D = bit32.bor(XU - bit32.band(bit32.rshift(W, 18), 7), 0)
		buffer.writeu32(Vector, Out + 24, bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0))
		D = bit32.bor(XU - bit32.rshift(W, 21), 0)
		buffer.writeu32(Vector, Out + 28, bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0))
	end
end

@native
local function EncodeCentered4(
	Vector: buffer,
	VectorOffset: number,
	Coefficients: number,
	X: number,
	Output: buffer,
	OutputOffset: number
)
	for Group = 0, Coefficients / 8 - 1 do
		local XU = bit32.bor(X, 0)
		local In = VectorOffset + Group * 32
		local Out = OutputOffset + Group * 4
		local _ = buffer.readu32(Vector, In)
		local _ = buffer.readu32(Vector, In + 28)
		local D = bit32.bor(XU - buffer.readu32(Vector, In), 0)
		local WLo = bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0)
		D = bit32.bor(XU - buffer.readu32(Vector, In + 4), 0)
		WLo = bit32.bor(WLo, bit32.lshift(bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0), 4))
		D = bit32.bor(XU - buffer.readu32(Vector, In + 8), 0)
		WLo = bit32.bor(WLo, bit32.lshift(bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0), 8))
		D = bit32.bor(XU - buffer.readu32(Vector, In + 12), 0)
		WLo = bit32.bor(WLo, bit32.lshift(bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0), 12))
		D = bit32.bor(XU - buffer.readu32(Vector, In + 16), 0)
		local WHi = bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0)
		D = bit32.bor(XU - buffer.readu32(Vector, In + 20), 0)
		WHi = bit32.bor(WHi, bit32.lshift(bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0), 4))
		D = bit32.bor(XU - buffer.readu32(Vector, In + 24), 0)
		WHi = bit32.bor(WHi, bit32.lshift(bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0), 8))
		D = bit32.bor(XU - buffer.readu32(Vector, In + 28), 0)
		WHi = bit32.bor(WHi, bit32.lshift(bit32.bor(D + bit32.band(Q, bit32.arshift(D, 31)), 0), 12))
		buffer.writeu32(Output, Out, bit32.bor(WLo, bit32.lshift(WHi, 16)))
	end
end

@native
local function DecodeCentered4(
	Data: buffer,
	DataOffset: number,
	Coefficients: number,
	X: number,
	Vector: buffer,
	VectorOffset: number
)
	for Group = 0, Coefficients / 8 - 1 do
		local XU = bit32.bor(X, 0)
		local In = DataOffset + Group * 4
		local Out = VectorOffset + Group * 32
		local _ = buffer.readu32(Vector, Out)
		local _ = buffer.readu32(Vector, Out + 28)
		local W0 = buffer.readu32(Data, In)
		local D0 = bit32.bor(XU - bit32.band(W0, 15), 0)
		buffer.writeu32(Vector, Out, bit32.bor(D0 + bit32.band(Q, bit32.arshift(D0, 31)), 0))
		local D1 = bit32.bor(XU - bit32.band(bit32.rshift(W0, 4), 15), 0)
		buffer.writeu32(Vector, Out + 4, bit32.bor(D1 + bit32.band(Q, bit32.arshift(D1, 31)), 0))
		local D2 = bit32.bor(XU - bit32.band(bit32.rshift(W0, 8), 15), 0)
		buffer.writeu32(Vector, Out + 8, bit32.bor(D2 + bit32.band(Q, bit32.arshift(D2, 31)), 0))
		local D3 = bit32.bor(XU - bit32.band(bit32.rshift(W0, 12), 15), 0)
		buffer.writeu32(Vector, Out + 12, bit32.bor(D3 + bit32.band(Q, bit32.arshift(D3, 31)), 0))
		local D4 = bit32.bor(XU - bit32.band(bit32.rshift(W0, 16), 15), 0)
		buffer.writeu32(Vector, Out + 16, bit32.bor(D4 + bit32.band(Q, bit32.arshift(D4, 31)), 0))
		local D5 = bit32.bor(XU - bit32.band(bit32.rshift(W0, 20), 15), 0)
		buffer.writeu32(Vector, Out + 20, bit32.bor(D5 + bit32.band(Q, bit32.arshift(D5, 31)), 0))
		local D6 = bit32.bor(XU - bit32.band(bit32.rshift(W0, 24), 15), 0)
		buffer.writeu32(Vector, Out + 24, bit32.bor(D6 + bit32.band(Q, bit32.arshift(D6, 31)), 0))
		local D7 = bit32.bor(XU - bit32.rshift(W0, 28), 0)
		buffer.writeu32(Vector, Out + 28, bit32.bor(D7 + bit32.band(Q, bit32.arshift(D7, 31)), 0))
	end
end

@native
local function EncodeCentered13(
	Vector: buffer,
	VectorOffset: number,
	Coefficients: number,
	X: number,
	Output: buffer,
	OutputOffset: number
)
	for Group = 0, Coefficients / 8 - 1 do
		local XU = bit32.bor(X, 0)
		local In = VectorOffset + Group * 32
		local Out = OutputOffset + Group * 13
		local _ = buffer.readu32(Vector, In)
		local _ = buffer.readu32(Vector, In + 28)
		local _ = buffer.readu32(Output, Out)
		local _ = buffer.readu8(Output, Out + 12)
		local D0 = bit32.bor(XU - buffer.readu32(Vector, In), 0)
		local W0 = bit32.bor(D0 + bit32.band(Q, bit32.arshift(D0, 31)), 0)
		local D1 = bit32.bor(XU - buffer.readu32(Vector, In + 4), 0)
		W0 = bit32.bor(W0, bit32.lshift(bit32.bor(D1 + bit32.band(Q, bit32.arshift(D1, 31)), 0), 13))
		local D2 = bit32.bor(XU - buffer.readu32(Vector, In + 8), 0)
		local C2 = bit32.bor(D2 + bit32.band(Q, bit32.arshift(D2, 31)), 0)
		buffer.writeu32(Output, Out, bit32.bor(W0, bit32.lshift(C2, 26)))
		local D3 = bit32.bor(XU - buffer.readu32(Vector, In + 12), 0)
		local W1 =
			bit32.bor(bit32.rshift(C2, 6), bit32.lshift(bit32.bor(D3 + bit32.band(Q, bit32.arshift(D3, 31)), 0), 7))
		local D4 = bit32.bor(XU - buffer.readu32(Vector, In + 16), 0)
		local C4 = bit32.bor(D4 + bit32.band(Q, bit32.arshift(D4, 31)), 0)
		buffer.writeu32(Output, Out + 4, bit32.bor(W1, bit32.lshift(C4, 20)))
		local D5 = bit32.bor(XU - buffer.readu32(Vector, In + 20), 0)
		local W2 =
			bit32.bor(bit32.rshift(C4, 12), bit32.lshift(bit32.bor(D5 + bit32.band(Q, bit32.arshift(D5, 31)), 0), 1))
		local D6 = bit32.bor(XU - buffer.readu32(Vector, In + 24), 0)
		W2 = bit32.bor(W2, bit32.lshift(bit32.bor(D6 + bit32.band(Q, bit32.arshift(D6, 31)), 0), 14))
		local D7 = bit32.bor(XU - buffer.readu32(Vector, In + 28), 0)
		local C7 = bit32.bor(D7 + bit32.band(Q, bit32.arshift(D7, 31)), 0)
		buffer.writeu32(Output, Out + 8, bit32.bor(W2, bit32.lshift(C7, 27)))
		buffer.writeu8(Output, Out + 12, bit32.rshift(C7, 5))
	end
end

@native
local function DecodeCentered13(
	Data: buffer,
	DataOffset: number,
	Coefficients: number,
	X: number,
	Vector: buffer,
	VectorOffset: number
)
	for Group = 0, Coefficients / 8 - 1 do
		local XU = bit32.bor(X, 0)
		local In = DataOffset + Group * 13
		local Out = VectorOffset + Group * 32
		local _ = buffer.readu32(Data, In)
		local _ = buffer.readu8(Data, In + 12)
		local _ = buffer.readu32(Vector, Out)
		local _ = buffer.readu32(Vector, Out + 28)
		local W0 = buffer.readu32(Data, In)
		local D0 = bit32.bor(XU - bit32.band(W0, 8191), 0)
		buffer.writeu32(Vector, Out, bit32.bor(D0 + bit32.band(Q, bit32.arshift(D0, 31)), 0))
		local D1 = bit32.bor(XU - bit32.band(bit32.rshift(W0, 13), 8191), 0)
		buffer.writeu32(Vector, Out + 4, bit32.bor(D1 + bit32.band(Q, bit32.arshift(D1, 31)), 0))
		local W1 = buffer.readu32(Data, In + 4)
		local D2 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W0, 26), bit32.lshift(W1, 6)), 8191), 0)
		buffer.writeu32(Vector, Out + 8, bit32.bor(D2 + bit32.band(Q, bit32.arshift(D2, 31)), 0))
		local D3 = bit32.bor(XU - bit32.band(bit32.rshift(W1, 7), 8191), 0)
		buffer.writeu32(Vector, Out + 12, bit32.bor(D3 + bit32.band(Q, bit32.arshift(D3, 31)), 0))
		local W2 = buffer.readu32(Data, In + 8)
		local D4 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W1, 20), bit32.lshift(W2, 12)), 8191), 0)
		buffer.writeu32(Vector, Out + 16, bit32.bor(D4 + bit32.band(Q, bit32.arshift(D4, 31)), 0))
		local D5 = bit32.bor(XU - bit32.band(bit32.rshift(W2, 1), 8191), 0)
		buffer.writeu32(Vector, Out + 20, bit32.bor(D5 + bit32.band(Q, bit32.arshift(D5, 31)), 0))
		local D6 = bit32.bor(XU - bit32.band(bit32.rshift(W2, 14), 8191), 0)
		buffer.writeu32(Vector, Out + 24, bit32.bor(D6 + bit32.band(Q, bit32.arshift(D6, 31)), 0))
		local D7 = bit32.bor(XU - bit32.bor(bit32.rshift(W2, 27), bit32.lshift(buffer.readu8(Data, In + 12), 5)), 0)
		buffer.writeu32(Vector, Out + 28, bit32.bor(D7 + bit32.band(Q, bit32.arshift(D7, 31)), 0))
	end
end

@native
local function EncodeCentered18(
	Vector: buffer,
	VectorOffset: number,
	Coefficients: number,
	X: number,
	Output: buffer,
	OutputOffset: number
)
	for Group = 0, Coefficients / 16 - 1 do
		local XU = bit32.bor(X, 0)
		local In = VectorOffset + Group * 64
		local Out = OutputOffset + Group * 36
		local _ = buffer.readu32(Vector, In)
		local _ = buffer.readu32(Vector, In + 60)
		local _ = buffer.readu32(Output, Out)
		local _ = buffer.readu32(Output, Out + 32)
		local D0 = bit32.bor(XU - buffer.readu32(Vector, In), 0)
		local C0 = bit32.bor(D0 + bit32.band(Q, bit32.arshift(D0, 31)), 0)
		local D1 = bit32.bor(XU - buffer.readu32(Vector, In + 4), 0)
		local C1 = bit32.bor(D1 + bit32.band(Q, bit32.arshift(D1, 31)), 0)
		buffer.writeu32(Output, Out, bit32.bor(C0, bit32.lshift(C1, 18)))
		local D2 = bit32.bor(XU - buffer.readu32(Vector, In + 8), 0)
		local C2 = bit32.bor(D2 + bit32.band(Q, bit32.arshift(D2, 31)), 0)
		local D3 = bit32.bor(XU - buffer.readu32(Vector, In + 12), 0)
		local C3 = bit32.bor(D3 + bit32.band(Q, bit32.arshift(D3, 31)), 0)
		buffer.writeu32(Output, Out + 4, bit32.bor(bit32.rshift(C1, 14), bit32.lshift(C2, 4), bit32.lshift(C3, 22)))
		local D4 = bit32.bor(XU - buffer.readu32(Vector, In + 16), 0)
		local C4 = bit32.bor(D4 + bit32.band(Q, bit32.arshift(D4, 31)), 0)
		local D5 = bit32.bor(XU - buffer.readu32(Vector, In + 20), 0)
		local C5 = bit32.bor(D5 + bit32.band(Q, bit32.arshift(D5, 31)), 0)
		buffer.writeu32(Output, Out + 8, bit32.bor(bit32.rshift(C3, 10), bit32.lshift(C4, 8), bit32.lshift(C5, 26)))
		local D6 = bit32.bor(XU - buffer.readu32(Vector, In + 24), 0)
		local C6 = bit32.bor(D6 + bit32.band(Q, bit32.arshift(D6, 31)), 0)
		local D7 = bit32.bor(XU - buffer.readu32(Vector, In + 28), 0)
		local C7 = bit32.bor(D7 + bit32.band(Q, bit32.arshift(D7, 31)), 0)
		buffer.writeu32(Output, Out + 12, bit32.bor(bit32.rshift(C5, 6), bit32.lshift(C6, 12), bit32.lshift(C7, 30)))
		local D8 = bit32.bor(XU - buffer.readu32(Vector, In + 32), 0)
		local C8 = bit32.bor(D8 + bit32.band(Q, bit32.arshift(D8, 31)), 0)
		buffer.writeu32(Output, Out + 16, bit32.bor(bit32.rshift(C7, 2), bit32.lshift(C8, 16)))
		local D9 = bit32.bor(XU - buffer.readu32(Vector, In + 36), 0)
		local C9 = bit32.bor(D9 + bit32.band(Q, bit32.arshift(D9, 31)), 0)
		local D10 = bit32.bor(XU - buffer.readu32(Vector, In + 40), 0)
		local C10 = bit32.bor(D10 + bit32.band(Q, bit32.arshift(D10, 31)), 0)
		buffer.writeu32(Output, Out + 20, bit32.bor(bit32.rshift(C8, 16), bit32.lshift(C9, 2), bit32.lshift(C10, 20)))
		local D11 = bit32.bor(XU - buffer.readu32(Vector, In + 44), 0)
		local C11 = bit32.bor(D11 + bit32.band(Q, bit32.arshift(D11, 31)), 0)
		local D12 = bit32.bor(XU - buffer.readu32(Vector, In + 48), 0)
		local C12 = bit32.bor(D12 + bit32.band(Q, bit32.arshift(D12, 31)), 0)
		buffer.writeu32(Output, Out + 24, bit32.bor(bit32.rshift(C10, 12), bit32.lshift(C11, 6), bit32.lshift(C12, 24)))
		local D13 = bit32.bor(XU - buffer.readu32(Vector, In + 52), 0)
		local C13 = bit32.bor(D13 + bit32.band(Q, bit32.arshift(D13, 31)), 0)
		local D14 = bit32.bor(XU - buffer.readu32(Vector, In + 56), 0)
		local C14 = bit32.bor(D14 + bit32.band(Q, bit32.arshift(D14, 31)), 0)
		buffer.writeu32(Output, Out + 28, bit32.bor(bit32.rshift(C12, 8), bit32.lshift(C13, 10), bit32.lshift(C14, 28)))
		local D15 = bit32.bor(XU - buffer.readu32(Vector, In + 60), 0)
		local C15 = bit32.bor(D15 + bit32.band(Q, bit32.arshift(D15, 31)), 0)
		buffer.writeu32(Output, Out + 32, bit32.bor(bit32.rshift(C14, 4), bit32.lshift(C15, 14)))
	end
end

@native
local function DecodeCentered18(
	Data: buffer,
	DataOffset: number,
	Coefficients: number,
	X: number,
	Vector: buffer,
	VectorOffset: number
)
	for Group = 0, Coefficients / 16 - 1 do
		local XU = bit32.bor(X, 0)
		local In = DataOffset + Group * 36
		local Out = VectorOffset + Group * 64
		local _ = buffer.readu32(Data, In)
		local _ = buffer.readu32(Data, In + 32)
		local _ = buffer.readu32(Vector, Out)
		local _ = buffer.readu32(Vector, Out + 60)
		local W0 = buffer.readu32(Data, In)
		local D0 = bit32.bor(XU - bit32.band(W0, 262143), 0)
		buffer.writeu32(Vector, Out, bit32.bor(D0 + bit32.band(Q, bit32.arshift(D0, 31)), 0))
		local W1 = buffer.readu32(Data, In + 4)
		local D1 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W0, 18), bit32.lshift(W1, 14)), 262143), 0)
		buffer.writeu32(Vector, Out + 4, bit32.bor(D1 + bit32.band(Q, bit32.arshift(D1, 31)), 0))
		local D2 = bit32.bor(XU - bit32.band(bit32.rshift(W1, 4), 262143), 0)
		buffer.writeu32(Vector, Out + 8, bit32.bor(D2 + bit32.band(Q, bit32.arshift(D2, 31)), 0))
		local W2 = buffer.readu32(Data, In + 8)
		local D3 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W1, 22), bit32.lshift(W2, 10)), 262143), 0)
		buffer.writeu32(Vector, Out + 12, bit32.bor(D3 + bit32.band(Q, bit32.arshift(D3, 31)), 0))
		local D4 = bit32.bor(XU - bit32.band(bit32.rshift(W2, 8), 262143), 0)
		buffer.writeu32(Vector, Out + 16, bit32.bor(D4 + bit32.band(Q, bit32.arshift(D4, 31)), 0))
		local W3 = buffer.readu32(Data, In + 12)
		local D5 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W2, 26), bit32.lshift(W3, 6)), 262143), 0)
		buffer.writeu32(Vector, Out + 20, bit32.bor(D5 + bit32.band(Q, bit32.arshift(D5, 31)), 0))
		local D6 = bit32.bor(XU - bit32.band(bit32.rshift(W3, 12), 262143), 0)
		buffer.writeu32(Vector, Out + 24, bit32.bor(D6 + bit32.band(Q, bit32.arshift(D6, 31)), 0))
		local W4 = buffer.readu32(Data, In + 16)
		local D7 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W3, 30), bit32.lshift(W4, 2)), 262143), 0)
		buffer.writeu32(Vector, Out + 28, bit32.bor(D7 + bit32.band(Q, bit32.arshift(D7, 31)), 0))
		local W5 = buffer.readu32(Data, In + 20)
		local D8 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W4, 16), bit32.lshift(W5, 16)), 262143), 0)
		buffer.writeu32(Vector, Out + 32, bit32.bor(D8 + bit32.band(Q, bit32.arshift(D8, 31)), 0))
		local D9 = bit32.bor(XU - bit32.band(bit32.rshift(W5, 2), 262143), 0)
		buffer.writeu32(Vector, Out + 36, bit32.bor(D9 + bit32.band(Q, bit32.arshift(D9, 31)), 0))
		local W6 = buffer.readu32(Data, In + 24)
		local D10 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W5, 20), bit32.lshift(W6, 12)), 262143), 0)
		buffer.writeu32(Vector, Out + 40, bit32.bor(D10 + bit32.band(Q, bit32.arshift(D10, 31)), 0))
		local D11 = bit32.bor(XU - bit32.band(bit32.rshift(W6, 6), 262143), 0)
		buffer.writeu32(Vector, Out + 44, bit32.bor(D11 + bit32.band(Q, bit32.arshift(D11, 31)), 0))
		local W7 = buffer.readu32(Data, In + 28)
		local D12 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W6, 24), bit32.lshift(W7, 8)), 262143), 0)
		buffer.writeu32(Vector, Out + 48, bit32.bor(D12 + bit32.band(Q, bit32.arshift(D12, 31)), 0))
		local D13 = bit32.bor(XU - bit32.band(bit32.rshift(W7, 10), 262143), 0)
		buffer.writeu32(Vector, Out + 52, bit32.bor(D13 + bit32.band(Q, bit32.arshift(D13, 31)), 0))
		local W8 = buffer.readu32(Data, In + 32)
		local D14 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W7, 28), bit32.lshift(W8, 4)), 262143), 0)
		buffer.writeu32(Vector, Out + 56, bit32.bor(D14 + bit32.band(Q, bit32.arshift(D14, 31)), 0))
		local D15 = bit32.bor(XU - bit32.rshift(W8, 14), 0)
		buffer.writeu32(Vector, Out + 60, bit32.bor(D15 + bit32.band(Q, bit32.arshift(D15, 31)), 0))
	end
end

@native
local function EncodeCentered20(
	Vector: buffer,
	VectorOffset: number,
	Coefficients: number,
	X: number,
	Output: buffer,
	OutputOffset: number
)
	for Group = 0, Coefficients / 8 - 1 do
		local XU = bit32.bor(X, 0)
		local In = VectorOffset + Group * 32
		local Out = OutputOffset + Group * 20
		local _ = buffer.readu32(Vector, In)
		local _ = buffer.readu32(Vector, In + 28)
		local _ = buffer.readu32(Output, Out)
		local _ = buffer.readu32(Output, Out + 16)
		local D0 = bit32.bor(XU - buffer.readu32(Vector, In), 0)
		local C0 = bit32.bor(D0 + bit32.band(Q, bit32.arshift(D0, 31)), 0)
		local D1 = bit32.bor(XU - buffer.readu32(Vector, In + 4), 0)
		local C1 = bit32.bor(D1 + bit32.band(Q, bit32.arshift(D1, 31)), 0)
		buffer.writeu32(Output, Out, bit32.bor(C0, bit32.lshift(C1, 20)))
		local D2 = bit32.bor(XU - buffer.readu32(Vector, In + 8), 0)
		local C2 = bit32.bor(D2 + bit32.band(Q, bit32.arshift(D2, 31)), 0)
		local D3 = bit32.bor(XU - buffer.readu32(Vector, In + 12), 0)
		local C3 = bit32.bor(D3 + bit32.band(Q, bit32.arshift(D3, 31)), 0)
		buffer.writeu32(Output, Out + 4, bit32.bor(bit32.rshift(C1, 12), bit32.lshift(C2, 8), bit32.lshift(C3, 28)))
		local D4 = bit32.bor(XU - buffer.readu32(Vector, In + 16), 0)
		local C4 = bit32.bor(D4 + bit32.band(Q, bit32.arshift(D4, 31)), 0)
		buffer.writeu32(Output, Out + 8, bit32.bor(bit32.rshift(C3, 4), bit32.lshift(C4, 16)))
		local D5 = bit32.bor(XU - buffer.readu32(Vector, In + 20), 0)
		local C5 = bit32.bor(D5 + bit32.band(Q, bit32.arshift(D5, 31)), 0)
		local D6 = bit32.bor(XU - buffer.readu32(Vector, In + 24), 0)
		local C6 = bit32.bor(D6 + bit32.band(Q, bit32.arshift(D6, 31)), 0)
		buffer.writeu32(Output, Out + 12, bit32.bor(bit32.rshift(C4, 16), bit32.lshift(C5, 4), bit32.lshift(C6, 24)))
		local D7 = bit32.bor(XU - buffer.readu32(Vector, In + 28), 0)
		local C7 = bit32.bor(D7 + bit32.band(Q, bit32.arshift(D7, 31)), 0)
		buffer.writeu32(Output, Out + 16, bit32.bor(bit32.rshift(C6, 8), bit32.lshift(C7, 12)))
	end
end

@native
local function DecodeCentered20(
	Data: buffer,
	DataOffset: number,
	Coefficients: number,
	X: number,
	Vector: buffer,
	VectorOffset: number
)
	for Group = 0, Coefficients / 8 - 1 do
		local XU = bit32.bor(X, 0)
		local In = DataOffset + Group * 20
		local Out = VectorOffset + Group * 32
		local _ = buffer.readu32(Data, In)
		local _ = buffer.readu32(Data, In + 16)
		local _ = buffer.readu32(Vector, Out)
		local _ = buffer.readu32(Vector, Out + 28)
		local W0 = buffer.readu32(Data, In)
		local D0 = bit32.bor(XU - bit32.band(W0, 1048575), 0)
		buffer.writeu32(Vector, Out, bit32.bor(D0 + bit32.band(Q, bit32.arshift(D0, 31)), 0))
		local W1 = buffer.readu32(Data, In + 4)
		local D1 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W0, 20), bit32.lshift(W1, 12)), 1048575), 0)
		buffer.writeu32(Vector, Out + 4, bit32.bor(D1 + bit32.band(Q, bit32.arshift(D1, 31)), 0))
		local D2 = bit32.bor(XU - bit32.band(bit32.rshift(W1, 8), 1048575), 0)
		buffer.writeu32(Vector, Out + 8, bit32.bor(D2 + bit32.band(Q, bit32.arshift(D2, 31)), 0))
		local W2 = buffer.readu32(Data, In + 8)
		local D3 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W1, 28), bit32.lshift(W2, 4)), 1048575), 0)
		buffer.writeu32(Vector, Out + 12, bit32.bor(D3 + bit32.band(Q, bit32.arshift(D3, 31)), 0))
		local W3 = buffer.readu32(Data, In + 12)
		local D4 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W2, 16), bit32.lshift(W3, 16)), 1048575), 0)
		buffer.writeu32(Vector, Out + 16, bit32.bor(D4 + bit32.band(Q, bit32.arshift(D4, 31)), 0))
		local D5 = bit32.bor(XU - bit32.band(bit32.rshift(W3, 4), 1048575), 0)
		buffer.writeu32(Vector, Out + 20, bit32.bor(D5 + bit32.band(Q, bit32.arshift(D5, 31)), 0))
		local W4 = buffer.readu32(Data, In + 16)
		local D6 = bit32.bor(XU - bit32.band(bit32.bor(bit32.rshift(W3, 24), bit32.lshift(W4, 8)), 1048575), 0)
		buffer.writeu32(Vector, Out + 24, bit32.bor(D6 + bit32.band(Q, bit32.arshift(D6, 31)), 0))
		local D7 = bit32.bor(XU - bit32.rshift(W4, 12), 0)
		buffer.writeu32(Vector, Out + 28, bit32.bor(D7 + bit32.band(Q, bit32.arshift(D7, 31)), 0))
	end
end

@native
local function IsCenteredInRange3(Data: buffer, DataOffset: number, Coefficients: number): boolean
	local EVERY_OTHER_FIELD = 0x1C71C7
	local LIFT_ABOVE_FOUR = 0x0C30C3
	local LANE_CARRY = 0x208208

	local Carries = 0
	for Group = 0, Coefficients / 32 - 1 do
		local In = DataOffset + Group * 12
		local _ = buffer.readu32(Data, In)
		local _ = buffer.readu32(Data, In + 8)
		local W0 = buffer.readu32(Data, In)
		local W1 = buffer.readu32(Data, In + 4)
		local W2 = buffer.readu32(Data, In + 8)
		local Fields0 = bit32.band(W0, 0xFFFFFF)
		local Fields8 = bit32.bor(bit32.rshift(W0, 24), bit32.lshift(bit32.band(W1, 0xFFFF), 8))
		local Fields16 = bit32.bor(bit32.rshift(W1, 16), bit32.lshift(bit32.band(W2, 0xFF), 16))
		local Fields24 = bit32.rshift(W2, 8)
		local Even = bit32.bor(
			bit32.band(Fields0, EVERY_OTHER_FIELD) + LIFT_ABOVE_FOUR,
			bit32.band(Fields8, EVERY_OTHER_FIELD) + LIFT_ABOVE_FOUR,
			bit32.band(Fields16, EVERY_OTHER_FIELD) + LIFT_ABOVE_FOUR,
			bit32.band(Fields24, EVERY_OTHER_FIELD) + LIFT_ABOVE_FOUR
		)
		local Odd = bit32.bor(
			bit32.band(bit32.rshift(Fields0, 3), EVERY_OTHER_FIELD) + LIFT_ABOVE_FOUR,
			bit32.band(bit32.rshift(Fields8, 3), EVERY_OTHER_FIELD) + LIFT_ABOVE_FOUR,
			bit32.band(bit32.rshift(Fields16, 3), EVERY_OTHER_FIELD) + LIFT_ABOVE_FOUR,
			bit32.band(bit32.rshift(Fields24, 3), EVERY_OTHER_FIELD) + LIFT_ABOVE_FOUR
		)
		Carries = bit32.bor(Carries, Even, Odd)
	end

	return bit32.band(Carries, LANE_CARRY) == 0
end

@native
local function IsCenteredInRange4(Data: buffer, DataOffset: number, Coefficients: number): boolean
	local EVERY_OTHER_FIELD = 0x0F0F0F0F
	local LIFT_ABOVE_EIGHT = 0x07070707
	local LANE_CARRY = 0x10101010

	local Carries = 0
	for Group = 0, Coefficients / 32 - 1 do
		local In = DataOffset + Group * 16
		local _ = buffer.readu32(Data, In)
		local _ = buffer.readu32(Data, In + 12)
		local W0 = buffer.readu32(Data, In)
		local W1 = buffer.readu32(Data, In + 4)
		local W2 = buffer.readu32(Data, In + 8)
		local W3 = buffer.readu32(Data, In + 12)
		local Even = bit32.bor(
			bit32.band(W0, EVERY_OTHER_FIELD) + LIFT_ABOVE_EIGHT,
			bit32.band(W1, EVERY_OTHER_FIELD) + LIFT_ABOVE_EIGHT,
			bit32.band(W2, EVERY_OTHER_FIELD) + LIFT_ABOVE_EIGHT,
			bit32.band(W3, EVERY_OTHER_FIELD) + LIFT_ABOVE_EIGHT
		)
		local Odd = bit32.bor(
			bit32.band(bit32.rshift(W0, 4), EVERY_OTHER_FIELD) + LIFT_ABOVE_EIGHT,
			bit32.band(bit32.rshift(W1, 4), EVERY_OTHER_FIELD) + LIFT_ABOVE_EIGHT,
			bit32.band(bit32.rshift(W2, 4), EVERY_OTHER_FIELD) + LIFT_ABOVE_EIGHT,
			bit32.band(bit32.rshift(W3, 4), EVERY_OTHER_FIELD) + LIFT_ABOVE_EIGHT
		)
		Carries = bit32.bor(Carries, Even, Odd)
	end

	return bit32.band(Carries, LANE_CARRY) == 0
end

local BitPack = {
	EncodeT1 = EncodeT1,
	DecodeT1 = DecodeT1,
}

function BitPack.EncodeCentered(
	Vector: buffer,
	VectorOffset: number,
	Coefficients: number,
	X: number,
	Bits: number,
	Output: buffer,
	OutputOffset: number
): ()
	if Bits == 3 then
		EncodeCentered3(Vector, VectorOffset, Coefficients, X, Output, OutputOffset)
	elseif Bits == 4 then
		EncodeCentered4(Vector, VectorOffset, Coefficients, X, Output, OutputOffset)
	elseif Bits == 13 then
		EncodeCentered13(Vector, VectorOffset, Coefficients, X, Output, OutputOffset)
	elseif Bits == 18 then
		EncodeCentered18(Vector, VectorOffset, Coefficients, X, Output, OutputOffset)
	elseif Bits == 20 then
		EncodeCentered20(Vector, VectorOffset, Coefficients, X, Output, OutputOffset)
	else
		error(`EncodeCentered has no {Bits} bit form`, 2)
	end
end

function BitPack.DecodeCentered(
	Data: buffer,
	DataOffset: number,
	Coefficients: number,
	X: number,
	Bits: number,
	Vector: buffer,
	VectorOffset: number
): ()
	if Bits == 3 then
		DecodeCentered3(Data, DataOffset, Coefficients, X, Vector, VectorOffset)
	elseif Bits == 4 then
		DecodeCentered4(Data, DataOffset, Coefficients, X, Vector, VectorOffset)
	elseif Bits == 13 then
		DecodeCentered13(Data, DataOffset, Coefficients, X, Vector, VectorOffset)
	elseif Bits == 18 then
		DecodeCentered18(Data, DataOffset, Coefficients, X, Vector, VectorOffset)
	elseif Bits == 20 then
		DecodeCentered20(Data, DataOffset, Coefficients, X, Vector, VectorOffset)
	else
		error(`DecodeCentered has no {Bits} bit form`, 2)
	end
end

function BitPack.IsCenteredInRange(
	Data: buffer,
	DataOffset: number,
	Coefficients: number,
	X: number,
	Bits: number
): boolean
	if Bits == 3 and X == 2 then
		return IsCenteredInRange3(Data, DataOffset, Coefficients)
	elseif Bits == 4 and X == 4 then
		return IsCenteredInRange4(Data, DataOffset, Coefficients)
	else
		error(`IsCenteredInRange has no {Bits} bit form for {X}`, 2)
	end
end

@native
local function EncodeHintBitsCore(H: buffer, Output: buffer, OutputOffset: number, K: number, Omega: number): boolean
	local Idx = 0
	for I = 0, K - 1 do
		local PolyOffset = I * 256
		for J = 0, 240, 16 do
			local Base = PolyOffset + J
			if
				bit32.bor(
					buffer.readu32(H, Base),
					buffer.readu32(H, Base + 4),
					buffer.readu32(H, Base + 8),
					buffer.readu32(H, Base + 12)
				) ~= 0
			then
				for Off = 0, 12, 4 do
					local W = buffer.readu32(H, Base + Off)
					while W ~= 0 do
						if Idx >= Omega then
							return true
						end
						buffer.writeu8(Output, OutputOffset + Idx, J + Off + bit32.rshift(bit32.countrz(W), 3))
						Idx += 1
						W = bit32.band(W, bit32.bor(W - 1, 0))
					end
				end
			end
		end
		buffer.writeu8(Output, OutputOffset + Omega + I, Idx)
	end

	for I = Idx, Omega - 1 do
		buffer.writeu8(Output, OutputOffset + I, 0)
	end

	return false
end

function BitPack.EncodeHintBits(H: buffer, Output: buffer, OutputOffset: number, K: number, Omega: number): ()
	if EncodeHintBitsCore(H, Output, OutputOffset, K, Omega) then
		error(`Hint vector has more than {Omega} set bits`, 2)
	end
end

@native
function BitPack.ValidateHintBits(Data: buffer, DataOffset: number, K: number, Omega: number): boolean
	local Idx = 0
	for I = 0, K - 1 do
		local Till = buffer.readu8(Data, DataOffset + Omega + I)
		if Till < Idx or Till > Omega then
			return true
		end
		local Prev = -1
		for J = Idx, Till - 1 do
			local Position = buffer.readu8(Data, DataOffset + J)
			if Position <= Prev then
				return true
			end
			Prev = Position
		end
		Idx = Till
	end

	for I = Idx, Omega - 1 do
		if buffer.readu8(Data, DataOffset + I) ~= 0 then
			return true
		end
	end

	return false
end

return table.freeze(BitPack)
