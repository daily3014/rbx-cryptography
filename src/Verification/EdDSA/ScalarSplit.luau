--[=[
	ScalarSplit: c and d below 2^127 with c = d * k mod L, from extended Euclid on (L, k) stopped once
	the remainder is below 2^126 (Pornin, ePrint 2020/454). Verify checks [d*s]B = [d]R + [c]A, which
	needs half the doublings of [s]B = R + [k]A. Only public values pass through here.

	Uses Lehmer's exact 52-bit half-GCD batching (Knuth TAOCP 4.5.2) to reduce ~75 multi-limb steps
	to ~5 matrix applications while producing the identical Euclidean quotient sequence.

	Example usage:
		local Negative = ScalarSplit.Split(ChallengeLimbs, Output)
--]=]

--!strict
--!optimize 2

local A_BUF: buffer = buffer.create(96)
local B_BUF: buffer = buffer.create(96)
local S_BUF: buffer = buffer.create(48)
local U_BUF: buffer = buffer.create(48)

local POW2: buffer = buffer.create(161 * 8)
for K = -32, 128 do
	buffer.writef64(POW2, (K + 32) * 8, 2 ^ K)
end

local ScalarSplit = {}

local function SlowStep(AB: buffer, BB: buffer, SB: buffer, UB: buffer, Top: number): ()
	local Inv24 = 2 ^ -24
	local Radix = 16777216
	local ApproxA = 0
	local ApproxB = 0
	for Index = Top, 0, -1 do
		ApproxA = ApproxA * Radix + buffer.readf64(AB, Index * 8)
		ApproxB = ApproxB * Radix + buffer.readf64(BB, Index * 8)
	end
	local Ratio = ApproxA / ApproxB * (1 - 2 ^ -40)
	if Ratio < 1 then
		Ratio = 1
	end
	while true do
		local ShiftLimb = 0
		local R = Ratio
		while R >= Radix do
			R *= Inv24
			ShiftLimb += 1
		end
		local Q = math.floor(R)
		if Q < 1 then
			Q = 1
		end
		local CA = 0
		for Index = ShiftLimb, Top do
			local Off = Index * 8
			local NA = buffer.readf64(AB, Off) - Q * buffer.readf64(BB, (Index - ShiftLimb) * 8) + CA
			CA = math.floor(NA * Inv24)
			buffer.writef64(AB, Off, NA - CA * Radix)
		end
		local CS = 0
		for Index = ShiftLimb, 5 do
			local Off = Index * 8
			local NS = buffer.readf64(SB, Off) + Q * buffer.readf64(UB, (Index - ShiftLimb) * 8) + CS
			CS = math.floor(NS * Inv24)
			buffer.writef64(SB, Off, NS - CS * Radix)
		end
		ApproxA = 0
		for Index = Top, 0, -1 do
			ApproxA = ApproxA * Radix + buffer.readf64(AB, Index * 8)
		end
		Ratio = ApproxA / ApproxB * (1 - 2 ^ -40)
		if Ratio < 1 then
			local Ge = true
			for Index = Top, 0, -1 do
				local Av = buffer.readf64(AB, Index * 8)
				local Bv = buffer.readf64(BB, Index * 8)
				if Av ~= Bv then
					Ge = Av > Bv
					break
				end
			end
			if not Ge then
				break
			end
			Ratio = 1
		end
	end
	for Index = 0, Top do
		local Off = Index * 8
		local T = buffer.readf64(AB, Off)
		buffer.writef64(AB, Off, buffer.readf64(BB, Off))
		buffer.writef64(BB, Off, T)
	end
	for Index = 0, 5 do
		local Off = Index * 8
		local T = buffer.readf64(SB, Off)
		buffer.writef64(SB, Off, buffer.readf64(UB, Off))
		buffer.writef64(UB, Off, T)
	end
end

-- stylua: ignore start
@native
function ScalarSplit.Split(K: buffer, Out: buffer): boolean
	local _ = buffer.readf64(Out, 136)
	local AB, BB, SB, UB, P2 = A_BUF, B_BUF, S_BUF, U_BUF, POW2

	buffer.writef64(AB, 0, 16110573); buffer.writef64(AB, 8, 6494812); buffer.writef64(AB, 16, 14047250); buffer.writef64(AB, 24, 10680220); buffer.writef64(AB, 32, 14612958); buffer.writef64(AB, 40, 20)
	buffer.writef64(AB, 48, 0); buffer.writef64(AB, 56, 0); buffer.writef64(AB, 64, 0); buffer.writef64(AB, 72, 0); buffer.writef64(AB, 80, 4096)

	for Off = 0, 80, 8 do
		buffer.writef64(BB, Off, buffer.readf64(K, Off))
	end
	for Off = 0, 40, 8 do
		buffer.writef64(SB, Off, 0)
		buffer.writef64(UB, Off, 0)
	end
	buffer.writef64(UB, 0, 1)

	local Top = 10
	local Negative = false
	local Inv24 = 2 ^ -24
	local Radix = 16777216
	local Cap = 67108864

	while true do
		while Top > 0 and buffer.readf64(AB, Top * 8) == 0 do
			Top -= 1
		end
		if Top < 5 then
			break
		end
		local AnyHi = 0
		for Index = Top, 6, -1 do
			AnyHi += buffer.readf64(BB, Index * 8)
		end
		if AnyHi == 0 and buffer.readf64(BB, 40) < 64 then
			break
		end

		local ATop = buffer.readf64(AB, Top * 8)
		local A1 = buffer.readf64(AB, (Top - 1) * 8)
		local A2 = buffer.readf64(AB, (Top - 2) * 8)
		local BTop = buffer.readf64(BB, Top * 8)
		local B1 = buffer.readf64(BB, (Top - 1) * 8)
		local B2 = buffer.readf64(BB, (Top - 2) * 8)

		local Shift = 28 - bit32.countlz(ATop)
		if Shift < 0 then
			Shift = 0
		end
		local InvS = buffer.readf64(P2, (32 - Shift) * 8)
		local MulHi = buffer.readf64(P2, (80 - Shift) * 8)
		local AVal = ATop * MulHi + math.floor((A1 * Radix + A2) * InvS)
		local BVal = BTop * MulHi + math.floor((B1 * Radix + B2) * InvS)

		local Exp = 24 * (Top - 2) + Shift
		local StopB = if Exp < 126 then buffer.readf64(P2, (158 - Exp) * 8) else 1

		local R0, R1 = AVal, BVal
		local U0, V0, U1, V1 = 1, 0, 0, 1
		local Even = true
		local Steps = 0

		while true do
			local DenLo = R1 - U1
			if DenLo <= StopB then
				break
			end
			local R2 = R0 - R1
			local Q: number
			if R2 < R1 then
				if R2 < V0 + V1 or R0 + U0 >= DenLo + DenLo then
					break
				end
				Q = 1
			else
				Q = math.floor((R0 - V0) / (R1 + V1))
				if R0 + U0 >= (Q + 1) * DenLo then
					break
				end
				R2 = R0 - Q * R1
			end
			local NU = U0 + Q * U1
			local NV = V0 + Q * V1
			if NU >= Cap or NV >= Cap then
				break
			end
			R0, R1 = R1, R2
			U0, V0, U1, V1 = U1, V1, NU, NV
			Even = false
			Steps += 1

			DenLo = R1 - V1
			if DenLo <= StopB then
				break
			end
			R2 = R0 - R1
			if R2 < R1 then
				if R2 < U0 + U1 or R0 + V0 >= DenLo + DenLo then
					break
				end
				Q = 1
			else
				Q = math.floor((R0 - U0) / (R1 + U1))
				if R0 + V0 >= (Q + 1) * DenLo then
					break
				end
				R2 = R0 - Q * R1
			end
			NU = U0 + Q * U1
			NV = V0 + Q * V1
			if NU >= Cap or NV >= Cap then
				break
			end
			R0, R1 = R1, R2
			U0, V0, U1, V1 = U1, V1, NU, NV
			Even = true
			Steps += 1
		end

		if Steps > 0 then
			local SU0: number, SV0: number, SU1: number, SV1: number
			if Even then
				SU0, SV0, SU1, SV1 = U0, -V0, -U1, V1
			else
				SU0, SV0, SU1, SV1 = -U0, V0, U1, -V1
				Negative = not Negative
			end
			local CA, CB = 0, 0
			for Index = 0, Top do
				local Off = Index * 8
				local Ai = buffer.readf64(AB, Off)
				local Bi = buffer.readf64(BB, Off)
				local NA = SU0 * Ai + SV0 * Bi + CA
				CA = math.floor(NA * Inv24)
				buffer.writef64(AB, Off, NA - CA * Radix)
				local NB = SU1 * Ai + SV1 * Bi + CB
				CB = math.floor(NB * Inv24)
				buffer.writef64(BB, Off, NB - CB * Radix)
			end
			local CS, CU = 0, 0
			for Index = 0, 5 do
				local Off = Index * 8
				local Si = buffer.readf64(SB, Off)
				local Ui = buffer.readf64(UB, Off)
				local NS = U0 * Si + V0 * Ui + CS
				CS = math.floor(NS * Inv24)
				buffer.writef64(SB, Off, NS - CS * Radix)
				local NU = U1 * Si + V1 * Ui + CU
				CU = math.floor(NU * Inv24)
				buffer.writef64(UB, Off, NU - CU * Radix)
			end
		else
			SlowStep(AB, BB, SB, UB, Top)
			Negative = not Negative
		end
	end

	local B0, B1, B2, B3, B4, B5 = buffer.readf64(BB, 0), buffer.readf64(BB, 8), buffer.readf64(BB, 16), buffer.readf64(BB, 24), buffer.readf64(BB, 32), buffer.readf64(BB, 40)
	local U0, U1, U2, U3, U4, U5 = buffer.readf64(UB, 0), buffer.readf64(UB, 8), buffer.readf64(UB, 16), buffer.readf64(UB, 24), buffer.readf64(UB, 32), buffer.readf64(UB, 40)
	buffer.writef64(Out, 0, B0); buffer.writef64(Out, 8, B1); buffer.writef64(Out, 16, B2)
	buffer.writef64(Out, 24, B3); buffer.writef64(Out, 32, B4); buffer.writef64(Out, 40, B5)
	buffer.writef64(Out, 48, U0); buffer.writef64(Out, 56, U1); buffer.writef64(Out, 64, U2)
	buffer.writef64(Out, 72, U3); buffer.writef64(Out, 80, U4); buffer.writef64(Out, 88, U5)
	buffer.writeu32(Out, 96, B0); buffer.writeu32(Out, 99, B1); buffer.writeu32(Out, 102, B2)
	buffer.writeu32(Out, 105, B3); buffer.writeu32(Out, 108, B4); buffer.writeu32(Out, 111, B5)
	buffer.writeu32(Out, 120, U0); buffer.writeu32(Out, 123, U1); buffer.writeu32(Out, 126, U2)
	buffer.writeu32(Out, 129, U3); buffer.writeu32(Out, 132, U4); buffer.writeu32(Out, 135, U5)
	return Negative
end
-- stylua: ignore end

function ScalarSplit.ClearCaches(): ()
	buffer.fill(A_BUF, 0, 0)
	buffer.fill(B_BUF, 0, 0)
	buffer.fill(S_BUF, 0, 0)
	buffer.fill(U_BUF, 0, 0)
end

return table.freeze(ScalarSplit)
