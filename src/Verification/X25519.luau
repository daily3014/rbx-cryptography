--[=[
	Cryptography library: X25519 Diffie-Hellman key exchange (RFC 7748)

	Sizes:
		SecretKey:    32 bytes
		PublicKey:    32 bytes
		SharedSecret: 32 bytes

	Example usage:
		local AlicePublic = X25519.PublicKey(AlicePrivate)
		local AliceShared = X25519.Exchange(AlicePrivate, BobPublic)
--]=]

--!strict
--!optimize 2

local FieldPrime = require("./Ed25519/FieldPrime")
local Curve25519 = require("./Ed25519/Curve25519")
local Edwards25519 = require("./Ed25519/Edwards25519")

local Caches = require("../Caches")
local COORD_SIZE = 96
local POINT_SIZE = 384
local X25519_SECRET_KEY_SIZE = 32
local X25519_PUBLIC_KEY_SIZE = 32
local MAX_PEER_KEYS = 4

type PeerKey = {
	PublicKey: buffer,
	CombTable: buffer?,
	IsFallback: boolean,
}

local PEER_KEYS: { PeerKey } = {}

local CLAMPED_KEY: buffer = buffer.create(32)
local WORK_X: buffer = buffer.create(COORD_SIZE)
local WORK_Z: buffer = buffer.create(COORD_SIZE)
local WORK_NUM: buffer = buffer.create(COORD_SIZE)
local WORK_POINT: buffer = buffer.create(POINT_SIZE)

local X25519 = {}

local function PromoteSlot(Cache: { PeerKey }, Index: number, Slot: PeerKey): ()
	for Position = Index, 2, -1 do
		Cache[Position] = Cache[Position - 1]
	end
	Cache[1] = Slot
end

@native
local function Differs32(A: buffer, B: buffer): number
	-- stylua: ignore
	return bit32.bor(
		bit32.bor(bit32.bxor(buffer.readu32(A, 0), buffer.readu32(B, 0)), bit32.bxor(buffer.readu32(A, 4), buffer.readu32(B, 4)), bit32.bxor(buffer.readu32(A, 8), buffer.readu32(B, 8)), bit32.bxor(buffer.readu32(A, 12), buffer.readu32(B, 12))),
		bit32.bor(bit32.bxor(buffer.readu32(A, 16), buffer.readu32(B, 16)), bit32.bxor(buffer.readu32(A, 20), buffer.readu32(B, 20)), bit32.bxor(buffer.readu32(A, 24), buffer.readu32(B, 24)), bit32.bxor(buffer.readu32(A, 28), buffer.readu32(B, 28)))
	)
end

@native
local function IsAllZero32(Buf: buffer): boolean
	-- stylua: ignore
	return bit32.bor(
		bit32.bor(buffer.readu32(Buf, 0), buffer.readu32(Buf, 4), buffer.readu32(Buf, 8), buffer.readu32(Buf, 12)),
		bit32.bor(buffer.readu32(Buf, 16), buffer.readu32(Buf, 20), buffer.readu32(Buf, 24), buffer.readu32(Buf, 28))
	) == 0
end

@native
local function ClampKey(SecretKey: buffer, Out: buffer): ()
	buffer.writeu32(Out, 0, bit32.band(buffer.readu32(SecretKey, 0), 0xFFFFFFF8))
	buffer.writeu32(Out, 4, buffer.readu32(SecretKey, 4))
	buffer.writef64(Out, 8, buffer.readf64(SecretKey, 8))
	buffer.writef64(Out, 16, buffer.readf64(SecretKey, 16))
	buffer.writeu32(Out, 24, buffer.readu32(SecretKey, 24))
	buffer.writeu32(Out, 28, bit32.bor(bit32.band(buffer.readu32(SecretKey, 28), 0x7FFFFFFF), 0x40000000))
end

@native
local function ClampDiv8(SecretKey: buffer, Out: buffer): ()
	local W0 = bit32.band(buffer.readu32(SecretKey, 0), 0xFFFFFFF8)
	local W1 = buffer.readu32(SecretKey, 4)
	local W2 = buffer.readu32(SecretKey, 8)
	local W3 = buffer.readu32(SecretKey, 12)
	local W4 = buffer.readu32(SecretKey, 16)
	local W5 = buffer.readu32(SecretKey, 20)
	local W6 = buffer.readu32(SecretKey, 24)
	local W7 = bit32.bor(bit32.band(buffer.readu32(SecretKey, 28), 0x7FFFFFFF), 0x40000000)
	buffer.writeu32(Out, 0, bit32.bor(bit32.rshift(W0, 3), bit32.lshift(W1, 29)))
	buffer.writeu32(Out, 4, bit32.bor(bit32.rshift(W1, 3), bit32.lshift(W2, 29)))
	buffer.writeu32(Out, 8, bit32.bor(bit32.rshift(W2, 3), bit32.lshift(W3, 29)))
	buffer.writeu32(Out, 12, bit32.bor(bit32.rshift(W3, 3), bit32.lshift(W4, 29)))
	buffer.writeu32(Out, 16, bit32.bor(bit32.rshift(W4, 3), bit32.lshift(W5, 29)))
	buffer.writeu32(Out, 20, bit32.bor(bit32.rshift(W5, 3), bit32.lshift(W6, 29)))
	buffer.writeu32(Out, 24, bit32.bor(bit32.rshift(W6, 3), bit32.lshift(W7, 29)))
	buffer.writeu32(Out, 28, bit32.rshift(W7, 3))
end

function X25519.PublicKey(SecretKey: buffer): buffer
	if SecretKey == nil then
		error("SecretKey cannot be nil", 2)
	end

	if typeof(SecretKey) ~= "buffer" then
		error(`SecretKey must be a buffer, got {typeof(SecretKey)}`, 2)
	end

	local SecretKeyLength: number = buffer.len(SecretKey)
	if SecretKeyLength ~= X25519_SECRET_KEY_SIZE then
		error(`SecretKey must be exactly {X25519_SECRET_KEY_SIZE} bytes long, got {SecretKeyLength} bytes`, 2)
	end

	ClampKey(SecretKey, CLAMPED_KEY)

	local Out = buffer.create(32)
	Edwards25519.MulGBytesMontgomeryInto(CLAMPED_KEY, Out)
	return Out
end

function X25519.Exchange(SecretKey: buffer, TheirPublicKey: buffer): buffer?
	if SecretKey == nil then
		error("SecretKey cannot be nil", 2)
	end

	if typeof(SecretKey) ~= "buffer" then
		error(`SecretKey must be a buffer, got {typeof(SecretKey)}`, 2)
	end

	local SecretKeyLength: number = buffer.len(SecretKey)
	if SecretKeyLength ~= X25519_SECRET_KEY_SIZE then
		error(`SecretKey must be exactly {X25519_SECRET_KEY_SIZE} bytes long, got {SecretKeyLength} bytes`, 2)
	end

	if typeof(TheirPublicKey) ~= "buffer" or buffer.len(TheirPublicKey) ~= X25519_PUBLIC_KEY_SIZE then
		return nil
	end

	local Cache = PEER_KEYS
	local Known: PeerKey? = nil
	local First = Cache[1]
	if First and Differs32(TheirPublicKey, First.PublicKey) == 0 then
		Known = First
	else
		local Tag = buffer.readu32(TheirPublicKey, 0)
		for Index = 2, #Cache do
			local Slot = Cache[Index]
			if buffer.readu32(Slot.PublicKey, 0) == Tag and Differs32(TheirPublicKey, Slot.PublicKey) == 0 then
				PromoteSlot(Cache, Index, Slot)
				Known = Slot
				break
			end
		end
	end

	if Known then
		if not Known.IsFallback then
			local CombTable = Known.CombTable
			if not CombTable then
				FieldPrime.DecodeInto(TheirPublicKey, WORK_NUM)
				if Edwards25519.MontgomeryToSubgroupPoint(WORK_NUM, WORK_POINT) then
					CombTable = Edwards25519.Comb6x4Table(WORK_POINT)
					Known.CombTable = CombTable
				else
					Known.IsFallback = true
				end
			end

			if CombTable then
				ClampDiv8(SecretKey, CLAMPED_KEY)
				local SharedSecret = buffer.create(32)
				Edwards25519.MulComb6x4MontgomeryInto(CLAMPED_KEY, CombTable, SharedSecret)
				if IsAllZero32(SharedSecret) then
					return nil
				end
				return SharedSecret
			end
		end
	else
		local Count = #Cache
		local Slot: PeerKey
		local TargetIndex: number
		if Count >= MAX_PEER_KEYS then
			Slot = Cache[Count]
			Slot.CombTable = nil
			Slot.IsFallback = false
			TargetIndex = Count
		else
			Slot = {
				PublicKey = buffer.create(32),
				CombTable = nil :: buffer?,
				IsFallback = false,
			}
			TargetIndex = Count + 1
		end
		buffer.copy(Slot.PublicKey, 0, TheirPublicKey, 0, 32)
		PromoteSlot(Cache, TargetIndex, Slot)
	end

	FieldPrime.DecodeInto(TheirPublicKey, WORK_NUM)
	Curve25519.LadderUnitZ(WORK_NUM, SecretKey, WORK_X, WORK_Z)

	FieldPrime.Invert(WORK_Z, WORK_Z)
	FieldPrime.Mul(WORK_X, WORK_Z, WORK_X)

	local SharedSecret = buffer.create(32)
	FieldPrime.EncodeInto(WORK_X, SharedSecret)
	if IsAllZero32(SharedSecret) then
		return nil
	end

	return SharedSecret
end

function X25519.ClearCaches(): ()
	buffer.fill(CLAMPED_KEY, 0, 0)
	buffer.fill(WORK_X, 0, 0)
	buffer.fill(WORK_Z, 0, 0)
	buffer.fill(WORK_NUM, 0, 0)
	buffer.fill(WORK_POINT, 0, 0)
	for _, Slot in PEER_KEYS do
		buffer.fill(Slot.PublicKey, 0, 0)
		if Slot.CombTable then
			buffer.fill(Slot.CombTable, 0, 0)
		end
	end
	table.clear(PEER_KEYS)
	Curve25519.ClearCaches()
	Edwards25519.ClearCaches()
	FieldPrime.ClearCaches()
end

Caches.Register(X25519.ClearCaches)

return table.freeze(X25519)
