--!strict
--!optimize 2

--[=[
	Cryptography library: X25519 Diffie-Hellman key exchange (RFC 7748)

	Sizes:
		SecretKeySize:    32 bytes
		PublicKeySize:    32 bytes
		SharedSecretSize: 32 bytes

	Trust boundary:
		NewPeer treats TheirPublicKey as untrusted network input and returns nil
		on wrong type or wrong length. Peer.Exchange validates local SecretKey
		(throws on misuse) and returns nil for small-order shared secrets.

	Lazy upgrade:
		Call 1 runs the Montgomery ladder (zero overhead for 1-shot ephemeral DH);
		call 2 lazily builds Comb6x4Table when the peer lies on the prime subgroup.

	Example usage:
		local AlicePublic = X25519.PublicKey(AlicePrivate)
		local BobPeer = X25519.NewPeer(BobPublic)
		local Shared = BobPeer and BobPeer.Exchange(AlicePrivate)
		if BobPeer then BobPeer.Clear() end
--]=]

local FieldPrime = require("./Ed25519/FieldPrime")
local Curve25519 = require("./Ed25519/Curve25519")
local Edwards25519 = require("./Ed25519/Edwards25519")
local Caches = require("../Caches")

local COORD_SIZE = 96
local POINT_SIZE = 384
local X25519_SECRET_KEY_SIZE = 32
local X25519_PUBLIC_KEY_SIZE = 32
local X25519_SHARED_SECRET_SIZE = 32

export type Peer = {
	read Exchange: (SecretKey: buffer) -> buffer?,
	read Clear: () -> (),
}

local CLAMPED_KEY: buffer = buffer.create(32)
local WORK_X: buffer = buffer.create(COORD_SIZE)
local WORK_Z: buffer = buffer.create(COORD_SIZE)
local WORK_NUM: buffer = buffer.create(COORD_SIZE)
local WORK_POINT: buffer = buffer.create(POINT_SIZE)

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

local function DerivePublicKey(SecretKey: buffer): buffer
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
	local Out = buffer.create(X25519_PUBLIC_KEY_SIZE)
	Edwards25519.MulGBytesMontgomeryInto(CLAMPED_KEY, Out)
	return Out
end

local function NewPeer(TheirPublicKey: buffer): Peer?
	if typeof(TheirPublicKey) ~= "buffer" or buffer.len(TheirPublicKey) ~= X25519_PUBLIC_KEY_SIZE then
		return nil
	end

	local StoredKey = buffer.create(X25519_PUBLIC_KEY_SIZE)
	buffer.copy(StoredKey, 0, TheirPublicKey, 0, X25519_PUBLIC_KEY_SIZE)
	local CombTable: buffer? = nil
	local IsFallback = false
	local Warmed = false
	local Cleared = false

	return table.freeze({
		Exchange = function(SecretKey: buffer): buffer?
			if Cleared then
				error("X25519 peer has been cleared", 2)
			end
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

			if Warmed and not IsFallback then
				local Table = CombTable
				if not Table then
					FieldPrime.DecodeInto(StoredKey, WORK_NUM)
					if Edwards25519.MontgomeryToSubgroupPoint(WORK_NUM, WORK_POINT) then
						Table = Edwards25519.Comb6x4Table(WORK_POINT)
						CombTable = Table
					else
						IsFallback = true
					end
				end

				if Table then
					ClampDiv8(SecretKey, CLAMPED_KEY)
					local SharedSecret = buffer.create(X25519_SHARED_SECRET_SIZE)
					Edwards25519.MulComb6x4MontgomeryInto(CLAMPED_KEY, Table, SharedSecret)
					if IsAllZero32(SharedSecret) then
						return nil
					end
					return SharedSecret
				end
			else
				Warmed = true
			end

			FieldPrime.DecodeInto(StoredKey, WORK_NUM)
			Curve25519.LadderUnitZ(WORK_NUM, SecretKey, WORK_X, WORK_Z)
			FieldPrime.Invert(WORK_Z, WORK_Z)
			FieldPrime.Mul(WORK_X, WORK_Z, WORK_X)

			local SharedSecret = buffer.create(X25519_SHARED_SECRET_SIZE)
			FieldPrime.EncodeInto(WORK_X, SharedSecret)
			if IsAllZero32(SharedSecret) then
				IsFallback = true
				return nil
			end
			return SharedSecret
		end,

		Clear = function(): ()
			buffer.fill(StoredKey, 0, 0)
			if CombTable then
				buffer.fill(CombTable, 0, 0)
				CombTable = nil
			end
			Cleared = true
		end,
	})
end

local function ClearCaches(): ()
	buffer.fill(CLAMPED_KEY, 0, 0)
	buffer.fill(WORK_X, 0, 0)
	buffer.fill(WORK_Z, 0, 0)
	buffer.fill(WORK_NUM, 0, 0)
	buffer.fill(WORK_POINT, 0, 0)
	Curve25519.ClearCaches()
	Edwards25519.ClearCaches()
	FieldPrime.ClearCaches()
end

Caches.Register(ClearCaches)

return table.freeze({
	SecretKeySize = X25519_SECRET_KEY_SIZE,
	PublicKeySize = X25519_PUBLIC_KEY_SIZE,
	SharedSecretSize = X25519_SHARED_SECRET_SIZE,
	PublicKey = DerivePublicKey,
	NewPeer = NewPeer,
})
