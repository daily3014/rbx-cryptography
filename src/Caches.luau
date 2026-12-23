--!strict
--!optimize 2

--[=[
	Cryptography library: module-level scratch wiping

	Every module that owns transient scratch buffers registers its ClearScratch
	callback here when loaded. ClearAll runs every registered clearer without
	triggering lazy loads. Caller-owned key handles manage their own lifetime
	via Handle.Clear() and are never invalidated by ClearAll.

	Return type: frozen Caches registry
	Example usage:
		Caches.Register(ClearScratch)
		Caches.ClearAll()
--]=]

type State = {
	Clearers: { () -> () },
}

local State: State = {
	Clearers = {},
}

local Caches = {}

function Caches.Register(Clear: () -> ()): ()
	table.insert(State.Clearers, Clear)
end

function Caches.ClearAll(): ()
	for _, Clear in State.Clearers do
		Clear()
	end
end

return table.freeze(Caches)
