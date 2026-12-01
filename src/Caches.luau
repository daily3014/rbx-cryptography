--[=[
	Cryptography library: cache clearing

	Modules that keep keys, scratch state or tables at module level register their ClearCaches
	here when they load. ClearAll runs every registered one, so it reaches each module that has
	been loaded, however it was required, and loads nothing new.

	Example usage:
		Caches.Register(ClearCaches)
		Caches.ClearAll()
--]=]

--!strict
--!optimize 2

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

return Caches
