--[=[
	Cryptography library: cache clearing

	Modules that keep keys, scratch state or tables at module level register their ClearCaches
	here when they load. ClearAll runs every registered one, so it reaches each module that has
	been loaded, however it was required, and loads nothing new.
	Example usage:
		Caches.Register(ClearCaches, "SHA256")
		Caches.Clear("SHA256")
		Caches.ClearAll()
--]=]

--!strict
--!optimize 2

type State = {
	Clearers: { () -> () },
	Named: { [string]: () -> () },
}

local State: State = {
	Clearers = {},
	Named = {},
}

local Caches = {}

function Caches.Register(Clear: () -> (), Name: string?): ()
	table.insert(State.Clearers, Clear)
	if Name then
		State.Named[Name] = Clear
	end
end

function Caches.Clear(Name: string): ()
	local Clear = State.Named[Name]
	if Clear then
		Clear()
	end
end

function Caches.ClearAll(): ()
	for _, Clear in State.Clearers do
		Clear()
	end
end

return table.freeze(Caches)
