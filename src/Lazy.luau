--!strict

export type function Loaded(Loaders: type): type
	if not Loaders:is("table") then
		return types.never
	end

	local Result = types.newtable()
	for Key, Property in Loaders:properties() do
		local Loader = Property.read
		if not Loader or not Loader:is("function") then
			return types.never
		end

		local Returned = Loader:returns().head
		if not Returned or Returned[1] == nil then
			return types.never
		end

		Result:setreadproperty(Key, Returned[1])
	end
	return Result
end

export type function ReadOnly(Shape: type): type
	if not Shape:is("table") then
		return Shape
	end

	local Result = types.newtable(nil, nil, Shape:metatable())
	local Indexer = Shape:indexer()
	if Indexer then
		Result:setindexer(Indexer.index, Indexer.readresult)
	end
	for Key, Property in Shape:properties() do
		if Property.read then
			Result:setreadproperty(Key, Property.read)
		end
	end
	return Result
end

type Loaders = { [string]: () -> any }

type LazyTable = {
	Name: string,
	Loaders: Loaders,
}

type State = {
	Tables: { [any]: LazyTable },
	Owned: { [any]: { any } },
	Warmups: { [any]: { () -> () } },
}

local State: State = {
	Tables = setmetatable({} :: { [any]: LazyTable }, { __mode = "k" }),
	Owned = setmetatable({} :: { [any]: { any } }, { __mode = "k" }),
	Warmups = setmetatable({} :: { [any]: { () -> () } }, { __mode = "k" }),
}

local Lazy = {}

local function Load(Self: any, Key: string, Info: LazyTable): any
	local Value = Info.Loaders[Key]()
	local Existing = rawget(Self, Key)
	if Existing ~= nil then
		return Existing
	end

	if Value == nil then
		return nil
	end

	rawset(Self, Key, Value)
	return Value
end

function Lazy.Group<L>(Name: string, Given: L): Loaded<L>
	local Loaders: Loaders = Given :: any
	local Info: LazyTable = { Name = Name, Loaders = Loaders }

	local Values = setmetatable({}, {
		__index = function(Self: any, Key: any): any
			if Loaders[Key] == nil then
				error(`{Name}.{tostring(Key)} does not exist`, 2)
			end
			local Value = Load(Self, Key, Info)
			if Value == nil then
				error(`{Info.Name}.{Key} loaded as nil`, 2)
			end
			return Value
		end,
	})

	local Members = setmetatable({}, {
		__index = Values,

		__newindex = function(_, Key)
			error(`{Name} is read-only, cannot set {tostring(Key)}`, 2)
		end,

		__iter = function()
			for Key in Loaders do
				local _ = Values[Key]
			end
			return next, Values
		end,
	})

	State.Tables[Members] = Info
	return Members :: any
end

function Lazy.Attach<T, L>(Target: T, Given: L): ReadOnly<T> & Loaded<L>
	local Loaders: Loaders = Given :: any
	local Info: LazyTable = { Name = "Lazy field", Loaders = Loaders }

	local Values = setmetatable({}, {
		__index = function(Self: any, Key: any): any
			if Loaders[Key] == nil then
				return nil
			end
			local Value = Load(Self, Key, Info)
			if Value == nil then
				error(`{Info.Name}.{Key} loaded as nil`, 2)
			end
			return Value
		end,
	})

	setmetatable(Target :: any, {
		__index = Values,

		__iter = function(Self: any)
			local Members = table.clone(Self)
			for Key in Loaders do
				Members[Key] = Values[Key]
			end
			return next, Members
		end,
	})
	State.Tables[Target] = Info
	return table.freeze(Target :: any)
end

function Lazy.Private<L>(Owner: any, Given: L): Loaded<L>
	local Loaders: Loaders = Given :: any
	local Info: LazyTable = { Name = "Private field", Loaders = Loaders }
	local Fields = setmetatable({}, {
		__index = function(Self: any, Key: any): any
			if Loaders[Key] == nil then
				error(`Private field {tostring(Key)} does not exist`, 2)
			end
			local Value = Load(Self, Key, Info)
			if Value == nil then
				error(`{Info.Name}.{Key} loaded as nil`, 2)
			end
			return Value
		end,
	})

	State.Tables[Fields] = Info

	local Owned = State.Owned[Owner]
	if Owned then
		table.insert(Owned, Fields)
	else
		State.Owned[Owner] = { Fields }
	end

	return Fields :: any
end

function Lazy.RegisterWarmup(Owner: any, Warm: () -> ()): ()
	local List = State.Warmups[Owner]
	if List then
		table.insert(List, Warm)
	else
		State.Warmups[Owner] = { Warm }
	end
end

function Lazy.Has(Value: any, Key: string): boolean
	local Info = State.Tables[Value]
	if Info and Info.Loaders[Key] ~= nil then
		return true
	end
	return type(Value) == "table" and rawget(Value, Key) ~= nil
end

local function LoadInto(Value: any, Seen: { [any]: boolean }): ()
	if type(Value) ~= "table" or Seen[Value] then
		return
	end
	Seen[Value] = true

	local Info = State.Tables[Value]
	if Info then
		for Key in Info.Loaders do
			LoadInto(Value[Key], Seen)
		end
	end

	local Owned = State.Owned[Value]
	if Owned then
		for _, Fields in Owned do
			LoadInto(Fields, Seen)
		end
	end

	local Warmups = State.Warmups[Value]
	if Warmups then
		State.Warmups[Value] = nil
		for _, Warm in Warmups do
			Warm()
		end
	end

	for _, Child in next, Value do
		LoadInto(Child, Seen)
	end
end

function Lazy.LoadAll(Value: any): ()
	LoadInto(Value, {})
end

return table.freeze(Lazy)
