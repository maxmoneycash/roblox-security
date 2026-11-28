local Remotes = game:GetService("ReplicatedStorage").Remotes
local DataStoreService = game:GetService("DataStoreService")
local HttpService = game:GetService("HttpService")
local Store = DataStoreService:GetDataStore("Saves")
local Votes = {}

-- unbounded loop
Remotes.Spawn.OnServerEvent:Connect(function(player, count)
	if typeof(count) ~= "number" then return end
	for i = 1, count do --> AE015
		workspace.Coins:Clone()
	end
end)

-- clamped: clean
Remotes.SpawnSafe.OnServerEvent:Connect(function(player, count)
	if typeof(count) ~= "number" then return end
	count = math.clamp(count, 1, 10)
	for i = 1, count do
		workspace.Coins:Clone()
	end
end)

-- unbounded allocation
Remotes.Pad.OnServerEvent:Connect(function(player, n)
	local s = string.rep("x", n) --> AE015
	return s
end)

-- raw relay to every client
Remotes.Shout.OnServerEvent:Connect(function(player, text)
	Remotes.Shout:FireAllClients(player, text) --> AE016
end)

-- any DataStore key the client likes
Remotes.Load.OnServerInvoke = function(player, slot)
	return Store:GetAsync(slot) --> AE017
end

-- key namespaced by the caller and slot checked: clean
Remotes.LoadSafe.OnServerInvoke = function(player, slot)
	if slot ~= "a" and slot ~= "b" then return nil end
	return Store:GetAsync("p_" .. player.UserId .. "_" .. slot)
end

-- client-chosen table key
Remotes.Vote.OnServerEvent:Connect(function(player, choice)
	Votes[choice] = (Votes[choice] or 0) + 1 --> AE017
end)

-- client steers an outbound request
Remotes.Fetch.OnServerInvoke = function(player, path)
	return HttpService:GetAsync("https://api.example.com/" .. path) --> AE009
end

-- path checked against a strict pattern: clean
Remotes.FetchSafe.OnServerInvoke = function(player, path)
	if typeof(path) ~= "string" or #path > 80 then return nil end
	if not string.match(path, "^news/[%w%-]+%.json$") then return nil end
	return HttpService:GetAsync("https://api.example.com/" .. path)
end

-- booleans made safe by comparison: clean
Remotes.Toggle.OnServerEvent:Connect(function(player, on)
	player:SetAttribute("Lights", on == true)
end)

-- suppressed on purpose
Remotes.Debug.OnServerEvent:Connect(function(player, amount)
	-- audit-ignore AE001 test place only
	player.leaderstats.Cash.Value = amount
end)
