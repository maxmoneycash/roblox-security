local Remotes = game:GetService("ReplicatedStorage").Remotes
local Economy = require(script.Parent.Economy)
local Analytics = require(game.ServerStorage.Vendor.Analytics)
local Profiles = {}

-- the sink is one call away, in this file
local function grant(player, amount)
	player.leaderstats.Gems.Value += amount --> AE001
end
Remotes.Claim.OnServerEvent:Connect(function(player, amount)
	grant(player, amount)
end)

-- the callee validates: clean
local function grantChecked(player, amount)
	if typeof(amount) ~= "number" or amount ~= amount or amount < 1 or amount > 10 then return end
	player.leaderstats.Gems.Value += amount
end
Remotes.ClaimSafe.OnServerEvent:Connect(function(player, amount)
	grantChecked(player, amount)
end)

-- handler passed by name
local function onSell(player, itemId, price)
	player.leaderstats.Coins.Value += price --> AE001
end
Remotes.Sell.OnServerEvent:Connect(onSell)

-- module the scan cannot see, with a name that moves currency
Remotes.Tip.OnServerEvent:Connect(function(player, amount)
	Economy.AddCoins(player, amount) --> AE001
end)

-- module the scan cannot see, harmless name: informational only
Remotes.Track.OnServerEvent:Connect(function(player, label)
	Analytics.record(player, label) --> AE002
end)

-- check, yield, then debit
local function purchase(player, cost)
	local data = Profiles[player]
	if data.coins < cost then return false end
	Economy:SaveAsync(player)
	data.coins -= cost --> AE020
	return true
end

-- debit before yielding: clean
local function purchaseSafe(player, cost)
	local data = Profiles[player]
	if data.coins < cost then return false end
	data.coins -= cost
	Economy:SaveAsync(player)
	return true
end

-- the server waits on a client
local function ask(player)
	return Remotes.Confirm:InvokeClient(player) --> AE021
end
